import asyncio
import hashlib
import hmac
import json
import os
import re
import secrets
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Literal

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import FileResponse, HTMLResponse, Response
from pydantic import BaseModel, Field
from telethon import TelegramClient
from telethon.errors import SessionPasswordNeededError
from telethon.sessions import StringSession
from telethon.tl.functions.channels import GetParticipantsRequest
from telethon.tl.functions.messages import GetDialogsRequest
from telethon.tl.types import (
    ChannelParticipantsAdmins,
    InputPeerChannel,
    InputPeerEmpty,
    PeerChannel,
    User,
)

DATA_DIR = Path(os.environ.get("DATA_DIR", "./data")).resolve()
ACCOUNTS_FILE = DATA_DIR / "accounts.json"
SAVES_FILE = DATA_DIR / "saved_scrapes.json"
GROUP_CACHE_FILE = DATA_DIR / "group_members_cache.json"
AUTH_FILE = DATA_DIR / "auth_config.json"
INDEX_FILE = Path(__file__).resolve().parent / "templates" / "index.html"

ENV_API_ID = int(os.environ.get("API_ID", "0") or "0")
ENV_API_HASH = os.environ.get("API_HASH", "")
ENV_TG_SESSION = os.environ.get("TG_SESSION", "")
ENV_APP_PASSWORD = os.environ.get("APP_PASSWORD", "")

app = FastAPI(title="TG Active Talkers Scraper")

PENDING_LOGINS: dict[str, dict] = {}
ACTIVE_TOKENS: dict[str, float] = {}


def ensure_storage() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    for path, default in [
        (ACCOUNTS_FILE, []),
        (SAVES_FILE, []),
        (GROUP_CACHE_FILE, {}),
    ]:
        if not path.exists():
            path.write_text(json.dumps(default, indent=2), encoding="utf-8")

    if not AUTH_FILE.exists():
        if ENV_APP_PASSWORD:
            cfg = {"enabled": True, "password_hash": hash_password(ENV_APP_PASSWORD)}
        else:
            cfg = {"enabled": False, "password_hash": ""}
        AUTH_FILE.write_text(json.dumps(cfg, indent=2), encoding="utf-8")


def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000)
    return f"{salt}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    if not stored or "$" not in stored:
        return False
    salt, expected = stored.split("$", 1)
    actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000).hex()
    return hmac.compare_digest(actual, expected)


def load_json(path: Path, default):
    ensure_storage()
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def save_json(path: Path, data) -> None:
    ensure_storage()
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")


def get_auth_config() -> dict:
    return load_json(AUTH_FILE, {"enabled": False, "password_hash": ""})


def is_token_valid(token: str) -> bool:
    if not token:
        return False
    exp = ACTIVE_TOKENS.get(token)
    if not exp or exp < time.time():
        ACTIVE_TOKENS.pop(token, None)
        return False
    return True


def require_auth(authorization: str = Header(default=""), x_app_token: str = Header(default="")):
    cfg = get_auth_config()
    if not cfg.get("enabled"):
        return
    token = x_app_token.strip()
    if not token and authorization.lower().startswith("bearer "):
        token = authorization[7:].strip()
    if not is_token_valid(token):
        raise HTTPException(status_code=401, detail="App password required")


def get_accounts() -> list[dict]:
    accounts = load_json(ACCOUNTS_FILE, [])
    if not accounts and ENV_API_ID and ENV_API_HASH and ENV_TG_SESSION:
        accounts = [
            {
                "id": "env_default",
                "label": "Default Env Account",
                "phone": "ENV",
                "api_id": ENV_API_ID,
                "api_hash": ENV_API_HASH,
                "session": ENV_TG_SESSION,
            }
        ]
    return accounts


def get_account_or_404(account_id: str) -> dict:
    for acc in get_accounts():
        if acc["id"] == account_id:
            return acc
    raise HTTPException(status_code=404, detail="Telegram account not found")


def make_client(acc: dict) -> TelegramClient:
    return TelegramClient(StringSession(acc["session"]), int(acc["api_id"]), acc["api_hash"])


def format_time_ago(dt: datetime) -> str:
    now = datetime.now(timezone.utc)
    total_seconds = max(0, int((now - dt).total_seconds()))
    if total_seconds < 60:
        return f"{total_seconds}s ago"
    if total_seconds < 3600:
        return f"{total_seconds // 60}m ago"
    if total_seconds < 86400:
        return f"{total_seconds // 3600}h ago"
    return f"{total_seconds // 86400}d ago"


async def get_admin_ids(client: TelegramClient, entity) -> set[int]:
    admin_ids: set[int] = set()
    try:
        offset = 0
        limit = 200
        while True:
            participants = await client(
                GetParticipantsRequest(
                    channel=entity,
                    filter=ChannelParticipantsAdmins(),
                    offset=offset,
                    limit=limit,
                    hash=0,
                )
            )
            if not participants.users:
                break
            for u in participants.users:
                admin_ids.add(u.id)
            if len(participants.users) < limit:
                break
            offset += len(participants.users)
    except Exception:
        pass
    return admin_ids


async def fetch_group_members_set(
    client: TelegramClient,
    me_id: int,
    chat_map: dict[int, object],
    gid: int,
    access_hash: int | None = None,
    days: int | None = None,
    max_messages: int = 25000,
) -> tuple[dict[int, dict], str | None]:
    cutoff = datetime.now(timezone.utc) - timedelta(days=days) if days else None
    members: dict[int, dict] = {}
    try:
        chat = chat_map.get(gid)
        if chat is not None:
            entity = chat
        elif access_hash is not None:
            entity = InputPeerChannel(gid, access_hash)
        else:
            entity = await client.get_entity(PeerChannel(gid))

        admin_ids = await get_admin_ids(client, entity)
        msg_count = 0
        async for message in client.iter_messages(entity, limit=max_messages):
            if cutoff and (not message.date or message.date < cutoff):
                break
            msg_count += 1
            if msg_count % 2000 == 0:
                await asyncio.sleep(0.3)

            sender = message.sender
            if not isinstance(sender, User):
                continue
            if sender.bot or sender.id == me_id or sender.id in admin_ids:
                continue

            uid = sender.id
            if uid not in members or message.date > members[uid]["raw_date"]:
                full_name = f"{sender.first_name or ''} {sender.last_name or ''}".strip() or "User"
                members[uid] = {
                    "id": uid,
                    "name": full_name,
                    "username": sender.username,
                    "is_premium": bool(getattr(sender, "premium", False)),
                    "raw_date": message.date,
                    "time_ago": format_time_ago(message.date),
                }
        await asyncio.sleep(0.5)
        return members, None
    except Exception as e:
        return {}, f"{gid}: {e}"


class AuthUnlockRequest(BaseModel):
    password: str = ""


class AuthUpdateRequest(BaseModel):
    enabled: bool
    current_password: str = ""
    new_password: str = ""


class StringAccountRequest(BaseModel):
    label: str = ""
    api_id: int
    api_hash: str
    session: str


class SendCodeRequest(BaseModel):
    label: str = ""
    api_id: int
    api_hash: str
    phone: str


class SignInRequest(BaseModel):
    login_id: str
    code: str
    password: str = ""


class GroupRef(BaseModel):
    id: int
    access_hash: int | None = None
    title: str = ""


class ScrapeRequest(BaseModel):
    account_id: str
    groups: list[GroupRef] = Field(..., min_length=1)
    days: int = Field(default=2, ge=1, le=30)
    save_name: str = ""
    exclude_group_id: int | None = None
    exclude_group_hash: int | None = None
    exclude_group_title: str = ""
    scrape_exclude_if_missing: bool = True


class ShortlistSaveRequest(BaseModel):
    source_save_id: str
    section: Literal["all", "premium", "usernames", "ids_only", "shortlist"] = "all"
    user_ids: list[int]
    title: str = ""


class FilterRemoveRequest(BaseModel):
    section: Literal["all", "premium", "usernames", "ids_only", "shortlist"] = "all"
    remove_ids: list[int]


def split_sections(users: list[dict], shortlist_ids: list[int] | None = None) -> dict:
    short_set = set(shortlist_ids or [])
    return {
        "all": users,
        "premium": [u for u in users if u.get("is_premium")],
        "usernames": [u for u in users if u.get("username")],
        "ids_only": [u for u in users if not u.get("username")],
        "shortlist": [u for u in users if int(u["id"]) in short_set],
    }


def render_standalone_html(title: str, users: list[dict], shortlist_ids: list[int]) -> str:
    payload_json = json.dumps(users, ensure_ascii=False).replace("</", "<\\/")
    short_json = json.dumps(list(dict.fromkeys(shortlist_ids)))
    safe_title = re.sub(r"[<>]", "", title or "Scraped Members")
    return f"""<!DOCTYPE html>
<html>
<head>
<meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=1, user-scalable=no">
<title>{safe_title}</title>
<style>
body {{ font-family: sans-serif; background: #0f0f0f; color: #eee; padding: 10px; text-align: center; margin: 0; }}
.msg-picker {{ background: #1e1e1e; padding: 12px; border-radius: 12px; margin-bottom: 12px; border: 1px solid #333; position: sticky; top: 5px; z-index: 100; }}
.row {{ display: flex; gap: 6px; justify-content: center; flex-wrap: wrap; margin: 6px 0; }}
input, button {{ padding: 8px 10px; border-radius: 6px; border: 1px solid #444; background: #2a2a2a; color: #fff; }}
button {{ cursor: pointer; font-weight: bold; }}
.primary {{ background: #ff9800; color: #000; border: none; }}
.tabs {{ display: flex; gap: 6px; justify-content: center; flex-wrap: wrap; margin: 10px 0; }}
.tab-btn {{ background: #1c1c1c; color: #ff9800; border: 1px solid #ff9800; }}
.tab-btn.active {{ background: #ff9800; color: #000; }}
.btn {{ display: flex; align-items: center; justify-content: space-between; width: 95%; padding: 10px 14px; margin: 6px auto; background: #1d1d1d; color: #ff9800; text-decoration: none; border: 2px solid #ff9800; border-radius: 8px; font-size: 17px; font-weight: bold; box-sizing: border-box; }}
.btn.premium-card {{ border-color: #b388ff; color: #e1bee7; }}
.btn b {{ margin-right: 8px; color: #fff; }}
.btn-text {{ overflow: hidden; text-overflow: ellipsis; white-space: nowrap; text-align: left; flex: 1; }}
.time {{ font-size: 13px; color: #bbb; padding-left: 8px; white-space: nowrap; }}
.clicked {{ opacity: 0.3; filter: grayscale(1); }}
.star.active {{ background: #ffd54f; color: #000; }}
</style>
</head>
<body>
<h3>{safe_title}</h3>
<div class="msg-picker">
  <div id="msgs"></div>
  <div class="row">
    <button onclick="addMsg()">+ Msg</button>
    <label><input type="checkbox" id="auto" checked> Auto-Rotate</label>
    <button class="primary" onclick="jump()">Jump</button>
    <input type="number" id="jump_no" placeholder="No." style="width:70px;">
  </div>
</div>
<div class="tabs">
  <button class="tab-btn active" onclick="setTab('all', this)">All</button>
  <button class="tab-btn" onclick="setTab('premium', this)">Premium</button>
  <button class="tab-btn" onclick="setTab('usernames', this)">Usernames</button>
  <button class="tab-btn" onclick="setTab('ids_only', this)">IDs Only</button>
  <button class="tab-btn" onclick="setTab('shortlist', this)">Shortlist</button>
</div>
<div id="list"></div>
<script>
const USERS = {payload_json};
let shortlist = JSON.parse(localStorage.getItem('dl_short') || 'null') || {short_json};
let messages = JSON.parse(localStorage.getItem('dl_msgs') || 'null') || ["heyy dear","hello buddy","hii brother","Hey! Saw you in the group, how are you?"];
let tab = 'all';
function esc(s){{return String(s||'').replace(/[&<>"']/g,m=>({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}}[m]));}}
function renderMsgs(){{const el=document.getElementById('msgs');el.innerHTML=messages.map((m,i)=>`<div class="row"><input value="${{esc(m)}}" onchange="messages[${{i}}]=this.value;localStorage.setItem('dl_msgs',JSON.stringify(messages));"><button onclick="messages.splice(${{i}},1);localStorage.setItem('dl_msgs',JSON.stringify(messages));renderMsgs();">×</button></div>`).join('');}}
function addMsg(){{messages.push('');localStorage.setItem('dl_msgs',JSON.stringify(messages));renderMsgs();}}
function setTab(t,btn){{tab=t;document.querySelectorAll('.tab-btn').forEach(b=>b.classList.remove('active'));btn.classList.add('active');render();}}
function render(){{
  let items=USERS;
  if(tab==='premium')items=USERS.filter(u=>u.is_premium);
  else if(tab==='usernames')items=USERS.filter(u=>u.username);
  else if(tab==='ids_only')items=USERS.filter(u=>!u.username);
  else if(tab==='shortlist')items=USERS.filter(u=>shortlist.includes(u.id));
  const box=document.getElementById('list');box.innerHTML='';
  items.forEach((u,i)=>{{
    const id='clk_'+tab+'_'+u.id;
    const link=u.username?`tg://resolve?domain=${{u.username}}`:`tg://openmessage?user_id=${{u.id}}`;
    const label=u.username?`@${{u.username}}`:u.name;
    const a=document.createElement('a');
    a.className='btn'+(u.is_premium?' premium-card':'')+(localStorage.getItem(id)?' clicked':'');
    a.href='javascript:void(0)';
    a.innerHTML=`<b>${{i+1}}.</b><span class="btn-text">${{esc(label)}}${{u.is_premium?' 👑':''}}</span><span class="time">${{esc(u.time_ago)}}</span>`;
    a.onclick=()=>{{
      a.classList.add('clicked');localStorage.setItem(id,'1');
      const txt=document.getElementById('auto').checked&&messages.length?messages[i%messages.length]:(messages[0]||'');
      const ta=document.createElement('textarea');ta.value=txt;document.body.appendChild(ta);ta.select();document.execCommand('copy');document.body.removeChild(ta);
      window.location.href=link;
    }};
    const star=document.createElement('button');
    star.textContent='★';star.className='star'+(shortlist.includes(u.id)?' active':'');
    star.onclick=(e)=>{{e.stopPropagation();if(shortlist.includes(u.id))shortlist=shortlist.filter(x=>x!==u.id);else shortlist.push(u.id);localStorage.setItem('dl_short',JSON.stringify(shortlist));render();}};
    a.appendChild(star);box.appendChild(a);
  }});
}}
function jump(){{const n=Number(document.getElementById('jump_no').value);const b=document.querySelectorAll('#list .btn')[n-1];if(b)b.scrollIntoView({{behavior:'smooth',block:'center'}});}}
renderMsgs();render();
</script>
</body>
</html>"""


@app.get("/", response_class=HTMLResponse)
async def home():
    if not INDEX_FILE.is_file():
        raise HTTPException(status_code=404, detail="templates/index.html not found")
    return FileResponse(INDEX_FILE)


@app.get("/api/auth/status")
async def auth_status(authorization: str = Header(default=""), x_app_token: str = Header(default="")):
    cfg = get_auth_config()
    token = x_app_token.strip() or (authorization[7:].strip() if authorization.lower().startswith("bearer ") else "")
    enabled = bool(cfg.get("enabled"))
    return {"password_enabled": enabled, "authenticated": (not enabled) or is_token_valid(token)}


@app.post("/api/auth/unlock")
async def auth_unlock(req: AuthUnlockRequest):
    cfg = get_auth_config()
    if not cfg.get("enabled"):
        token = secrets.token_hex(24)
        ACTIVE_TOKENS[token] = time.time() + 86400 * 7
        return {"token": token, "password_enabled": False}
    if not verify_password(req.password, cfg.get("password_hash", "")):
        raise HTTPException(status_code=401, detail="Wrong password")
    token = secrets.token_hex(24)
    ACTIVE_TOKENS[token] = time.time() + 86400 * 7
    return {"token": token, "password_enabled": True}


@app.post("/api/auth/update", dependencies=[Depends(require_auth)])
async def auth_update(req: AuthUpdateRequest):
    cfg = get_auth_config()
    if cfg.get("enabled") and not verify_password(req.current_password, cfg.get("password_hash", "")):
        raise HTTPException(status_code=401, detail="Current password is incorrect")
    if req.enabled:
        if len(req.new_password) < 4:
            raise HTTPException(status_code=400, detail="New password must be at least 4 characters")
        cfg = {"enabled": True, "password_hash": hash_password(req.new_password)}
    else:
        cfg = {"enabled": False, "password_hash": ""}
    save_json(AUTH_FILE, cfg)
    ACTIVE_TOKENS.clear()
    new_token = secrets.token_hex(24)
    ACTIVE_TOKENS[new_token] = time.time() + 86400 * 7
    return {"password_enabled": cfg["enabled"], "token": new_token}


@app.get("/api/accounts", dependencies=[Depends(require_auth)])
async def list_accounts():
    accs = get_accounts()
    return {
        "accounts": [
            {"id": a["id"], "label": a.get("label") or a.get("phone") or a["id"], "phone": a.get("phone", "")}
            for a in accs
        ]
    }


@app.post("/api/accounts/add-session", dependencies=[Depends(require_auth)])
async def add_account_session(req: StringAccountRequest):
    accs = load_json(ACCOUNTS_FILE, [])
    acc_id = f"acc_{secrets.token_hex(6)}"
    entry = {
        "id": acc_id,
        "label": req.label.strip() or f"Account {len(accs) + 1}",
        "phone": "",
        "api_id": int(req.api_id),
        "api_hash": req.api_hash.strip(),
        "session": req.session.strip(),
    }
    accs.append(entry)
    save_json(ACCOUNTS_FILE, accs)
    return {"id": acc_id, "label": entry["label"]}


@app.post("/api/accounts/send-code", dependencies=[Depends(require_auth)])
async def send_code(req: SendCodeRequest):
    client = TelegramClient(StringSession(), int(req.api_id), req.api_hash.strip())
    await client.connect()
    try:
        sent = await client.send_code_request(req.phone.strip())
        login_id = secrets.token_hex(8)
        PENDING_LOGINS[login_id] = {
            "client": client,
            "api_id": int(req.api_id),
            "api_hash": req.api_hash.strip(),
            "phone": req.phone.strip(),
            "phone_code_hash": sent.phone_code_hash,
            "label": req.label.strip() or req.phone.strip(),
            "created": time.time(),
        }
        return {"login_id": login_id}
    except Exception as e:
        await client.disconnect()
        raise HTTPException(status_code=400, detail=str(e))


@app.post("/api/accounts/sign-in", dependencies=[Depends(require_auth)])
async def sign_in_account(req: SignInRequest):
    pending = PENDING_LOGINS.get(req.login_id)
    if not pending:
        raise HTTPException(status_code=404, detail="Login session expired")
    client: TelegramClient = pending["client"]
    try:
        try:
            await client.sign_in(
                phone=pending["phone"],
                code=req.code.strip(),
                phone_code_hash=pending["phone_code_hash"],
            )
        except SessionPasswordNeededError:
            if not req.password:
                raise HTTPException(status_code=400, detail="2FA password required")
            await client.sign_in(password=req.password)

        session_str = client.session.save()
        accs = load_json(ACCOUNTS_FILE, [])
        acc_id = f"acc_{secrets.token_hex(6)}"
        entry = {
            "id": acc_id,
            "label": pending["label"],
            "phone": pending["phone"],
            "api_id": pending["api_id"],
            "api_hash": pending["api_hash"],
            "session": session_str,
        }
        accs.append(entry)
        save_json(ACCOUNTS_FILE, accs)
        PENDING_LOGINS.pop(req.login_id, None)
        await client.disconnect()
        return {"id": acc_id, "label": entry["label"]}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.delete("/api/accounts/{account_id}", dependencies=[Depends(require_auth)])
async def logout_account(account_id: str):
    accs = load_json(ACCOUNTS_FILE, [])
    filtered = [a for a in accs if a["id"] != account_id]
    if len(filtered) == len(accs):
        raise HTTPException(status_code=404, detail="Account not found")
    save_json(ACCOUNTS_FILE, filtered)
    return {"deleted": account_id}


@app.get("/api/groups/{account_id}", dependencies=[Depends(require_auth)])
async def list_groups(account_id: str):
    acc = get_account_or_404(account_id)
    async with make_client(acc) as client:
        result = await client(
            GetDialogsRequest(
                offset_date=None, offset_id=0, offset_peer=InputPeerEmpty(), limit=200, hash=0
            )
        )
        groups = [
            {"id": c.id, "access_hash": getattr(c, "access_hash", None), "title": c.title}
            for c in result.chats
            if getattr(c, "megagroup", False)
        ]
        return {"groups": groups}


@app.post("/api/scrape", dependencies=[Depends(require_auth)])
async def scrape_groups(payload: ScrapeRequest):
    acc = get_account_or_404(payload.account_id)
    all_members: dict[int, dict] = {}
    errors: list[str] = []
    cache = load_json(GROUP_CACHE_FILE, {})

    async with make_client(acc) as client:
        me = await client.get_me()
        dialogs = await client(
            GetDialogsRequest(
                offset_date=None, offset_id=0, offset_peer=InputPeerEmpty(), limit=200, hash=0
            )
        )
        chat_map = {c.id: c for c in dialogs.chats if getattr(c, "megagroup", False)}

        for g in payload.groups:
            members, err = await fetch_group_members_set(
                client, me.id, chat_map, g.id, g.access_hash, days=payload.days
            )
            if err:
                errors.append(err)
            for uid, info in members.items():
                if uid not in all_members or info["raw_date"] > all_members[uid]["raw_date"]:
                    all_members[uid] = info

        excluded_ids: set[int] = set()
        if payload.exclude_group_id is not None:
            ex_key = str(payload.exclude_group_id)
            if ex_key in cache:
                excluded_ids = {int(x) for x in cache[ex_key].get("user_ids", [])}
            elif payload.scrape_exclude_if_missing:
                ex_members, ex_err = await fetch_group_members_set(
                    client,
                    me.id,
                    chat_map,
                    payload.exclude_group_id,
                    payload.exclude_group_hash,
                    days=None,
                )
                if ex_err:
                    errors.append(f"exclude {ex_err}")
                excluded_ids = set(ex_members.keys())
                cache[ex_key] = {
                    "title": payload.exclude_group_title or ex_key,
                    "user_ids": list(excluded_ids),
                    "updated_at": datetime.now(timezone.utc).isoformat(),
                }
                save_json(GROUP_CACHE_FILE, cache)

    if excluded_ids:
        all_members = {uid: u for uid, u in all_members.items() if uid not in excluded_ids}

    sorted_users = sorted(all_members.values(), key=lambda x: x["raw_date"], reverse=True)
    for u in sorted_users:
        u.pop("raw_date", None)

    saves = load_json(SAVES_FILE, [])
    save_id = f"save_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}_{secrets.token_hex(3)}"
    title = payload.save_name.strip() or f"{acc.get('label','Acc')} - {payload.days}d ({len(sorted_users)})"
    record = {
        "id": save_id,
        "title": title,
        "account_id": payload.account_id,
        "days": payload.days,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "excluded_count": len(excluded_ids),
        "shortlist_ids": [],
        "users": sorted_users,
    }
    saves.insert(0, record)
    save_json(SAVES_FILE, saves)

    return {
        "save_id": save_id,
        "title": title,
        "errors": errors,
        "excluded_count": len(excluded_ids),
        "sections": split_sections(sorted_users, []),
        "shortlist_ids": [],
    }


@app.get("/api/saves", dependencies=[Depends(require_auth)])
async def list_saves():
    saves = load_json(SAVES_FILE, [])
    return {
        "saves": [
            {
                "id": s["id"],
                "title": s["title"],
                "created_at": s["created_at"],
                "days": s.get("days", 0),
                "total": len(s.get("users", [])),
                "shortlist_count": len(s.get("shortlist_ids", [])),
            }
            for s in saves
        ]
    }


@app.get("/api/saves/{save_id}", dependencies=[Depends(require_auth)])
async def get_save(save_id: str):
    saves = load_json(SAVES_FILE, [])
    for s in saves:
        if s["id"] == save_id:
            users = s.get("users", [])
            short_ids = s.get("shortlist_ids", [])
            return {
                "id": s["id"],
                "title": s["title"],
                "created_at": s["created_at"],
                "shortlist_ids": short_ids,
                "sections": split_sections(users, short_ids),
            }
    raise HTTPException(status_code=404, detail="Saved scrape not found")


@app.delete("/api/saves/{save_id}", dependencies=[Depends(require_auth)])
async def delete_save(save_id: str):
    saves = load_json(SAVES_FILE, [])
    filtered = [s for s in saves if s["id"] != save_id]
    if len(filtered) == len(saves):
        raise HTTPException(status_code=404, detail="Saved scrape not found")
    save_json(SAVES_FILE, filtered)
    return {"deleted": save_id}


@app.post("/api/saves/shortlist-copy", dependencies=[Depends(require_auth)])
async def create_shortlist_save(req: ShortlistSaveRequest):
    saves = load_json(SAVES_FILE, [])
    source = next((s for s in saves if s["id"] == req.source_save_id), None)
    if not source:
        raise HTTPException(status_code=404, detail="Source scrape not found")
    wanted = set(int(x) for x in req.user_ids)
    filtered_users = [u for u in source.get("users", []) if int(u["id"]) in wanted]
    new_id = f"short_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}_{secrets.token_hex(3)}"
    new_rec = {
        "id": new_id,
        "title": req.title.strip() or f"Shortlist - {source['title']} ({len(filtered_users)})",
        "account_id": source.get("account_id", ""),
        "days": source.get("days", 0),
        "created_at": datetime.now(timezone.utc).isoformat(),
        "excluded_count": 0,
        "shortlist_ids": [int(u["id"]) for u in filtered_users],
        "users": filtered_users,
    }
    saves.insert(0, new_rec)
    save_json(SAVES_FILE, saves)
    return {"id": new_id, "title": new_rec["title"], "total": len(filtered_users)}


@app.post("/api/saves/{save_id}/remove-filtered", dependencies=[Depends(require_auth)])
async def remove_filtered_users(save_id: str, req: FilterRemoveRequest):
    saves = load_json(SAVES_FILE, [])
    for s in saves:
        if s["id"] == save_id:
            remove_set = set(int(x) for x in req.remove_ids)
            users = s.get("users", [])
            if req.section == "all":
                users = [u for u in users if int(u["id"]) not in remove_set]
            elif req.section == "premium":
                users = [u for u in users if not (u.get("is_premium") and int(u["id"]) in remove_set)]
            elif req.section == "usernames":
                users = [u for u in users if not (u.get("username") and int(u["id"]) in remove_set)]
            elif req.section == "ids_only":
                users = [u for u in users if not ((not u.get("username")) and int(u["id"]) in remove_set)]
            elif req.section == "shortlist":
                users = [u for u in users if int(u["id"]) not in remove_set]
            s["users"] = users
            s["shortlist_ids"] = [x for x in s.get("shortlist_ids", []) if int(x) not in remove_set]
            save_json(SAVES_FILE, saves)
            return {"id": save_id, "remaining": len(users), "sections": split_sections(users, s["shortlist_ids"])}
    raise HTTPException(status_code=404, detail="Saved scrape not found")


@app.get("/api/saves/{save_id}/download-html", dependencies=[Depends(require_auth)])
async def download_save_html(save_id: str, section: str = "all"):
    saves = load_json(SAVES_FILE, [])
    rec = next((s for s in saves if s["id"] == save_id), None)
    if not rec:
        raise HTTPException(status_code=404, detail="Saved scrape not found")
    short_ids = rec.get("shortlist_ids", [])
    sections = split_sections(rec.get("users", []), short_ids)
    chosen = sections.get(section, sections["all"])
    html_doc = render_standalone_html(f"{rec['title']} [{section}]", chosen, short_ids)
    safe_name = re.sub(r"[^a-zA-Z0-9_-]+", "_", f"{rec['title']}_{section}")[:60] + ".html"
    return Response(
        content=html_doc,
        media_type="text/html; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{safe_name}"'},
    )
