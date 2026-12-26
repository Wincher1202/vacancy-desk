import os, asyncio, hashlib, logging, uuid
from datetime import datetime, timezone, timedelta
from zoneinfo import ZoneInfo
from base64 import urlsafe_b64encode
from hashlib import sha256
from threading import Thread
from time import sleep
from flask import Flask, request, redirect, url_for, flash, render_template_string, abort
from sqlalchemy import text
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required, current_user
from flask_wtf.csrf import CSRFProtect
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from werkzeug.security import generate_password_hash, check_password_hash
from cryptography.fernet import Fernet, InvalidToken
from telethon import TelegramClient
from telethon.sessions import StringSession
from telethon.errors import SessionPasswordNeededError, FloodWaitError
from telethon.tl.types import Channel, Chat as TgChat
from redis import Redis
from rq import Queue

logging.basicConfig(level=logging.INFO)
TZ = ZoneInfo("Europe/Kyiv")
DB = SQLAlchemy()
LOGIN = LoginManager()
CSRF = CSRFProtect()
LIMITER = Limiter(key_func=get_remote_address, default_limits=[])
PENDING = {}

class User(UserMixin, DB.Model):
    __tablename__ = "vd2_users"
    id = DB.Column(DB.Integer, primary_key=True)
    email = DB.Column(DB.String(255), unique=True, nullable=False)
    password_hash = DB.Column(DB.String(255), nullable=False)
    created_at = DB.Column(DB.DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    last_login_at = DB.Column(DB.DateTime(timezone=True))
    def set_password(self, value): self.password_hash = generate_password_hash(value, method="scrypt")
    def check_password(self, value): return check_password_hash(self.password_hash, value)

class Connection(DB.Model):
    __tablename__ = "vd2_connections"
    id = DB.Column(DB.Integer, primary_key=True)
    user_id = DB.Column(DB.Integer, DB.ForeignKey("vd2_users.id"), unique=True, nullable=False)
    phone_masked = DB.Column(DB.String(40))
    session_encrypted = DB.Column(DB.Text)
    status = DB.Column(DB.String(24), default="disconnected")
    connected_at = DB.Column(DB.DateTime(timezone=True))

class Chat(DB.Model):
    __tablename__ = "vd2_chats"
    id = DB.Column(DB.Integer, primary_key=True)
    connection_id = DB.Column(DB.Integer, DB.ForeignKey("vd2_connections.id"), nullable=False)
    tg_id = DB.Column(DB.BigInteger, nullable=False)
    title = DB.Column(DB.String(255), nullable=False)
    kind = DB.Column(DB.String(30), nullable=False)
    access = DB.Column(DB.String(24), nullable=False)
    selected = DB.Column(DB.Boolean, default=False)
    synced_at = DB.Column(DB.DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    __table_args__ = (DB.UniqueConstraint("connection_id", "tg_id", name="uq_vd2_chat"),)

class Message(DB.Model):
    __tablename__ = "vd2_messages"
    id = DB.Column(DB.Integer, primary_key=True)
    user_id = DB.Column(DB.Integer, DB.ForeignKey("vd2_users.id"), nullable=False)
    title = DB.Column(DB.String(160), nullable=False)
    body = DB.Column(DB.Text, nullable=False)
    parse_mode = DB.Column(DB.String(20), default="html")
    created_at = DB.Column(DB.DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

class Schedule(DB.Model):
    __tablename__ = "vd2_schedules"
    id = DB.Column(DB.Integer, primary_key=True)
    user_id = DB.Column(DB.Integer, DB.ForeignKey("vd2_users.id"), nullable=False)
    message_id = DB.Column(DB.Integer, DB.ForeignKey("vd2_messages.id"), nullable=False)
    interval_seconds = DB.Column(DB.Integer, nullable=False)
    start_at = DB.Column(DB.DateTime(timezone=True), nullable=False)
    end_at = DB.Column(DB.DateTime(timezone=True))
    next_run_at = DB.Column(DB.DateTime(timezone=True), nullable=False)
    status = DB.Column(DB.String(24), default="active")
    paused_reason = DB.Column(DB.String(255))
    message = DB.relationship("Message")
    chat_links = DB.relationship("ScheduleChat", back_populates="schedule", cascade="all, delete-orphan")

class ScheduleChat(DB.Model):
    __tablename__ = "vd2_schedule_chats"
    id = DB.Column(DB.Integer, primary_key=True)
    schedule_id = DB.Column(DB.Integer, DB.ForeignKey("vd2_schedules.id"), nullable=False)
    chat_id = DB.Column(DB.Integer, DB.ForeignKey("vd2_chats.id"), nullable=False)
    schedule = DB.relationship("Schedule", back_populates="chat_links")
    chat = DB.relationship("Chat")
    __table_args__ = (DB.UniqueConstraint("schedule_id", "chat_id", name="uq_vd2_schedule_chat"),)

class Delivery(DB.Model):
    __tablename__ = "vd2_deliveries"
    id = DB.Column(DB.Integer, primary_key=True)
    schedule_id = DB.Column(DB.Integer, DB.ForeignKey("vd2_schedules.id"))
    chat_id = DB.Column(DB.Integer, DB.ForeignKey("vd2_chats.id"))
    message_id = DB.Column(DB.Integer, DB.ForeignKey("vd2_messages.id"))
    status = DB.Column(DB.String(24), default="queued")
    error = DB.Column(DB.Text)
    tg_message_id = DB.Column(DB.BigInteger)
    idempotency_key = DB.Column(DB.String(128), unique=True, nullable=False)
    scheduled_for = DB.Column(DB.DateTime(timezone=True), nullable=False)
    started_at = DB.Column(DB.DateTime(timezone=True))
    created_at = DB.Column(DB.DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    chat = DB.relationship("Chat")
    message = DB.relationship("Message")

class Audit(DB.Model):
    __tablename__ = "vd2_audit"
    id = DB.Column(DB.Integer, primary_key=True)
    user_id = DB.Column(DB.Integer, DB.ForeignKey("vd2_users.id"))
    action = DB.Column(DB.String(80), nullable=False)
    created_at = DB.Column(DB.DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


def create_app():
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=os.getenv("SECRET_KEY", ""),
        SQLALCHEMY_DATABASE_URI=os.getenv("DATABASE_URL", "sqlite:///vacancy_desk_v2.db").replace("postgres://", "postgresql+psycopg://", 1),
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
        SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SECURE=os.getenv("COOKIE_SECURE", "true").lower()=="true",
        SESSION_COOKIE_SAMESITE="Lax", TELEGRAM_API_ID=os.getenv("TELEGRAM_API_ID", ""),
        TELEGRAM_API_HASH=os.getenv("TELEGRAM_API_HASH", ""), SESSION_ENCRYPT_KEY=os.getenv("SESSION_ENCRYPT_KEY", ""),
        REDIS_URL=os.getenv("REDIS_URL", "redis://localhost:6379/0"), ADMIN_EMAIL=os.getenv("ADMIN_EMAIL", "").lower().strip(),
        ADMIN_PASSWORD=os.getenv("ADMIN_PASSWORD", ""), DISPATCH_SPACING_SECONDS=int(os.getenv("DISPATCH_SPACING_SECONDS", "3")),
    )
    if not app.config["SECRET_KEY"]: raise RuntimeError("SECRET_KEY is not configured")
    DB.init_app(app); LOGIN.init_app(app); LOGIN.login_view="login"; CSRF.init_app(app); LIMITER.init_app(app)
    @LOGIN.user_loader
    def load_user(uid): return DB.session.get(User, int(uid))
    with app.app_context():
        DB.create_all()
        if app.config["ADMIN_EMAIL"] and app.config["ADMIN_PASSWORD"] and not User.query.filter_by(email=app.config["ADMIN_EMAIL"]).first():
            u=User(email=app.config["ADMIN_EMAIL"]); u.set_password(app.config["ADMIN_PASSWORD"]); DB.session.add(u); DB.session.commit()
    return app

flask_app = create_app()
# Compatibility with the current Render command; Blueprint switches to Gunicorn after approval.
from a2wsgi import WSGIMiddleware
app = WSGIMiddleware(flask_app)


def enc_session(value):
    secret=flask_app.config["SESSION_ENCRYPT_KEY"]
    if not secret: raise RuntimeError("SESSION_ENCRYPT_KEY is not configured")
    return Fernet(urlsafe_b64encode(sha256(secret.encode()).digest())).encrypt(value.encode()).decode()
def dec_session(value):
    secret=flask_app.config["SESSION_ENCRYPT_KEY"]
    if not secret: raise RuntimeError("SESSION_ENCRYPT_KEY is not configured")
    return Fernet(urlsafe_b64encode(sha256(secret.encode()).digest())).decrypt(value.encode()).decode()
def tg_client(session=""):
    if not flask_app.config["TELEGRAM_API_ID"] or not flask_app.config["TELEGRAM_API_HASH"]: raise RuntimeError("Добавь TELEGRAM_API_ID и TELEGRAM_API_HASH в Render Environment.")
    return TelegramClient(StringSession(session), int(flask_app.config["TELEGRAM_API_ID"]), flask_app.config["TELEGRAM_API_HASH"])
def local_utc(value):
    dt=datetime.fromisoformat(value)
    if dt.tzinfo is None: dt=dt.replace(tzinfo=TZ)
    return dt.astimezone(timezone.utc)
def audit(action): DB.session.add(Audit(user_id=current_user.id, action=action))

async def _send_code(uid, phone):
    client=tg_client(); await client.connect(); sent=await client.send_code_request(phone)
    PENDING[uid]={"client":client,"phone":phone,"hash":sent.phone_code_hash}
async def _finish_login(uid, code, password):
    p=PENDING.get(uid)
    if not p: raise RuntimeError("Код истёк или не запрашивался. Запроси новый.")
    c=p["client"]
    if p.get("twofa"):
        if not password: return None
        await c.sign_in(password=password)
    else:
        try: await c.sign_in(phone=p["phone"], code=code, phone_code_hash=p["hash"])
        except SessionPasswordNeededError:
            p["twofa"]=True
            if not password: return None
            await c.sign_in(password=password)
    if not await c.is_user_authorized(): raise RuntimeError("Telegram не подтвердил авторизацию")
    result=(c.session.save(),p["phone"]); await c.disconnect(); PENDING.pop(uid,None); return result

async def _sync(connection):
    c=tg_client(dec_session(connection.session_encrypted)); await c.connect(); me=await c.get_me(); rows=[]
    try:
        async for d in c.iter_dialogs():
            e=d.entity
            if not isinstance(e,(Channel,TgChat)): continue
            kind="channel" if isinstance(e,Channel) and getattr(e,"broadcast",False) else ("supergroup" if isinstance(e,Channel) else "group")
            if getattr(e,"creator",False): allowed=True
            elif kind=="channel":
                r=getattr(e,"admin_rights",None); allowed=bool(r and getattr(r,"post_messages",False))
            else:
                perm=await c.get_permissions(e,me); allowed=not bool(getattr(perm,"send_messages",False))
            rows.append((int(d.id),d.name or "Без названия",kind,"can_post" if allowed else "read_only"))
        return rows
    finally: await c.disconnect()

async def _send_message(connection, chat, message):
    c=tg_client(dec_session(connection.session_encrypted)); await c.connect()
    try:
        sent=await c.send_message(await c.get_entity(chat.tg_id),message.body,parse_mode=message.parse_mode or None,link_preview=False)
        return int(sent.id)
    finally: await c.disconnect()

TEMPLATE = r'''<!doctype html><html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>VACANCY DESK · {{ title }}</title><style>
:root{color-scheme:dark;--bg:#07111f;--line:rgba(158,195,229,.15);--text:#edf7ff;--muted:#91a9bf;--ice:#8be4ff;--mint:#8df0d0;--red:#ff91a6;--gold:#f4d69b;--shadow:0 22px 70px rgba(0,0,0,.28)}
*{box-sizing:border-box}html{scroll-behavior:smooth}body{margin:0;min-height:100vh;color:var(--text);font:14px Inter,ui-sans-serif,system-ui,-apple-system,"Segoe UI",Arial,sans-serif;background:radial-gradient(ellipse at 12% 4%,rgba(53,129,181,.2),transparent 32%),radial-gradient(ellipse at 90% 15%,rgba(104,115,213,.16),transparent 30%),linear-gradient(145deg,#07111f,#0a1728 55%,#0b1424);background-attachment:fixed;overflow-x:hidden}
body:before{content:"";position:fixed;inset:0;pointer-events:none;opacity:.22;background-image:linear-gradient(rgba(183,224,255,.025) 1px,transparent 1px),linear-gradient(90deg,rgba(183,224,255,.025) 1px,transparent 1px);background-size:44px 44px;mask-image:linear-gradient(to bottom,black,transparent 85%);z-index:-1}
#snowfall{position:fixed;inset:0;width:100%;height:100%;pointer-events:none;z-index:30;opacity:.55}
.layout{display:flex;min-height:100vh}.side{width:252px;background:rgba(7,17,31,.78);backdrop-filter:blur(22px);border-right:1px solid var(--line);padding:26px 17px;position:fixed;inset:0 auto 0 0;z-index:40;box-shadow:12px 0 45px rgba(0,0,0,.12)}
.brand{font-weight:900;letter-spacing:2.5px;font-size:15px;margin:0 0 42px 9px;color:#f1faff}.brand b{color:var(--ice);text-shadow:0 0 24px rgba(139,228,255,.45)}
.nav{display:grid;gap:7px}.nav a{padding:13px 14px;border-radius:12px;color:#9fb4c9;text-decoration:none;border:1px solid transparent;transition:background .22s,border-color .22s,color .22s,transform .22s;display:flex;align-items:center;gap:10px}.nav a:before{content:"";width:7px;height:7px;border-radius:50%;background:#526b82;box-shadow:0 0 0 4px rgba(119,169,203,.08);transition:.2s}.nav a:hover{background:rgba(119,191,232,.08);color:#eaf8ff;transform:translateX(2px)}.nav a.on{background:linear-gradient(110deg,rgba(94,180,226,.2),rgba(111,130,219,.13));border-color:rgba(139,228,255,.19);color:#f1fbff;box-shadow:inset 0 1px rgba(255,255,255,.04)}.nav a.on:before{background:var(--ice);box-shadow:0 0 13px var(--ice)}
.main{margin-left:252px;width:calc(100% - 252px);min-width:0}header{height:78px;border-bottom:1px solid var(--line);display:flex;align-items:center;justify-content:space-between;padding:0 38px;background:rgba(8,19,34,.68);backdrop-filter:blur(18px);position:sticky;top:0;z-index:20}.muted{color:var(--muted)}.content{max-width:1400px;padding:38px 40px 70px;margin:auto}
h1{font-size:clamp(26px,3vw,36px);letter-spacing:-1.1px;margin:8px 0 10px;font-weight:800}h2{font-size:17px;margin:0 0 18px;letter-spacing:-.2px}.eyebrow{font-size:10px;letter-spacing:2px;color:#86b9d5;font-weight:800;text-transform:uppercase}.head{display:flex;justify-content:space-between;align-items:center;gap:18px;margin-bottom:26px}
.panel,.stat{background:linear-gradient(145deg,rgba(18,36,58,.88),rgba(12,26,44,.86));border:1px solid var(--line);border-radius:19px;padding:23px;margin-bottom:17px;box-shadow:var(--shadow);backdrop-filter:blur(18px);animation:rise .5s both}
.grid{display:grid;grid-template-columns:repeat(4,1fr);gap:15px}.stat{position:relative;overflow:hidden;min-height:132px;transition:transform .25s,border-color .25s}.stat:after{content:"";position:absolute;width:150px;height:150px;border-radius:50%;right:-65px;top:-85px;background:radial-gradient(circle,rgba(111,204,239,.18),transparent 70%)}.stat:hover{transform:translateY(-4px);border-color:rgba(139,228,255,.3)}.stat strong{display:block;font-size:31px;margin:13px 0 8px;letter-spacing:-1px}.two{display:grid;grid-template-columns:1fr 1fr;gap:17px}
.btn{border:1px solid rgba(255,255,255,.12);border-radius:11px;background:linear-gradient(120deg,#55bfe5,#638ce9);color:#071522;padding:12px 17px;font-weight:800;cursor:pointer;text-decoration:none;display:inline-flex;align-items:center;justify-content:center;gap:7px;box-shadow:0 8px 25px rgba(69,159,208,.18);transition:transform .2s,filter .2s,box-shadow .2s;font-size:13px}.btn:hover{filter:brightness(1.1);transform:translateY(-2px);box-shadow:0 12px 30px rgba(69,159,208,.28)}.btn:active{transform:translateY(0) scale(.98)}.btn.secondary{background:rgba(111,153,188,.12);color:#d9efff;border-color:rgba(158,195,229,.17);box-shadow:none}.btn.danger{background:rgba(255,105,132,.13);color:#ffb3c1;border-color:rgba(255,145,166,.2);box-shadow:none}
.stack{display:grid;gap:14px}.stack label{display:grid;gap:8px;color:#c4d7e8;font-size:12px;font-weight:650}
input,textarea,select{background:rgba(5,16,29,.72);color:#f1f8ff;border:1px solid rgba(155,195,225,.2);border-radius:11px;padding:13px 14px;width:100%;font:inherit;outline:none;transition:border-color .2s,box-shadow .2s,background .2s}input:focus,textarea:focus,select:focus{border-color:rgba(139,228,255,.65);box-shadow:0 0 0 3px rgba(139,228,255,.1);background:rgba(8,22,39,.95)}input[type=checkbox]{appearance:auto;width:18px;height:18px;padding:0;margin:0;accent-color:#76d9f4;flex:0 0 18px;cursor:pointer}
.btn:disabled{opacity:.42;cursor:not-allowed;transform:none}textarea{min-height:145px;resize:vertical;line-height:1.6}.row{display:flex;align-items:center;gap:13px;border-top:1px solid var(--line);padding:14px 2px;transition:background .2s}.row:hover{background:rgba(124,190,226,.035)}.row .grow{flex:1;min-width:0}.small{font-size:11px}.pill{font-size:10px;border-radius:30px;padding:6px 10px;background:rgba(133,164,195,.14);color:#c8dced;border:1px solid rgba(158,195,229,.1);white-space:nowrap}.sent{background:rgba(62,196,151,.13);color:#8df0d0;border-color:rgba(141,240,208,.16)}.failed,.unknown{background:rgba(255,112,139,.13);color:#ff9caf;border-color:rgba(255,145,166,.16)}.paused{background:rgba(239,193,104,.13);color:#f4d69b;border-color:rgba(244,214,155,.15)}
.flash{padding:13px 16px;background:rgba(43,153,116,.16);border:1px solid rgba(100,220,174,.24);border-radius:12px;margin-bottom:13px;color:#a9f4d4;animation:rise .3s both}.flash.error{background:rgba(199,69,91,.15);color:#ffc0cb;border-color:rgba(255,145,166,.22)}.empty{padding:30px;text-align:center;color:var(--muted)}.chat{display:flex;align-items:center;gap:12px}.chat input{width:18px}.chat small{display:block;color:var(--muted);margin-top:5px}.table-wrap{width:100%;overflow-x:auto;border:1px solid var(--line);border-radius:13px}.schedule-table{min-width:760px}.schedule-table td{vertical-align:middle}.schedule-table td small{display:block;margin-top:5px}.message-details{min-width:190px}.message-details summary{list-style:none;cursor:pointer;width:max-content;max-width:100%}.message-details summary::-webkit-details-marker{display:none}.message-preview{white-space:pre-wrap;overflow-wrap:anywhere;max-width:340px;max-height:260px;overflow:auto;margin-top:10px;padding:13px;border:1px solid var(--line);border-radius:11px;background:rgba(5,16,29,.72);color:#dcecf8;line-height:1.6;font-size:12px}.schedule-table .chat{display:flex;align-items:center;gap:10px}.schedule-table .chat input{width:18px}.schedule-table select,.schedule-table input[type=datetime-local]{min-width:155px;padding:10px;font-size:12px}.schedule-table form{margin:0}.schedule-table tbody tr{transition:background .18s}.schedule-table tbody tr:hover{background:rgba(116,197,235,.055)}.schedule-table td{padding:16px 13px}.schedule-table select{max-width:205px}.schedule-table input[type=datetime-local]{min-width:190px}.schedule-table .chat b{font-size:13px}.schedule-table .chat small{font-weight:450}.schedule-table input[type=checkbox]{width:19px;height:19px}.stack textarea[name=message_body]{min-height:170px;background:linear-gradient(145deg,rgba(5,16,29,.82),rgba(11,28,47,.86));border-color:rgba(139,228,255,.22)}#schedule-form>label:first-of-type input{max-width:620px}#schedule-form .notice{margin:3px 0 0}.table{width:100%;border-collapse:collapse;font-size:12px}.table td,.table th{padding:14px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}.table th{color:#86a4bd;font-size:10px;text-transform:uppercase;letter-spacing:1px}.auth{min-height:100vh;display:grid;place-items:center;padding:20px;background:radial-gradient(ellipse at 50% 0%,rgba(78,169,217,.2),transparent 50%)}.auth .panel{width:min(100%,430px);padding:35px}.actions{display:flex;gap:8px;flex-wrap:wrap}.right{margin-left:auto}.notice{padding:15px 17px;border:1px solid rgba(139,190,231,.18);background:rgba(71,121,166,.1);border-radius:13px;color:#b7d7ed;margin-top:16px;font-size:12px;line-height:1.7}.head p{line-height:1.6}.side form button{min-width:112px}
@keyframes rise{from{opacity:0;transform:translateY(9px)}to{opacity:1;transform:translateY(0)}}@keyframes glow{0%,100%{box-shadow:0 0 18px rgba(139,228,255,.08)}50%{box-shadow:0 0 30px rgba(139,228,255,.2)}}
@media(prefers-reduced-motion:no-preference){.brand b{animation:glow 4s ease-in-out infinite}.panel:hover{border-color:rgba(139,228,255,.19)}}
@media(max-width:1050px){.grid{grid-template-columns:repeat(2,1fr)}.content{padding:28px 24px}}
@media(max-width:850px){.side{width:70px;padding:17px 7px}.brand{font-size:0;margin:0 0 30px}.brand:after{content:'V';font-size:20px}.nav a{font-size:0;text-align:center;justify-content:center;padding:13px}.nav a:before{width:8px;height:8px}.main{margin-left:70px;width:calc(100% - 70px)}header{padding:0 17px}.content{padding:22px 15px}.two{grid-template-columns:1fr}}
@media(max-width:700px){.layout{display:block}.side{position:sticky;inset:0 auto auto;width:100%;height:auto;padding:9px 10px;display:flex;align-items:center;gap:10px;z-index:40;border-right:0;border-bottom:1px solid var(--line)}.brand{font-size:11px;margin:0;white-space:nowrap}.brand:after{display:none}.nav{display:flex;gap:3px;overflow-x:auto;flex:1;scrollbar-width:none}.nav::-webkit-scrollbar{display:none}.nav a{font-size:11px;white-space:nowrap;padding:9px 10px;gap:0}.nav a:before{display:none}.side form{position:static!important;margin:0}.side form button{padding:8px 10px;min-width:0;font-size:11px}.main{margin:0;width:100%}.content{padding:19px 12px 45px}.head{align-items:flex-start;flex-direction:column}.head .actions{flex-wrap:wrap}header{height:61px;padding:0 13px}.panel,.stat{padding:17px;border-radius:15px}.grid{gap:10px}.stat strong{font-size:25px}.table{display:block;overflow-x:auto;white-space:nowrap}}

/* VACANCY DESK UI refresh */
:root{--accent:#78d8f5;--accent-2:#8b9cf4;--panel-border:rgba(158,195,229,.13)}
::selection{background:rgba(120,216,245,.28);color:#fff}
:focus-visible{outline:2px solid var(--ice);outline-offset:3px}
.nav a{min-height:44px}
.panel{border-color:var(--panel-border);box-shadow:0 14px 42px rgba(0,0,0,.19)}
.stat{min-height:124px}
.stat strong{font-variant-numeric:tabular-nums}
.btn{min-height:42px}
input,textarea,select{min-height:44px}
textarea{min-height:130px}
.table-wrap{scrollbar-width:thin;scrollbar-color:rgba(139,228,255,.35) transparent}
@media(max-width:700px){
  body{background-attachment:scroll;padding-bottom:76px}
  #snowfall{display:none}
  .side{height:58px;min-height:58px;padding:0 13px;display:flex;justify-content:space-between;gap:10px;background:rgba(7,17,31,.96)}
  .brand{font-size:12px;letter-spacing:1.7px}
  .side .nav{position:fixed;left:0;right:0;bottom:0;top:auto;width:100%;height:66px;padding:7px 8px max(7px,env(safe-area-inset-bottom));display:flex;align-items:center;justify-content:flex-start;gap:5px;overflow-x:auto;overflow-y:hidden;background:rgba(7,17,31,.97);border-top:1px solid var(--line);backdrop-filter:blur(22px);box-shadow:0 -10px 35px rgba(0,0,0,.28);z-index:80;scrollbar-width:none}
  .side .nav::-webkit-scrollbar{display:none}
  .side .nav a{flex:0 0 auto;min-width:66px;min-height:48px;padding:7px 9px;display:flex;flex-direction:column;justify-content:center;gap:5px;font-size:10px;line-height:1.1;border-radius:11px}
  .side .nav a:before{display:block;width:5px;height:5px;box-shadow:none}
  .side form{position:static!important;margin:0 0 0 auto;flex:0 0 auto}
  .side form button{min-height:34px;padding:7px 10px;font-size:10px}
  .main{margin:0;width:100%}
  header{height:55px;padding:0 14px;gap:8px}
  header .eyebrow{font-size:8px;letter-spacing:1.3px}
  header b{font-size:12px}
  header>span{max-width:44%;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-size:10px}
  .content{padding:16px 12px 28px}
  .head{gap:12px;margin-bottom:17px}
  h1{font-size:25px;line-height:1.15;margin:6px 0 8px}
  h2{font-size:16px;margin-bottom:13px}
  .head p{font-size:12px;margin:0}
  .head>.btn,.head>.actions,.head>form{width:100%}
  .head>.btn{justify-content:center}
  .grid{grid-template-columns:repeat(2,minmax(0,1fr));gap:9px}
  .stat{min-height:104px;padding:13px;border-radius:14px;margin-bottom:0}
  .stat strong{font-size:23px;margin:10px 0 5px}
  .stat .small{font-size:10px}
  .panel{padding:15px;margin-bottom:12px;border-radius:15px}
  .two{grid-template-columns:1fr}
  .actions{gap:7px}
  .actions .btn{flex:1 1 auto}
  .btn{min-height:43px;padding:10px 12px;font-size:12px}
  .stack{gap:12px}
  .stack label{font-size:12px}
  input,textarea,select{font-size:16px;min-height:46px;padding:12px}
  textarea{min-height:125px}
  .row{gap:9px;padding:12px 0}
  .row .pill{font-size:9px;padding:5px 7px}
  .notice{font-size:11px;line-height:1.55;padding:12px}
  .flash{font-size:12px;padding:11px 13px}
  .table-wrap{overflow:visible;border:0}
  .schedule-create{display:block;min-width:0}
  .schedule-create thead{display:none}
  .schedule-create tbody,.schedule-create tr{display:block;width:100%}
  .schedule-create tr{padding:12px;margin:0 0 10px;border:1px solid var(--line);border-radius:13px;background:rgba(5,16,29,.45)}
  .schedule-create td{display:block;padding:7px 2px;border:0;white-space:normal}
  .schedule-create td:before{display:block;color:var(--muted);font-size:10px;text-transform:uppercase;letter-spacing:.7px;margin-bottom:7px}
  .schedule-create td:nth-child(1):before{content:"ЧАТ"}
  .schedule-create td:nth-child(2):before{content:"ИНТЕРВАЛ · МИНУТЫ"}
  .schedule-create td:nth-child(3):before{content:"ПЕРВЫЙ ЗАПУСК · КИЕВ"}
  .schedule-create td input[type=number],.schedule-create td input[type=datetime-local]{width:100%;min-width:0;max-width:none}
  .schedule-create .chat{align-items:center}
  .schedule-list{display:block;min-width:0}
  .schedule-list thead{display:none}
  .schedule-list tbody,.schedule-list tr{display:block;width:100%}
  .schedule-list tr{padding:12px;margin:0 0 10px;border:1px solid var(--line);border-radius:14px;background:rgba(5,16,29,.48)}
  .schedule-list td{display:block;padding:8px 2px;border:0;white-space:normal;overflow-wrap:anywhere}
  .schedule-list td:before{display:block;color:var(--muted);font-size:9px;text-transform:uppercase;letter-spacing:.8px;margin-bottom:5px}
  .schedule-list td:nth-child(1):before{content:"ЧАТ"}
  .schedule-list td:nth-child(2):before{content:"ТЕКСТ ПУБЛИКАЦИИ"}
  .schedule-list td:nth-child(3):before{content:"ИНТЕРВАЛ"}
  .schedule-list td:nth-child(4):before{content:"СЛЕДУЮЩИЙ ЗАПУСК"}
  .schedule-list td:nth-child(5):before{content:"СТАТУС"}
  .schedule-list td:nth-child(6):before{content:"УПРАВЛЕНИЕ"}
  .schedule-list .actions{display:grid;grid-template-columns:1fr 1fr}
  .schedule-list .actions form{min-width:0}
  .schedule-list .actions .btn{width:100%}
  .message-details summary{width:100%;max-width:100%}
  .message-preview{max-width:100%;max-height:180px}
  .table:not(.schedule-table){font-size:11px}
  .table:not(.schedule-table) td,.table:not(.schedule-table) th{padding:10px}
}
@media(max-width:380px){
  .content{padding-left:9px;padding-right:9px}
  .side{padding-left:9px;padding-right:9px}
  .side .nav{gap:2px;padding-left:5px;padding-right:5px}
  .side .nav a{min-width:59px;padding-left:6px;padding-right:6px;font-size:9px}
  .grid{gap:7px}
  .stat{padding:11px}
  .stat strong{font-size:21px}
}
@media(prefers-reduced-motion:reduce){
  *,*:before,*:after{scroll-behavior:auto!important;animation-duration:.01ms!important;animation-iteration-count:1!important;transition-duration:.01ms!important}
}


/* PREMIUM REDESIGN — desktop + mobile */
:root{
 --bg:#080d18;--surface:#101827;--surface-2:#141f31;--surface-3:#19263a;
 --line:rgba(170,190,220,.12);--text:#f4f7fc;--muted:#8f9db2;
 --ice:#a5b4fc;--mint:#75e0c0;--shadow:0 18px 55px rgba(0,0,0,.24);
 --radius:20px;
}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
body{background:#080d18;background-image:radial-gradient(ellipse at 75% -10%,rgba(99,102,241,.13),transparent 38%),radial-gradient(ellipse at 0% 40%,rgba(45,212,191,.055),transparent 32%);background-attachment:fixed;color:var(--text);font-size:14px}
body:before{display:none}
#snowfall{display:none}
.layout{max-width:1600px;margin:0 auto}
.side{width:250px;padding:28px 18px;background:rgba(10,16,29,.94);border-right:1px solid var(--line);box-shadow:none}
.brand{font-size:16px;letter-spacing:2px;margin:0 0 46px 10px}
.brand b{color:#a5b4fc;text-shadow:none}
.nav{gap:6px}
.nav a{min-height:46px;padding:12px 14px;border-radius:13px;color:#a5b1c4;font-size:13px;font-weight:600}
.nav a:before{width:6px;height:6px;background:#53627a;box-shadow:none}
.nav a.on{background:linear-gradient(100deg,rgba(129,140,248,.17),rgba(129,140,248,.055));border-color:rgba(165,180,252,.16);color:#fff;box-shadow:inset 3px 0 #a5b4fc}
.nav a.on:before{background:#a5b4fc;box-shadow:0 0 12px rgba(165,180,252,.7)}
.side form{bottom:22px!important;left:18px;right:18px}
.side form button{width:100%}
.main{margin-left:250px;width:calc(100% - 250px)}
header{height:72px;padding:0 42px;background:rgba(8,13,24,.84);border-bottom:1px solid var(--line)}
header .eyebrow{color:#8e9bb2}
header b{font-size:13px;letter-spacing:.2px}
.content{max-width:1260px;padding:38px 42px 70px}
.eyebrow{color:#a5b4fc;font-size:10px;letter-spacing:1.7px}
h1{font-size:34px;letter-spacing:-1.2px;line-height:1.12;margin:9px 0 10px}
h2{font-size:16px;font-weight:750;letter-spacing:-.2px}
.muted{color:var(--muted)}
.panel,.stat{background:linear-gradient(145deg,rgba(19,29,46,.96),rgba(14,23,38,.96));border:1px solid var(--line);border-radius:var(--radius);box-shadow:var(--shadow);backdrop-filter:blur(14px)}
.panel{padding:26px;margin-bottom:18px}
.stat{padding:22px;min-height:135px}
.stat strong{font-size:32px;letter-spacing:-1px}
.grid{gap:16px}
.two{gap:18px}
.btn{background:linear-gradient(120deg,#a5b4fc,#818cf8);color:#111827;border:0;border-radius:12px;min-height:44px;padding:12px 18px;font-size:12px;font-weight:800;box-shadow:0 7px 22px rgba(129,140,248,.17)}
.btn:hover{filter:brightness(1.08);transform:translateY(-1px);box-shadow:0 10px 28px rgba(129,140,248,.24)}
.btn.secondary{background:rgba(148,163,184,.09);border:1px solid var(--line);color:#dce5f3;box-shadow:none}
.btn.danger{background:rgba(251,113,133,.1);border:1px solid rgba(251,113,133,.18);color:#fda4af;box-shadow:none}
input,textarea,select{background:#0b1322;border:1px solid rgba(170,190,220,.16);border-radius:12px;color:#f4f7fc;min-height:46px;padding:12px 14px}
input:focus,textarea:focus,select:focus{border-color:rgba(165,180,252,.65);box-shadow:0 0 0 3px rgba(129,140,248,.12)}
textarea{line-height:1.65}
.stack{gap:15px}
.stack label{color:#c7d1e0;font-size:12px}
.row{border-color:var(--line);padding:15px 4px}
.pill{border:1px solid var(--line);background:rgba(148,163,184,.09);color:#cbd5e1;padding:6px 10px;font-size:10px}
.sent{background:rgba(52,211,153,.1);color:#6ee7b7;border-color:rgba(52,211,153,.16)}
.failed,.unknown{background:rgba(251,113,133,.1);color:#fda4af}
.paused{background:rgba(251,191,36,.1);color:#fcd34d}
.notice{background:rgba(129,140,248,.07);border:1px solid rgba(165,180,252,.14);border-radius:14px;color:#b9c5d8;padding:15px 17px}
.flash{border-radius:13px}
.table-wrap{border:1px solid var(--line);border-radius:14px}
.table{font-size:12px}
.table td,.table th{border-color:var(--line);padding:14px}
.table th{color:#8e9bb2}
.schedule-table td{padding:15px 12px}
.message-preview{background:#0b1322;border-color:var(--line);border-radius:12px}
.auth{background:radial-gradient(ellipse at 50% 0%,rgba(129,140,248,.14),transparent 48%),#080d18}
.auth .panel{border-radius:24px;padding:36px}
@media(max-width:1050px){
 .content{padding:30px 25px 55px}
 .grid{grid-template-columns:repeat(2,minmax(0,1fr))}
}
@media(max-width:700px){
 html,body{width:100%;min-width:320px;background:#080d18;background-attachment:scroll}
 body{padding-bottom:0}
 .layout{display:flex;flex-direction:column;min-height:100dvh}
 .side{position:sticky;top:0;inset:auto;width:100%;height:58px;min-height:58px;padding:0 15px;display:flex;align-items:center;justify-content:space-between;gap:12px;border:0;border-bottom:1px solid var(--line);background:rgba(8,13,24,.97);backdrop-filter:blur(18px);z-index:60}
 .brand{font-size:13px;letter-spacing:1.7px;margin:0;white-space:nowrap}
 .side .nav{position:static;display:flex;flex:1;align-items:center;justify-content:flex-end;gap:5px;overflow:visible}
 .side .nav a{display:none}
 .side .nav a.on{display:flex;min-height:34px;padding:8px 11px;font-size:11px;border-radius:10px;box-shadow:none;white-space:nowrap}
 .side .nav a.on:before{display:none}
 .side form{position:static!important;inset:auto!important;margin:0;flex:0 0 auto}
 .side form button{width:auto;min-height:34px;padding:7px 10px;font-size:10px}
 .main{width:100%;margin:0;min-width:0}
 header{height:54px;padding:0 15px;position:relative;top:auto}
 header .eyebrow{font-size:8px;letter-spacing:1.1px}
 header b{font-size:12px}
 header>span{font-size:10px;max-width:46%;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
 .content{width:100%;max-width:none;padding:20px 14px 38px;margin:0}
 .head{display:flex;flex-direction:column;align-items:stretch;gap:14px;margin-bottom:18px}
 .head>div{min-width:0}
 h1{font-size:27px;line-height:1.12;letter-spacing:-.8px;margin:7px 0 8px}
 h2{font-size:15px;margin-bottom:12px}
 .head p{font-size:12px;line-height:1.55;margin:0}
 .head>.btn,.head>form,.head>.actions{width:100%}
 .head>.btn{justify-content:center}
 .grid{grid-template-columns:repeat(2,minmax(0,1fr));gap:10px}
 .stat{padding:15px;min-height:112px;border-radius:16px;margin:0}
 .stat strong{font-size:25px;margin:12px 0 7px}
 .stat .small{font-size:10px;line-height:1.4}
 .panel{padding:17px;border-radius:17px;margin-bottom:13px}
 .two{grid-template-columns:1fr;gap:12px}
 .btn{min-height:44px;padding:11px 13px;font-size:12px}
 .actions{display:flex;gap:8px;flex-wrap:wrap}
 .actions .btn{flex:1 1 auto}
 .stack{gap:13px}
 .stack label{font-size:12px;gap:7px}
 input,textarea,select{width:100%;min-height:46px;padding:12px;font-size:16px;border-radius:12px}
 textarea{min-height:125px}
 .row{gap:10px;padding:13px 1px}
 .row .grow{overflow-wrap:anywhere}
 .chat .pill{white-space:normal;text-align:center;max-width:116px}
 .notice{font-size:11px;line-height:1.55;padding:13px}
 .flash{font-size:12px;padding:12px}
 .table-wrap{overflow:visible;border:0;border-radius:0}
 .schedule-create,.schedule-list{display:block;min-width:0;width:100%}
 .schedule-create thead,.schedule-list thead{display:none}
 .schedule-create tbody,.schedule-create tr,.schedule-list tbody,.schedule-list tr{display:block;width:100%}
 .schedule-create tr,.schedule-list tr{margin:0 0 11px;padding:13px;border:1px solid var(--line);border-radius:15px;background:linear-gradient(145deg,#111b2b,#0d1625)}
 .schedule-create td,.schedule-list td{display:block;width:100%;padding:8px 1px;border:0;white-space:normal;overflow-wrap:anywhere}
 .schedule-create td:before,.schedule-list td:before{display:block;color:#8190a8;font-size:9px;font-weight:800;letter-spacing:1px;margin-bottom:7px}
 .schedule-create td:nth-child(1):before{content:"ЧАТ"}
 .schedule-create td:nth-child(2):before{content:"ИНТЕРВАЛ · МИНУТЫ"}
 .schedule-create td:nth-child(3):before{content:"ПЕРВЫЙ ЗАПУСК · КИЕВ"}
 .schedule-create td input[type=number],.schedule-create td input[type=datetime-local]{width:100%;min-width:0;max-width:none}
 .schedule-create td .chat{align-items:center}
 .schedule-list td:nth-child(1):before{content:"ЧАТ"}
 .schedule-list td:nth-child(2):before{content:"ТЕКСТ ПУБЛИКАЦИИ"}
 .schedule-list td:nth-child(3):before{content:"ИНТЕРВАЛ"}
 .schedule-list td:nth-child(4):before{content:"СЛЕДУЮЩИЙ ЗАПУСК"}
 .schedule-list td:nth-child(5):before{content:"СТАТУС"}
 .schedule-list td:nth-child(6):before{content:"ДЕЙСТВИЯ"}
 .schedule-list .actions{display:grid;grid-template-columns:1fr 1fr;gap:7px}
 .schedule-list .actions form{min-width:0}
 .schedule-list .actions .btn{width:100%;padding:9px 6px;font-size:11px}
 .message-details summary{width:100%;max-width:100%;justify-content:center}
 .message-preview{max-width:100%;max-height:180px;font-size:11px}
 .table:not(.schedule-table){display:block;overflow-x:auto;white-space:nowrap}
 .auth{padding:16px;min-height:100dvh}
 .auth .panel{width:100%;padding:23px;border-radius:20px}
 .empty{padding:22px 10px;font-size:12px}
}
@media(max-width:370px){
 .content{padding-left:10px;padding-right:10px}
 .side{padding:0 10px}
 .brand{font-size:11px}
 .side .nav a.on{padding:7px 8px}
 .side form button{padding:6px 8px}
 .grid{gap:8px}
 .stat{padding:12px;min-height:105px}
 .stat strong{font-size:22px}
}
@media(prefers-reduced-motion:reduce){
 *,*:before,*:after{scroll-behavior:auto!important;animation:none!important;transition:none!important}
}

</style></head><body><canvas id="snowfall" aria-hidden="true"></canvas>{% if page=='login' %}<div class="auth"><div class="panel"><div class="brand">VACANCY <b>DESK</b></div><div class="eyebrow">PRIVATE WORKSPACE</div><h1>Вход в приложение</h1><p class="muted">Доступ только для владельца.</p><form method="post" class="stack"><input type="hidden" name="csrf_token" value="{{ csrf_token() }}"><label>Email<input type="email" name="email" required></label><label>Пароль<input type="password" name="password" required></label><button class="btn">Войти →</button></form></div></div>{% else %}<div class="layout"><aside class="side"><div class="brand">VACANCY <b>DESK</b></div><nav class="nav">{% for key,label in [('dashboard','Обзор'),('telegram','Telegram'),('chats','Чаты'),('send','Отправка'),('schedules','Автопубликации'),('history','История'),('settings','Настройки')] %}<a class="{{ 'on' if page==key else '' }}" href="{{ url_for(key) }}">{{ label }}</a>{% endfor %}</nav><form method="post" action="{{ url_for('logout') }}" style="position:absolute;bottom:25px"><input type="hidden" name="csrf_token" value="{{ csrf_token() }}"><button class="btn secondary">Выйти</button></form></aside><main class="main"><header><div><div class="eyebrow">PERSONAL TELEGRAM PUBLISHER</div><b>{{ title }}</b></div><span class="muted small">{{ current_user.email }}</span></header><div class="content">{% endif %}
{% with fs=get_flashed_messages(with_categories=true) %}{% for cat,msg in fs %}<div class="flash {{ 'error' if cat=='error' else '' }}">{{ msg }}</div>{% endfor %}{% endwith %}
{% if page=='dashboard' %}<div class="head"><div><div class="eyebrow">OVERVIEW / TODAY</div><h1>Панель публикаций</h1><p class="muted">Управление твоими Telegram-каналами и группами.</p></div><a class="btn" href="{{ url_for('schedules') }}">＋ Новое расписание</a></div><div class="grid"><div class="stat">Доступные чаты<strong>{{ chat_count }}</strong><span class="muted small">с правом публикации</span></div><div class="stat">Активные расписания<strong>{{ active_count }}</strong></div><div class="stat">Telegram<strong>{{ 'ONLINE' if connected else 'OFFLINE' }}</strong></div><div class="stat">Последние записи<strong>{{ log_count }}</strong></div></div><div class="panel"><h2>Быстрый старт</h2><p class="muted">1. Подключи Telegram → 2. Синхронизируй чаты → 3. Создай автопубликацию → 4. Выбери чаты и время.</p></div>
{% elif page=='telegram' %}<div class="head"><div><div class="eyebrow">ACCOUNT CONNECTION</div><h1>Личный Telegram</h1><p class="muted">Код и пароль 2FA вводятся только в этом приложении.</p></div><span class="pill {{ 'sent' if conn and conn.status=='connected' else 'paused' }}">{{ 'Подключён' if conn and conn.status=='connected' else 'Не подключён' }}</span></div><div class="panel" style="max-width:650px">{% if conn and conn.status=='connected' %}<h2>Telegram подключён</h2><p class="muted">{{ conn.phone_masked }}</p><form method="post" onsubmit="return confirm('Отключить Telegram?')"><input type="hidden" name="csrf_token" value="{{ csrf_token() }}"><button class="btn danger" name="action" value="disconnect">Отключить</button></form>{% else %}<h2>Шаг 1. Запросить код</h2><form method="post" class="stack"><input type="hidden" name="csrf_token" value="{{ csrf_token() }}"><input type="hidden" name="action" value="send_code"><label>Номер телефона<input name="phone" placeholder="+380XXXXXXXXX" required></label><button class="btn">Запросить код</button></form><hr style="border-color:var(--line);margin:22px 0"><h2>Шаг 2. Подтвердить</h2><form method="post" class="stack"><input type="hidden" name="csrf_token" value="{{ csrf_token() }}"><input type="hidden" name="action" value="verify"><label>Код Telegram<input name="code" inputmode="numeric"></label><label>Пароль 2FA (если включён)<input type="password" name="password"></label><button class="btn secondary">Подтвердить вход</button></form>{% endif %}</div><div class="notice">Сессия хранится зашифрованной в PostgreSQL. Не передавай код, 2FA-пароль или сессию. После отключения проверь Telegram → Настройки → Устройства.</div>
{% elif page=='chats' %}<div class="head"><div><div class="eyebrow">DESTINATIONS</div><h1>Чаты и каналы</h1><p class="muted">Выбирай только места, где у тебя есть право писать.</p></div><form method="post"><input type="hidden" name="csrf_token" value="{{ csrf_token() }}"><button class="btn secondary" name="action" value="sync">↻ Синхронизировать</button></form></div><form method="post"><input type="hidden" name="csrf_token" value="{{ csrf_token() }}"><div class="panel"><div class="head"><h2>Список чатов ({{ chats|length }})</h2><div class="actions"><button type="button" class="btn secondary" onclick="toggleChecks('chat_ids',true)">Выбрать все</button><button type="button" class="btn secondary" onclick="toggleChecks('chat_ids',false)">Снять все</button><button class="btn">Сохранить выбор</button></div></div>{% for c in chats %}<label class="row chat"><input type="checkbox" name="chat_ids" value="{{ c.id }}" {% if c.selected %}checked{% endif %} {% if c.access!='can_post' %}disabled{% endif %}><span class="grow"><b>{{ c.title }}</b><small>{{ c.kind }} · {{ c.tg_id }}</small></span><span class="pill {{ 'sent' if c.access=='can_post' else 'failed' }}">{{ 'Можно публиковать' if c.access=='can_post' else 'Нет прав' }}</span></label>{% else %}<div class="empty">Нажми «Синхронизировать».</div>{% endfor %}</div></form>
{% elif page=='send' %}<div class="head"><div><div class="eyebrow">QUICK PUBLISH</div><h1>Новая отправка</h1><p class="muted">Выбери сохранённые чаты, напиши текст и отправь один раз.</p></div></div><div class="panel"><form method="post" class="stack"><input type="hidden" name="csrf_token" value="{{ csrf_token() }}"><label>Текст сообщения<textarea name="body" required maxlength="4000" placeholder="Вставь текст публикации…"></textarea></label><div class="head"><h2>Куда отправить</h2><div class="actions"><button type="button" class="btn secondary" onclick="toggleChecks('send_chat_ids',true)">Выбрать все</button><button type="button" class="btn secondary" onclick="toggleChecks('send_chat_ids',false)">Снять все</button></div></div>{% for c in chats %}<label class="row chat"><input type="checkbox" name="send_chat_ids" value="{{ c.id }}" checked><span class="grow"><b>{{ c.title }}</b><small>{{ c.kind }}</small></span><span class="pill sent">Можно публиковать</span></label>{% else %}<div class="empty">Нет выбранных чатов. Сначала открой «Чаты» и сохрани выбор.</div>{% endfor %}<button class="btn" {% if not chats %}disabled{% endif %}>Отправить выбранным чатам</button></form></div><div class="notice">Отправляй только в чаты, где у тебя есть разрешение на публикацию и где такие сообщения ожидаемы. За один запуск можно выбрать до 10 чатов; отправка идёт последовательно.</div>
{% elif page=='schedules' %}
<div class="head">
  <div><div class="eyebrow">PUBLICATION CONTROL</div><h1>Автопубликации</h1><p class="muted">Один чат — одно действующее расписание. Занятые чаты отмечены галочкой и не дублируются.</p></div>
  <form method="post" action="{{ url_for('stop_all_schedules') }}" onsubmit="return confirm('Остановить все активные автопубликации?')"><input type="hidden" name="csrf_token" value="{{ csrf_token() }}"><button class="btn secondary">■ Остановить всё</button></form>
</div>
<div class="panel">
  <h2>Создать автопубликацию</h2>
  {% if not chats %}
    <p class="muted">Подключи Telegram и синхронизируй список чатов в разделе «Чаты».</p>
  {% else %}
  <form method="post" class="stack" id="schedule-form">
    <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
    <label>Текст публикации <textarea name="message_body" maxlength="4000" rows="5" placeholder="Введи текст, который будет опубликован..." required></textarea></label>
    <label>Форматирование
      <select name="parse_mode"><option value="html">HTML</option><option value="md">Markdown</option><option value="">Обычный текст</option></select>
    </label>
    <div class="head" style="margin:8px 0 0"><div><h2 style="margin:0">Чаты для автопубликации</h2><p class="muted small">Все синхронизированные чаты с правом публикации. У каждого — собственный интервал и время старта.</p></div><div class="actions"><button type="button" class="btn secondary" onclick="toggleChecks('chat_ids',true)">Выбрать свободные</button><button type="button" class="btn secondary" onclick="toggleChecks('chat_ids',false)">Снять выбор</button></div></div>
    <div class="notice" style="margin-top:0">Интервал по умолчанию — <b>5 минут</b>. Уже занятые активными или приостановленными расписаниями чаты отмечены галочкой и недоступны для повторного добавления.</div>
  <div class="table-wrap"><table class="table schedule-table schedule-create">
      <thead><tr><th>Выбрать чат</th><th>Интервал</th><th>Первый запуск (Киев)</th></tr></thead>
      <tbody>
      {% for c in chats %}
      <tr>
        <td><label class="chat"><input type="checkbox" name="chat_ids" value="{{ c.id }}" {% if c.id in occupied_chat_ids %}checked disabled{% endif %}><span><b>{{ c.title }}</b><small>{{ c.kind }} · доступ разрешён</small></span>{% if c.id in occupied_chat_ids %}<span class="pill paused">Уже в расписании</span>{% else %}<span class="pill sent">Свободен</span>{% endif %}</label></td>
        <td>
          <input type="number" name="interval_{{ c.id }}" min="0" max="10080" step="1" value="5" list="interval-hints-{{ c.id }}" inputmode="numeric" aria-label="Интервал публикации в минутах для {{ c.title }}" {% if c.id in occupied_chat_ids %}disabled{% endif %} required>
          <datalist id="interval-hints-{{ c.id }}">
            <option value="0" label="Один раз"></option><option value="1" label="1 минута"></option><option value="5" label="5 минут"></option><option value="10" label="10 минут"></option><option value="20" label="20 минут"></option><option value="30" label="30 минут"></option><option value="40" label="40 минут"></option><option value="50" label="50 минут"></option><option value="60" label="1 час"></option><option value="90" label="1 ч 30 мин"></option><option value="120" label="2 часа"></option><option value="180" label="3 часа"></option><option value="240" label="4 часа"></option><option value="360" label="6 часов"></option><option value="720" label="12 часов"></option><option value="1440" label="1 сутки"></option>
          </datalist>
          <small class="muted">Минуты · подсказки: 1, 5, 10, 20, 30, 40, 50, 60. 0 — один раз.</small>
        </td>
        <td><input type="datetime-local" name="start_{{ c.id }}" aria-label="Время первого запуска для {{ c.title }}" {% if c.id in occupied_chat_ids %}disabled{% endif %}><small class="muted">Пусто — начать сразу</small></td>
      </tr>
      {% endfor %}
      </tbody>
    </table></div>
    <div class="notice">У каждого чата отдельное расписание. Разные чаты могут публиковать по своим графикам; один чат нельзя добавить в две действующие кампании. Используй автопубликацию только там, где такие сообщения ожидаемы и разрешены.</div>
    <button class="btn" {% if not chats or (chats|length == occupied_chat_ids|length) %}disabled{% endif %}>Сохранить автопубликации →</button>
  </form>
  {% endif %}
</div>
<div class="panel">
  <div class="head"><div><h2>Таблица кампаний</h2><p class="muted small">Активные и приостановленные кампании занимают чат. Чтобы освободить его, останови и удали расписание.</p></div><span class="pill">{{ schedules|length }} настроек</span></div>
  <div class="table-wrap"><table class="table schedule-table schedule-list">
    <thead><tr><th>Чат</th><th>Публикация</th><th>Интервал</th><th>Следующий запуск</th><th>Статус</th><th>Действие</th></tr></thead>
    <tbody>
    {% for s in schedules %}
      {% for link in s.chat_links %}
      <tr>
        <td><b>{{ link.chat.title if link.chat else 'Чат удалён' }}</b></td>
        <td><details class="message-details"><summary class="btn secondary">Посмотреть текст</summary><div class="message-preview">{{ s.message.body if s.message else 'Текст недоступен' }}</div></details></td>
        <td>{% if s.interval_seconds==0 %}Один раз{% else %}Каждые {{ s.interval_seconds//60 }} мин{% endif %}</td>
        <td>{{ s.next_run_at|kyivtime }}<small class="muted">Киев</small></td>
        <td><span class="pill {{ s.status }}">{{ {'active':'Активно','paused':'Пауза','completed':'Завершено'}.get(s.status,s.status) }}</span>{% if s.paused_reason %}<small class="muted">{{ s.paused_reason }}</small>{% endif %}</td>
        <td><div class="actions">{% if s.status!='completed' %}<form method="post" action="{{ url_for('schedule_action',sid=s.id,action='pause' if s.status=='active' else 'resume') }}"><input type="hidden" name="csrf_token" value="{{ csrf_token() }}"><button class="btn secondary">{{ 'Остановить' if s.status=='active' else 'Продолжить' }}</button></form>{% endif %}<form method="post" action="{{ url_for('schedule_action',sid=s.id,action='delete') }}" onsubmit="return confirm('Удалить расписание этой группы? История отправок останется.')"><input type="hidden" name="csrf_token" value="{{ csrf_token() }}"><button class="btn secondary">Удалить</button></form></div></td>
      </tr>
      {% endfor %}
    {% else %}
      <tr><td colspan="6" class="empty">Пока нет кампаний. Настрой первый запуск выше.</td></tr>
    {% endfor %}
    </tbody>
  </table></div>
</div>
<div class="notice">Публикации выполняются только в чатах, где у аккаунта есть подтверждённое право отправки и где такие объявления ожидаемы. Интервалы сохраняются отдельно. При ограничениях Telegram очередь приостанавливается; неизвестный результат автоматически не дублируется.</div>
{% elif page=='history' %}<div class="head"><div><div class="eyebrow">DELIVERY LOG</div><h1>История публикаций</h1></div><form method="get"><select name="status" onchange="this.form.submit()"><option value="">Все статусы</option>{% for x in ['queued','in_progress','sent','failed','paused','unknown'] %}<option {% if status==x %}selected{% endif %}>{{ x }}</option>{% endfor %}</select></form></div><div class="panel"><table class="table"><tr><th>Чат</th><th>Сообщение</th><th>Время</th><th>Статус</th><th>Ошибка</th></tr>{% for l in logs %}<tr><td>{{ l.chat.title if l.chat else '—' }}</td><td>{{ (l.message.body[:90] ~ ('…' if l.message.body|length > 90 else '')) if l.message else '—' }}</td><td>{{ l.created_at|kyivtime }}</td><td><span class="pill {{ l.status }}">{{ l.status }}</span></td><td>{{ l.error or '—' }}</td></tr>{% else %}<tr><td colspan="5" class="empty">История пуста.</td></tr>{% endfor %}</table></div>
{% elif page=='settings' %}<div class="head"><div><div class="eyebrow">SECURITY</div><h1>Настройки</h1></div></div><div class="panel" style="max-width:650px"><h2>Сменить пароль</h2><form method="post" class="stack"><input type="hidden" name="csrf_token" value="{{ csrf_token() }}"><label>Текущий пароль<input type="password" name="old_password" required></label><label>Новый пароль (минимум 12 символов)<input type="password" name="new_password" minlength="12" required></label><button class="btn">Обновить пароль</button></form></div>{% endif %}
{% if page!='login' %}</div></main></div>{% endif %}<script>
function toggleChecks(name,value){Array.from(document.getElementsByName(name)).forEach(el=>{if(!el.disabled)el.checked=value;});}
(function(){const canvas=document.getElementById('snowfall');if(!canvas||window.matchMedia('(prefers-reduced-motion: reduce)').matches)return;const ctx=canvas.getContext('2d');if(!ctx)return;let flakes=[],w=0,h=0,last=0;const count=Math.min(65,Math.floor(window.innerWidth/19));function resize(){w=window.innerWidth;h=window.innerHeight;canvas.width=w*devicePixelRatio;canvas.height=h*devicePixelRatio;canvas.style.width=w+'px';canvas.style.height=h+'px';ctx.setTransform(devicePixelRatio,0,0,devicePixelRatio,0,0);flakes=Array.from({length:count},()=>({x:Math.random()*w,y:Math.random()*h,r:.6+Math.random()*1.8,v:.25+Math.random()*.55,s:Math.random()*1.1-.55,a:.18+Math.random()*.42}));}function draw(t){if(t-last<32){requestAnimationFrame(draw);return;}last=t;ctx.clearRect(0,0,w,h);for(const f of flakes){ctx.beginPath();ctx.fillStyle='rgba(211,240,255,'+f.a+')';ctx.arc(f.x,f.y,f.r,0,Math.PI*2);ctx.fill();f.y+=f.v;f.x+=f.s;if(f.y>h+5){f.y=-5;f.x=Math.random()*w;}if(f.x<-5)f.x=w+5;if(f.x>w+5)f.x=-5;}requestAnimationFrame(draw);}resize();window.addEventListener('resize',resize,{passive:true});requestAnimationFrame(draw);})();
</script></body></html>'''

@flask_app.template_filter("kyivtime")
def kyivtime(value):
    if not value: return "—"
    if value.tzinfo is None: value=value.replace(tzinfo=timezone.utc)
    return value.astimezone(TZ).strftime("%d.%m.%Y %H:%M")

def page(name,title,**kwargs): return render_template_string(TEMPLATE,page=name,title=title,**kwargs)

@flask_app.get("/healthz")
@flask_app.get("/health")
def health():
    try: DB.session.execute(text("SELECT 1")); return {"status":"ok"}
    except Exception: return {"status":"degraded"},503

@flask_app.route("/login",methods=["GET","POST"])
@LIMITER.limit("5 per 15 minutes",methods=["POST"])
def login():
    if current_user.is_authenticated: return redirect(url_for("dashboard"))
    if request.method=="POST":
        u=User.query.filter_by(email=request.form.get("email","").strip().lower()).first()
        if u and u.check_password(request.form.get("password","")):
            u.last_login_at=datetime.now(timezone.utc); DB.session.commit(); login_user(u); return redirect(url_for("dashboard"))
        flash("Неверный email или пароль.","error")
    return page("login","Вход")

@flask_app.post("/logout")
@login_required
def logout(): logout_user(); return redirect(url_for("login"))

@flask_app.get("/")
@flask_app.get("/dashboard")
@login_required
def dashboard():
    conn=Connection.query.filter_by(user_id=current_user.id).first()
    return page("dashboard","Обзор",chat_count=Chat.query.join(Connection).filter(Connection.user_id==current_user.id,Chat.access=="can_post").count(),active_count=Schedule.query.filter_by(user_id=current_user.id,status="active").count(),connected=bool(conn and conn.status=="connected"),log_count=Delivery.query.count())

@flask_app.route("/telegram",methods=["GET","POST"])
@login_required
def telegram():
    conn=Connection.query.filter_by(user_id=current_user.id).first()
    if request.method=="POST":
        action=request.form.get("action")
        try:
            if action=="send_code":
                old=PENDING.pop(current_user.id,None)
                if old: asyncio.run(old["client"].disconnect())
                phone=request.form.get("phone","").strip()
                if not phone.startswith("+"): raise ValueError("Номер нужен в международном формате +380…")
                asyncio.run(_send_code(current_user.id,phone)); flash("Код запрошен в Telegram.")
            elif action=="verify":
                result=asyncio.run(_finish_login(current_user.id,request.form.get("code",""),request.form.get("password") or None))
                if not result: flash("Введи облачный пароль 2FA и подтверди вход.")
                else:
                    session,phone=result
                    if not conn: conn=Connection(user_id=current_user.id); DB.session.add(conn)
                    conn.phone_masked=phone[:3]+"••••"+phone[-2:]; conn.session_encrypted=enc_session(session); conn.status="connected"; conn.connected_at=datetime.now(timezone.utc); DB.session.commit(); flash("Личный Telegram подключён.")
            elif action=="disconnect" and conn:
                try:
                    async def revoke():
                        c=tg_client(dec_session(conn.session_encrypted)); await c.connect(); await c.log_out(); await c.disconnect()
                    asyncio.run(revoke())
                except Exception: pass
                conn.session_encrypted=None; conn.status="disconnected"; DB.session.commit(); flash("Локальная сессия удалена. Проверь отзыв в Telegram → Устройства.")
        except Exception as e: flash("Ошибка Telegram: "+str(e)[:220],"error")
    return page("telegram","Telegram",conn=conn)

@flask_app.route("/chats",methods=["GET","POST"])
@login_required
def chats():
    conn=Connection.query.filter_by(user_id=current_user.id,status="connected").first()
    if not conn: flash("Сначала подключи Telegram.","error"); return redirect(url_for("telegram"))
    if request.method=="POST":
        if request.form.get("action")=="sync":
            try:
                for tg_id,title,kind,access in asyncio.run(_sync(conn)):
                    c=Chat.query.filter_by(connection_id=conn.id,tg_id=tg_id).first()
                    if not c: c=Chat(connection_id=conn.id,tg_id=tg_id,title=title,kind=kind,access=access); DB.session.add(c)
                    c.title=title;c.kind=kind;c.access=access;c.synced_at=datetime.now(timezone.utc)
                    if access!="can_post":c.selected=False
                DB.session.commit(); flash("Список чатов обновлён.")
            except Exception as e: DB.session.rollback(); flash("Ошибка синхронизации: "+str(e)[:180],"error")
        else:
            ids={int(x) for x in request.form.getlist("chat_ids") if x.isdigit()}
            for c in Chat.query.filter_by(connection_id=conn.id).all(): c.selected=(c.id in ids and c.access=="can_post")
            DB.session.commit(); flash("Выбор сохранён.")
    return page("chats","Чаты",chats=Chat.query.filter_by(connection_id=conn.id).order_by(Chat.title).all())

@flask_app.route("/send",methods=["GET","POST"])
@login_required
def send():
    conn=Connection.query.filter_by(user_id=current_user.id,status="connected").first()
    if not conn:
        flash("Сначала подключи Telegram.","error")
        return redirect(url_for("telegram"))
    chats=Chat.query.filter_by(connection_id=conn.id,access="can_post",selected=True).order_by(Chat.title).all()
    if request.method=="POST":
        body=request.form.get("body","").strip()
        ids={int(x) for x in request.form.getlist("send_chat_ids") if x.isdigit()}
        allowed={c.id:c for c in chats}
        targets=[allowed[x] for x in ids if x in allowed]
        if not body or len(body)>4000:
            flash("Введи текст до 4000 символов.","error")
        elif not targets:
            flash("Выбери хотя бы один доступный чат.","error")
        elif len(targets)>10:
            flash("За одну отправку можно выбрать не более 10 чатов.","error")
        else:
            message=Message(user_id=current_user.id,title="Разовая отправка · "+datetime.now(TZ).strftime("%d.%m %H:%M"),body=body,parse_mode="")
            DB.session.add(message)
            DB.session.commit()
            sent_count=0
            failed_count=0
            for index,chat in enumerate(targets):
                now=datetime.now(timezone.utc)
                row=Delivery(schedule_id=None,chat_id=chat.id,message_id=message.id,status="in_progress",idempotency_key="manual:"+uuid.uuid4().hex,scheduled_for=now,started_at=now)
                DB.session.add(row)
                DB.session.commit()
                try:
                    row.tg_message_id=asyncio.run(_send_message(conn,chat,message))
                    row.status="sent"
                    row.error=None
                    sent_count+=1
                except FloodWaitError as exc:
                    row.status="paused"
                    row.error=f"Telegram FloodWait: {int(exc.seconds)} секунд. Остальные чаты не отправлялись."
                    failed_count+=1
                    DB.session.commit()
                    break
                except Exception as exc:
                    row.status="unknown" if any(word in str(exc).lower() for word in ("timeout","connection")) else "failed"
                    row.error=str(exc)[:900]
                    failed_count+=1
                DB.session.commit()
                if index<len(targets)-1:
                    sleep(max(3,flask_app.config["DISPATCH_SPACING_SECONDS"]))
            flash(f"Готово: отправлено {sent_count}, ошибок {failed_count}. Проверь «Историю».","error" if failed_count else "success")
    return page("send","Отправка",chats=chats)

@flask_app.route("/messages",methods=["GET","POST"])
@login_required
def messages():
    return redirect(url_for("schedules"))

@flask_app.route("/schedules",methods=["GET","POST"])
@login_required
def schedules():
    conn=Connection.query.filter_by(user_id=current_user.id,status="connected").first()
    # Autopublish includes every synchronized chat with confirmed publishing rights.
    chats=Chat.query.filter_by(connection_id=conn.id,access="can_post").order_by(Chat.title).all() if conn else []
    rows=Schedule.query.filter_by(user_id=current_user.id).order_by(Schedule.id.desc()).all()
    # Active and paused campaigns reserve their chat; completed campaigns release it.
    occupied_chat_ids=set()
    for schedule in rows:
        reserved = schedule.status in ("active","paused")
        if not reserved:
            reserved = Delivery.query.filter_by(schedule_id=schedule.id).filter(
                Delivery.status.in_(("queued","in_progress"))
            ).first() is not None
        if reserved:
            occupied_chat_ids.update(link.chat_id for link in schedule.chat_links)
    if request.method=="POST":
        try:
            body=request.form.get("message_body","").strip()
            ids={int(x) for x in request.form.getlist("chat_ids") if x.isdigit()}
            allowed={c.id:c for c in chats if c.id not in occupied_chat_ids}
            if not body or len(body)>4000:
                raise ValueError("Добавь текст публикации (до 4000 символов).")
            if not ids or not ids.issubset(set(allowed)):
                raise ValueError("Выбери хотя бы один свободный чат. Чаты с действующим расписанием уже заняты.")
            created=0
            now=datetime.now(timezone.utc)
            for cid in sorted(ids):
                interval_minutes=int(request.form.get("interval_"+str(cid),"5"))
                if interval_minutes < 0 or interval_minutes > 10080:
                    raise ValueError("Интервал должен быть от 0 до 10080 минут.")
                interval=interval_minutes*60
                raw_start=request.form.get("start_"+str(cid),"").strip()
                start=local_utc(raw_start) if raw_start else now

                # Never silently replace a chat's active or paused campaign.
                m=Message(user_id=current_user.id,title="Автопубликация",body=body,parse_mode=request.form.get("parse_mode","html"))
                DB.session.add(m)
                DB.session.flush()
                s=Schedule(user_id=current_user.id,message_id=m.id,interval_seconds=interval,start_at=start,end_at=None,next_run_at=start,status="active")
                DB.session.add(s)
                DB.session.flush()
                DB.session.add(ScheduleChat(schedule_id=s.id,chat_id=cid))
                created+=1
            DB.session.commit()
            flash(f"Автопубликация создана для {created} чатов. У каждого чата отдельное расписание; история отправок сохранена.")
        except Exception as e:
            DB.session.rollback()
            flash("Не удалось сохранить настройки: "+str(e)[:180],"error")
    rows=Schedule.query.filter_by(user_id=current_user.id).order_by(Schedule.id.desc()).all()
    occupied_chat_ids={
        link.chat_id
        for schedule in rows if schedule.status in ("active","paused")
        for link in schedule.chat_links
    }
    return page("schedules","Автопубликации",schedules=rows,chats=chats,occupied_chat_ids=occupied_chat_ids)


@flask_app.post("/schedules/stop-all")
@login_required
def stop_all_schedules():
    active = Schedule.query.filter_by(user_id=current_user.id, status="active").all()
    for s in active:
        s.status = "paused"
        s.paused_reason = "Остановлено владельцем: все рассылки"
        Delivery.query.filter_by(schedule_id=s.id, status="queued").update(
            {"status": "paused", "error": "Отменено владельцем: все рассылки остановлены"},
            synchronize_session=False,
        )
    DB.session.commit()
    flash(f"Остановлено расписаний: {len(active)}. Уже начатая отправка может завершиться.")
    return redirect(url_for("schedules"))

@flask_app.post("/schedules/<int:sid>/<action>")
@login_required
def schedule_action(sid,action):
    s=Schedule.query.filter_by(id=sid,user_id=current_user.id).first_or_404()
    if action=="pause":
        s.status="paused";s.paused_reason="Остановлено владельцем"
        Delivery.query.filter_by(schedule_id=s.id, status="queued").update(
            {"status": "paused", "error": "Отменено владельцем: расписание остановлено"},
            synchronize_session=False,
        )
    elif action=="resume":
        s.status="active";s.paused_reason=None;s.next_run_at=max(s.next_run_at,datetime.now(timezone.utc))
    elif action=="delete":
        if Delivery.query.filter_by(schedule_id=s.id, status="in_progress").first():
            flash("Удаление пока невозможно: отправка уже выполняется. Останови расписание и повтори позже.", "error")
            return redirect(url_for("schedules"))
        Delivery.query.filter_by(schedule_id=s.id, status="queued").update(
            {"status": "paused", "error": "Отменено: расписание удалено"},
            synchronize_session=False,
        )
        Delivery.query.filter_by(schedule_id=s.id).update(
            {"schedule_id": None}, synchronize_session=False
        )
        DB.session.delete(s)
    else:abort(404)
    DB.session.commit();return redirect(url_for("schedules"))

@flask_app.get("/history")
@login_required
def history():
    status=request.args.get("status","");q=Delivery.query.join(Schedule,Delivery.schedule_id==Schedule.id,isouter=True).filter((Schedule.user_id==current_user.id)|(Delivery.schedule_id.is_(None)))
    if status:q=q.filter(Delivery.status==status)
    return page("history","История",logs=q.order_by(Delivery.created_at.desc()).limit(250).all(),status=status)

@flask_app.route("/settings",methods=["GET","POST"])
@login_required
def settings():
    if request.method=="POST":
        if not current_user.check_password(request.form.get("old_password","")):flash("Текущий пароль неверен.","error")
        elif len(request.form.get("new_password",""))<12:flash("Новый пароль должен быть не короче 12 символов.","error")
        else:current_user.set_password(request.form["new_password"]);DB.session.commit();flash("Пароль изменён.")
    return page("settings","Настройки")


def dispatch_one(log_id):
    with flask_app.app_context():
        # Atomically claim the queued row. If another scheduler instance already
        # claimed it, rowcount is zero and this process must not send it.
        claimed = Delivery.query.filter_by(id=log_id, status="queued").update(
            {"status": "in_progress", "started_at": datetime.now(timezone.utc)},
            synchronize_session=False,
        )
        DB.session.commit()
        if not claimed:
            return
        log=DB.session.get(Delivery,log_id)
        if not log:
            return
        s=DB.session.get(Schedule,log.schedule_id);c=DB.session.get(Chat,log.chat_id);m=DB.session.get(Message,log.message_id)
        try:
            if not s or (s.status!="active" and not (s.status=="completed" and s.interval_seconds==0)) or not c or c.access!="can_post" or not m:raise RuntimeError("Расписание или право публикации недоступно")
            conn=DB.session.get(Connection,c.connection_id)
            if not conn or conn.status!="connected":raise RuntimeError("Telegram отключён")
            log.tg_message_id=asyncio.run(_send_message(conn,c,m));log.status="sent";log.error=None
        except FloodWaitError as e:
            secs=int(e.seconds);log.status="paused";log.error=f"FloodWait: {secs} секунд. Автоповторы отключены."
            for x in Schedule.query.filter_by(user_id=s.user_id,status="active").all():
                linked=ScheduleChat.query.filter_by(schedule_id=x.id).all()
                if any((DB.session.get(Chat,l.chat_id) and DB.session.get(Chat,l.chat_id).connection_id==c.connection_id) for l in linked):x.status="paused";x.paused_reason=f"FloodWait: {secs} секунд — проверь Telegram перед ручным запуском"
        except Exception as e:
            log.status="unknown" if any(x in str(e).lower() for x in ("timeout","connection")) else "failed";log.error=str(e)[:900]
        finally:
            DB.session.commit()

if __name__ == "__main__":
    flask_app.run(host="0.0.0.0",port=int(os.getenv("PORT","5000")))
