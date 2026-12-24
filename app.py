import os, secrets, hashlib, hmac, csv, io, asyncio, re, base64
import httpx
import jwt
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo
from urllib.parse import urlparse, urlencode
from fastapi import FastAPI, Request, Form, Depends, HTTPException, UploadFile, File
from fastapi.responses import HTMLResponse, RedirectResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy import create_engine, String, Integer, Boolean, DateTime, ForeignKey, Text, select, desc, inspect, text, update
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker, Session

APP_NAME = "VACANCY DESK"
database_url = os.getenv("DATABASE_URL", "sqlite:///./vacancy_desk.db")
if database_url.startswith("postgres://"):
    database_url = database_url.replace("postgres://", "postgresql+psycopg://", 1)
elif database_url.startswith("postgresql://") and "+psycopg" not in database_url:
    database_url = database_url.replace("postgresql://", "postgresql+psycopg://", 1)
engine = create_engine(database_url, pool_pre_ping=True, connect_args={"check_same_thread":False} if database_url.startswith("sqlite") else {})
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)
class Base(DeclarativeBase): pass

class User(Base):
    __tablename__="users"
    id: Mapped[int]=mapped_column(Integer,primary_key=True)
    email: Mapped[str]=mapped_column(String(254),unique=True,index=True)
    password_hash: Mapped[str]=mapped_column(String(256))
    is_admin: Mapped[bool]=mapped_column(Boolean,default=False)
    display_name: Mapped[str]=mapped_column(String(80),default="")
    created_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),default=lambda:datetime.now(timezone.utc))
class LoginSession(Base):
    __tablename__="login_sessions"
    id: Mapped[int]=mapped_column(Integer,primary_key=True)
    token_hash: Mapped[str]=mapped_column(String(64),unique=True,index=True)
    user_id: Mapped[int]=mapped_column(ForeignKey("users.id",ondelete="CASCADE"),index=True)
    csrf_token: Mapped[str]=mapped_column(String(64))
    expires_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),index=True)
class Notification(Base):
    __tablename__="notifications"
    id: Mapped[int]=mapped_column(Integer,primary_key=True)
    user_id: Mapped[int]=mapped_column(ForeignKey("users.id",ondelete="CASCADE"),index=True)
    message: Mapped[str]=mapped_column(String(240))
    target: Mapped[str]=mapped_column(String(80),default="/dashboard")
    is_read: Mapped[bool]=mapped_column(Boolean,default=False,index=True)
    created_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),default=lambda:datetime.now(timezone.utc))

class Group(Base):
    __tablename__="groups"
    id: Mapped[int]=mapped_column(Integer,primary_key=True)
    user_id: Mapped[int]=mapped_column(ForeignKey("users.id",ondelete="CASCADE"),index=True)
    title: Mapped[str]=mapped_column(String(120))
    folder: Mapped[str]=mapped_column(String(40),default="Мої групи")
    url: Mapped[str]=mapped_column(String(500))
    telegram_chat_id: Mapped[str|None]=mapped_column(String(120),nullable=True)
    permission_checked: Mapped[bool]=mapped_column(Boolean,default=False)
    bot_verified: Mapped[bool]=mapped_column(Boolean,default=False)
    created_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),default=lambda:datetime.now(timezone.utc))
class TelegramIdentity(Base):
    __tablename__="telegram_identities"
    id: Mapped[int]=mapped_column(Integer,primary_key=True)
    user_id: Mapped[int]=mapped_column(ForeignKey("users.id",ondelete="CASCADE"),unique=True,index=True)
    telegram_id: Mapped[str]=mapped_column(String(64),unique=True,index=True)
    username: Mapped[str]=mapped_column(String(64),default="")
    first_name: Mapped[str]=mapped_column(String(120),default="")
    photo_url: Mapped[str]=mapped_column(String(500),default="")
    connected_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),default=lambda:datetime.now(timezone.utc))

class TelegramOIDCState(Base):
    __tablename__="telegram_oidc_states"
    id: Mapped[int]=mapped_column(Integer,primary_key=True)
    state_hash: Mapped[str]=mapped_column(String(64),unique=True,index=True)
    user_id: Mapped[int]=mapped_column(ForeignKey("users.id",ondelete="CASCADE"),index=True)
    nonce: Mapped[str]=mapped_column(String(128))
    code_verifier: Mapped[str]=mapped_column(String(128))
    expires_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),index=True)

class Draft(Base):
    __tablename__="drafts"
    id: Mapped[int]=mapped_column(Integer,primary_key=True)
    user_id: Mapped[int]=mapped_column(ForeignKey("users.id",ondelete="CASCADE"),index=True)
    title: Mapped[str]=mapped_column(String(160))
    body: Mapped[str]=mapped_column(Text)
    updated_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),default=lambda:datetime.now(timezone.utc))
class SupportMessage(Base):
    __tablename__="support_messages"
    id: Mapped[int]=mapped_column(Integer,primary_key=True)
    user_id: Mapped[int]=mapped_column(ForeignKey("users.id",ondelete="CASCADE"),index=True)
    sender_id: Mapped[int]=mapped_column(ForeignKey("users.id"),index=True)
    body: Mapped[str]=mapped_column(Text)
    created_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),default=lambda:datetime.now(timezone.utc))
class ScheduledPost(Base):
    __tablename__="scheduled_posts"
    id: Mapped[int]=mapped_column(Integer,primary_key=True)
    user_id: Mapped[int]=mapped_column(ForeignKey("users.id",ondelete="CASCADE"),index=True)
    group_id: Mapped[int]=mapped_column(ForeignKey("groups.id",ondelete="CASCADE"),index=True)
    title: Mapped[str]=mapped_column(String(160))
    body: Mapped[str]=mapped_column(Text)
    scheduled_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),index=True)
    status: Mapped[str]=mapped_column(String(24),default="queued")
    result: Mapped[str]=mapped_column(String(500),default="")
    sending_started_at: Mapped[datetime|None]=mapped_column(DateTime(timezone=True),nullable=True)
    telegram_message_id: Mapped[str|None]=mapped_column(String(80),nullable=True)
    created_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),default=lambda:datetime.now(timezone.utc))

Base.metadata.create_all(engine)
# Lightweight additive migration for existing Render databases.
with engine.begin() as conn:
    group_columns={col["name"] for col in inspect(conn).get_columns("groups")}
    if "folder" not in group_columns:
        conn.execute(text("ALTER TABLE groups ADD COLUMN folder VARCHAR(40) NOT NULL DEFAULT 'Мої групи'"))
    if "telegram_chat_id" not in group_columns:
        conn.execute(text("ALTER TABLE groups ADD COLUMN telegram_chat_id VARCHAR(120)"))
    if "bot_verified" not in group_columns:
        conn.execute(text("ALTER TABLE groups ADD COLUMN bot_verified BOOLEAN NOT NULL DEFAULT FALSE"))
    user_columns={col["name"] for col in inspect(conn).get_columns("users")}
    if "display_name" not in user_columns:
        conn.execute(text("ALTER TABLE users ADD COLUMN display_name VARCHAR(80) NOT NULL DEFAULT ''"))
    post_columns={col["name"] for col in inspect(conn).get_columns("scheduled_posts")}
    if "sending_started_at" not in post_columns:
        conn.execute(text("ALTER TABLE scheduled_posts ADD COLUMN sending_started_at TIMESTAMP NULL"))
    if "telegram_message_id" not in post_columns:
        conn.execute(text("ALTER TABLE scheduled_posts ADD COLUMN telegram_message_id VARCHAR(80) NULL"))
app=FastAPI(title=APP_NAME)
app.mount("/static",StaticFiles(directory="static"),name="static")
templates=Jinja2Templates(directory="templates")
def kyiv_time(value):
    if value.tzinfo is None: value=value.replace(tzinfo=timezone.utc)
    return value.astimezone(ZoneInfo("Europe/Kyiv")).strftime("%d.%m.%Y %H:%M")
templates.env.filters["kyiv_time"]=kyiv_time
COOKIE="vd_session"; DAYS=30

def db_dep():
    db=SessionLocal()
    try: yield db
    finally: db.close()
def hash_text(s): return hashlib.sha256(s.encode()).hexdigest()
def pw_hash(p):
    salt=secrets.token_bytes(16)
    return salt.hex()+":"+hashlib.scrypt(p.encode(),salt=salt,n=2**14,r=8,p=1).hex()
def pw_check(p,stored):
    try:
        sh,dh=stored.split(":",1)
        return hmac.compare_digest(hashlib.scrypt(p.encode(),salt=bytes.fromhex(sh),n=2**14,r=8,p=1).hex(),dh)
    except: return False
def auth(request,db):
    raw=request.cookies.get(COOKIE)
    if not raw:return None,None
    s=db.scalar(select(LoginSession).where(LoginSession.token_hash==hash_text(raw)))
    if not s:return None,None
    exp=s.expires_at
    if exp.tzinfo is None: exp=exp.replace(tzinfo=timezone.utc)
    if exp < datetime.now(timezone.utc):
        db.delete(s);db.commit();return None,None
    return db.get(User,s.user_id),s
def csrf_valid(token,s): return bool(s and token and hmac.compare_digest(token,s.csrf_token))
def add_notification(db,user_id,message,target="/dashboard"):
    db.add(Notification(user_id=user_id,message=message[:240],target=target[:80]))
def render(request,name,ctx=None,status=200):
    c={"request":request,"app_name":APP_NAME}
    if ctx:c.update(ctx)
    return templates.TemplateResponse(name,c,status_code=status)
def start_session(resp,db,user):
    raw=secrets.token_urlsafe(36); csrf=secrets.token_urlsafe(24)
    db.add(LoginSession(token_hash=hash_text(raw),user_id=user.id,csrf_token=csrf,expires_at=datetime.now(timezone.utc)+timedelta(days=DAYS)));db.commit()
    resp.set_cookie(COOKIE,raw,max_age=DAYS*86400,httponly=True,secure=True,samesite="lax",path="/")
    return csrf
def require_user(request,db):
    user,s=auth(request,db)
    if not user: raise HTTPException(401,"Please sign in")
    return user,s

@app.get("/health")
def health(): return {"status":"ok","service":"VACANCY DESK"}
@app.get("/")
def home(request:Request,db:Session=Depends(db_dep)):
    user,s=auth(request,db)
    return RedirectResponse("/dashboard" if user else "/login",303)
@app.get("/register")
def register_page(request:Request): return render(request,"auth.html",{"mode":"register","error":None})
@app.post("/register")
def register(request:Request,email:str=Form(...),password:str=Form(...),password2:str=Form(...),db:Session=Depends(db_dep)):
    email=email.strip().lower()
    if "@" not in email or len(email)>254:return render(request,"auth.html",{"mode":"register","error":"Вкажіть коректний email."},400)
    if len(password)<10:return render(request,"auth.html",{"mode":"register","error":"Пароль має містити мінімум 10 символів."},400)
    if password!=password2:return render(request,"auth.html",{"mode":"register","error":"Паролі не збігаються."},400)
    if db.scalar(select(User).where(User.email==email)):return render(request,"auth.html",{"mode":"register","error":"Email уже зареєстрований."},409)
    admin_email=os.getenv("ADMIN_EMAIL","").strip().lower()
    u=User(email=email,password_hash=pw_hash(password),is_admin=bool(admin_email and email==admin_email))
    db.add(u);db.commit();db.refresh(u)
    r=RedirectResponse("/dashboard",303);start_session(r,db,u);return r
@app.get("/login")
def login_page(request:Request):return render(request,"auth.html",{"mode":"login","error":None})
@app.post("/login")
def login(request:Request,email:str=Form(...),password:str=Form(...),db:Session=Depends(db_dep)):
    normalized_email=email.strip().lower()
    u=db.scalar(select(User).where(User.email==normalized_email))
    if not u or not pw_check(password,u.password_hash):return render(request,"auth.html",{"mode":"login","error":"Неправильний email або пароль."},401)
    admin_email=os.getenv("ADMIN_EMAIL","").strip().lower()
    if admin_email and normalized_email==admin_email and not u.is_admin:
        u.is_admin=True
        db.commit()
    r=RedirectResponse("/dashboard",303);start_session(r,db,u);return r
@app.post("/logout")
def logout(request:Request,csrf:str=Form(...),db:Session=Depends(db_dep)):
    u,s=require_user(request,db)
    if not csrf_valid(csrf,s):raise HTTPException(403)
    db.delete(s);db.commit();r=RedirectResponse("/login",303);r.delete_cookie(COOKIE,path="/");return r

@app.get("/dashboard")
def dashboard(request:Request,db:Session=Depends(db_dep)):
    u,s=auth(request,db)
    if not u:return RedirectResponse("/login",303)
    groups=db.scalars(select(Group).where(Group.user_id==u.id).order_by(Group.title.asc())).all()
    posts=db.scalars(select(ScheduledPost).where(ScheduledPost.user_id==u.id).order_by(desc(ScheduledPost.scheduled_at)).limit(60)).all()
    drafts=db.scalars(select(Draft).where(Draft.user_id==u.id).order_by(desc(Draft.updated_at))).all()
    return render(request,"dashboard.html",{"user":u,"session":s,"groups":groups,"posts":posts,"drafts":drafts})

@app.get("/chats")
def chats_page(request:Request,db:Session=Depends(db_dep)):
    u,s=auth(request,db)
    if not u:return RedirectResponse("/login",303)
    groups=db.scalars(select(Group).where(Group.user_id==u.id).order_by(Group.title.asc())).all()
    return render(request,"chats.html",{"user":u,"session":s,"groups":groups})

@app.get("/profile")
def profile_page(request:Request,db:Session=Depends(db_dep)):
    u,s=auth(request,db)
    if not u:return RedirectResponse("/login",303)
    groups=db.scalars(select(Group).where(Group.user_id==u.id)).all()
    telegram_identity=db.scalar(select(TelegramIdentity).where(TelegramIdentity.user_id==u.id))
    return render(request,"profile.html",{"user":u,"session":s,"nav_chat_count":len(groups),"telegram_identity":telegram_identity,"telegram_login_ready":bool(os.getenv("TELEGRAM_OIDC_CLIENT_ID") and os.getenv("TELEGRAM_OIDC_CLIENT_SECRET") and os.getenv("PUBLIC_BASE_URL"))})
@app.post("/profile")
def update_profile(request:Request,display_name:str=Form(""),csrf:str=Form(...),db:Session=Depends(db_dep)):
    u,s=require_user(request,db)
    if not csrf_valid(csrf,s):raise HTTPException(403)
    u.display_name=display_name.strip()[:80]
    db.commit()
    return RedirectResponse("/profile?saved=1",303)

@app.post("/profile/password")
def change_password(request:Request,current_password:str=Form(...),new_password:str=Form(...),confirm_password:str=Form(...),csrf:str=Form(...),db:Session=Depends(db_dep)):
    u,s=require_user(request,db)
    if not csrf_valid(csrf,s):raise HTTPException(403)
    if not pw_check(current_password,u.password_hash):
        return render(request,"profile.html",{"user":u,"session":s,"password_error":"Поточний пароль введено неправильно."},400)
    if len(new_password)<10:
        return render(request,"profile.html",{"user":u,"session":s,"password_error":"Новий пароль має містити щонайменше 10 символів."},400)
    if new_password!=confirm_password:
        return render(request,"profile.html",{"user":u,"session":s,"password_error":"Нові паролі не збігаються."},400)
    u.password_hash=pw_hash(new_password)
    db.query(LoginSession).filter(LoginSession.user_id==u.id,LoginSession.id!=s.id).delete(synchronize_session=False)
    db.commit()
    return RedirectResponse("/profile?password_changed=1",303)

@app.get("/telegram/connect")
def telegram_connect(request:Request,db:Session=Depends(db_dep)):
    u,s=require_user(request,db)
    client_id=os.getenv("TELEGRAM_OIDC_CLIENT_ID","").strip()
    base_url=os.getenv("PUBLIC_BASE_URL","").strip().rstrip("/")
    if not client_id or not os.getenv("TELEGRAM_OIDC_CLIENT_SECRET","").strip() or not base_url:
        raise HTTPException(503,"Telegram Login не настроен: нужны TELEGRAM_OIDC_CLIENT_ID, TELEGRAM_OIDC_CLIENT_SECRET и PUBLIC_BASE_URL.")
    state=secrets.token_urlsafe(32); nonce=secrets.token_urlsafe(32); verifier=secrets.token_urlsafe(48)
    challenge=base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    db.add(TelegramOIDCState(state_hash=hash_text(state),user_id=u.id,nonce=nonce,code_verifier=verifier,expires_at=datetime.now(timezone.utc)+timedelta(minutes=10)));db.commit()
    callback=base_url+"/telegram/callback"
    params={"client_id":client_id,"redirect_uri":callback,"response_type":"code","scope":"openid profile","state":state,"nonce":nonce,"code_challenge":challenge,"code_challenge_method":"S256"}
    return RedirectResponse("https://oauth.telegram.org/auth?"+urlencode(params),303)

@app.get("/telegram/callback")
async def telegram_callback(request:Request,state:str="",code:str="",error:str="",db:Session=Depends(db_dep)):
    u,s=require_user(request,db)
    if error: raise HTTPException(400,"Telegram Login отменён или не выполнен.")
    if not state or not code:raise HTTPException(400,"Telegram не вернул код авторизации.")
    pending=db.scalar(select(TelegramOIDCState).where(TelegramOIDCState.state_hash==hash_text(state),TelegramOIDCState.user_id==u.id))
    if not pending:raise HTTPException(400,"Ссылка авторизации недействительна или уже использована.")
    expires=pending.expires_at
    if expires.tzinfo is None:expires=expires.replace(tzinfo=timezone.utc)
    if expires<datetime.now(timezone.utc):db.delete(pending);db.commit();raise HTTPException(400,"Время авторизации истекло. Попробуй ещё раз.")
    nonce=pending.nonce; verifier=pending.code_verifier; db.delete(pending); db.commit()
    client_id=os.getenv("TELEGRAM_OIDC_CLIENT_ID","").strip(); secret=os.getenv("TELEGRAM_OIDC_CLIENT_SECRET","").strip()
    base_url=os.getenv("PUBLIC_BASE_URL","").strip().rstrip("/")
    callback=base_url+"/telegram/callback"
    async with httpx.AsyncClient(timeout=20) as client:
        token_response=await client.post("https://oauth.telegram.org/token",auth=(client_id,secret),data={"grant_type":"authorization_code","code":code,"redirect_uri":callback,"client_id":client_id,"code_verifier":verifier})
    token_data=token_response.json()
    if not token_response.is_success or not token_data.get("id_token"):raise HTTPException(400,"Telegram не подтвердил авторизацию.")
    try:
        signing_key=jwt.PyJWKClient("https://oauth.telegram.org/.well-known/jwks.json").get_signing_key_from_jwt(token_data["id_token"]).key
        claims=jwt.decode(token_data["id_token"],signing_key,algorithms=["RS256"],audience=client_id,issuer="https://oauth.telegram.org")
        if not hmac.compare_digest(str(claims.get("nonce","")),nonce):raise ValueError("Invalid nonce")
    except Exception:raise HTTPException(400,"Не удалось проверить подпись или данные Telegram Login.")
    telegram_id=str(claims.get("sub") or "")
    if not telegram_id:raise HTTPException(400,"Telegram не вернул идентификатор аккаунта.")
    linked=db.scalar(select(TelegramIdentity).where(TelegramIdentity.telegram_id==telegram_id))
    if linked and linked.user_id!=u.id:raise HTTPException(409,"Этот Telegram уже подключён к другому аккаунту VACANCY DESK.")
    identity=db.scalar(select(TelegramIdentity).where(TelegramIdentity.user_id==u.id))
    if identity and identity.telegram_id!=telegram_id:db.delete(identity);db.flush();identity=None
    if not identity:identity=TelegramIdentity(user_id=u.id,telegram_id=telegram_id)
    identity.username=str(claims.get("preferred_username") or "")[:64]
    identity.first_name=str(claims.get("given_name") or claims.get("name") or "")[:120]
    identity.photo_url=str(claims.get("picture") or "")[:500]
    db.add(identity);db.commit()
    return RedirectResponse("/profile?telegram_connected=1",303)

@app.post("/telegram/disconnect")
def telegram_disconnect(request:Request,csrf:str=Form(...),db:Session=Depends(db_dep)):
    u,s=require_user(request,db)
    if not csrf_valid(csrf,s):raise HTTPException(403)
    identity=db.scalar(select(TelegramIdentity).where(TelegramIdentity.user_id==u.id))
    if identity:db.delete(identity);db.commit()
    return RedirectResponse("/profile?telegram_disconnected=1",303)

@app.post("/notifications/read")
def read_notifications(request:Request,csrf:str=Form(...),db:Session=Depends(db_dep)):
    u,s=require_user(request,db)
    if not csrf_valid(csrf,s):raise HTTPException(403)
    db.query(Notification).filter(Notification.user_id==u.id,Notification.is_read==False).update({Notification.is_read:True},synchronize_session=False)
    db.commit()
    return RedirectResponse("/dashboard#notifications",303)

@app.post("/groups")
def add_group(request:Request,title:str=Form(""),folder:str=Form("Мої групи"),url:str=Form(...),telegram_chat_id:str=Form(""),csrf:str=Form(...),db:Session=Depends(db_dep)):
    u,s=require_user(request,db)
    if not csrf_valid(csrf,s):raise HTTPException(403)
    url=url.strip();p=urlparse(url)
    if p.scheme not in ("https","http") or p.netloc not in ("t.me","www.t.me"):raise HTTPException(400,"Use a valid t.me link")
    db.add(Group(user_id=u.id,title=title.strip()[:120] or p.path.strip("/") or "Telegram group",folder=folder.strip()[:40] or "Мої групи",url=url,telegram_chat_id=telegram_chat_id.strip()[:120] or None,bot_verified=False));db.commit()
    return RedirectResponse("/chats",303)
@app.post("/groups/import")
async def import_groups(request:Request,csrf:str=Form(...),links_text:str=Form(""),file:UploadFile|None=File(None),db:Session=Depends(db_dep)):
    u,s=require_user(request,db)
    if not csrf_valid(csrf,s):raise HTTPException(403)
    raw=links_text or ""
    if file is not None:
        if file.size and file.size>1024*1024:raise HTTPException(413,"File too large")
        raw += "\n" + (await file.read()).decode("utf-8-sig",errors="ignore")
    # Extract each Telegram link independently, including links pasted on one line.
    links=re.findall(r"https?://(?:www\.)?t\.me/[A-Za-z0-9_+/-]+",raw,re.IGNORECASE)
    added=0
    for val in dict.fromkeys(link.rstrip("/") if not link.rstrip("/").endswith("joinchat") else link for link in links):
        p=urlparse(val)
        path=p.path.strip("/")
        if not path:continue
        private=path.startswith("+") or path.startswith("joinchat")
        exists=db.scalar(select(Group).where(Group.user_id==u.id,Group.url==val))
        if not exists:
            db.add(Group(user_id=u.id,title=path.split("/")[-1][:120] or "Telegram group",
                folder="Приватні — вкажи Chat ID" if private else "Імпортовані",
                url=val,telegram_chat_id=None))
            added+=1
    db.commit()
    return RedirectResponse(f"/chats?imported={added}",303)
@app.post("/groups/{gid}/confirm")
def confirm_group_permission(gid:int,request:Request,csrf:str=Form(...),confirmed:bool=Form(False),db:Session=Depends(db_dep)):
    u,s=require_user(request,db)
    if not csrf_valid(csrf,s):raise HTTPException(403)
    g=db.scalar(select(Group).where(Group.id==gid,Group.user_id==u.id))
    if not g:raise HTTPException(404)
    if not confirmed:raise HTTPException(400,"Подтверди, что администратор разрешил публикации.")
    g.permission_checked=True
    db.commit()
    return RedirectResponse("/chats?permission=confirmed",303)

@app.post("/groups/{gid}/verify-bot")
async def verify_group_bot(gid:int,request:Request,csrf:str=Form(...),db:Session=Depends(db_dep)):
    u,s=require_user(request,db)
    if not csrf_valid(csrf,s):raise HTTPException(403)
    group=db.scalar(select(Group).where(Group.id==gid,Group.user_id==u.id))
    if not group:raise HTTPException(404)
    if not group.permission_checked:raise HTTPException(400,"Сначала подтверди разрешение администратора группы.")
    token=os.getenv("TELEGRAM_BOT_TOKEN","").strip()
    if not token:raise HTTPException(503,"TELEGRAM_BOT_TOKEN не настроен на сервере.")
    chat_id=(group.telegram_chat_id or "").strip()
    if not chat_id:
        path=urlparse(group.url).path.strip("/")
        if path and "/" not in path and not path.startswith(("+","joinchat","c/")):chat_id="@"+path
    if not chat_id:raise HTTPException(400,"Укажи числовой Chat ID для приватной группы.")
    async with httpx.AsyncClient(timeout=15) as client:
        me=await client.get(f"https://api.telegram.org/bot{token}/getMe")
        me_data=me.json()
        if not me.is_success or not me_data.get("ok"):raise HTTPException(502,"Не удалось проверить Telegram-бота.")
        bot_id=me_data["result"]["id"]
        member=await client.get(f"https://api.telegram.org/bot{token}/getChatMember",params={"chat_id":chat_id,"user_id":bot_id})
        data=member.json()
        if not member.is_success or not data.get("ok"):
            group.bot_verified=False;db.commit()
            raise HTTPException(400,"Telegram не подтвердил доступ бота к этому чату. Проверь Chat ID и добавление бота.")
        info=data.get("result") or {}
        status=info.get("status")
        allowed=status in ("administrator","creator")
        if status=="administrator" and info.get("can_post_messages") is False:allowed=False
        group.bot_verified=allowed
        db.commit()
        if not allowed:raise HTTPException(400,"Бот должен быть администратором группы/канала с правом публикации.")
    return RedirectResponse("/chats?bot_verified=1",303)

@app.post("/groups/{gid}/delete")
def del_group(gid:int,request:Request,csrf:str=Form(...),db:Session=Depends(db_dep)):
    u,s=require_user(request,db)
    if not csrf_valid(csrf,s):raise HTTPException(403)
    g=db.scalar(select(Group).where(Group.id==gid,Group.user_id==u.id))
    if g:db.delete(g);db.commit()
    return RedirectResponse("/chats",303)
@app.post("/drafts")
def save_draft(request:Request,title:str=Form(...),body:str=Form(...),csrf:str=Form(...),db:Session=Depends(db_dep)):
    u,s=require_user(request,db)
    if not csrf_valid(csrf,s):raise HTTPException(403)
    if body.strip():db.add(Draft(user_id=u.id,title=title.strip()[:160] or "Вакансія",body=body.strip()));db.commit()
    return RedirectResponse("/dashboard#drafts",303)
@app.post("/drafts/{did}/update")
def update_draft(did:int,request:Request,title:str=Form(...),body:str=Form(...),csrf:str=Form(...),db:Session=Depends(db_dep)):
    u,s=require_user(request,db)
    if not csrf_valid(csrf,s):raise HTTPException(403)
    draft=db.scalar(select(Draft).where(Draft.id==did,Draft.user_id==u.id))
    if not draft:raise HTTPException(404)
    if not body.strip() or len(body)>3900:raise HTTPException(400,"Текст має бути від 1 до 3900 символів.")
    draft.title=title.strip()[:160] or "Вакансія"
    draft.body=body.strip();draft.updated_at=datetime.now(timezone.utc)
    db.commit()
    return RedirectResponse("/dashboard#drafts",303)

@app.post("/drafts/{did}/delete")
def del_draft(did:int,request:Request,csrf:str=Form(...),db:Session=Depends(db_dep)):
    u,s=require_user(request,db)
    if not csrf_valid(csrf,s):raise HTTPException(403)
    d=db.scalar(select(Draft).where(Draft.id==did,Draft.user_id==u.id))
    if d:db.delete(d);db.commit()
    return RedirectResponse("/dashboard#drafts",303)

@app.post("/posts")
def create_post(request:Request,group_ids:list[int]=Form(...),title:str=Form(...),body:str=Form(...),scheduled_at:str=Form(...),interval_minutes:int=Form(0),csrf:str=Form(...),db:Session=Depends(db_dep)):
    u,s=require_user(request,db)
    if not csrf_valid(csrf,s):raise HTTPException(403)
    selected=list(dict.fromkeys(group_ids))
    if not selected or len(selected)>10:raise HTTPException(400,"Оберіть від 1 до 10 чатів для однієї кампанії.")
    groups=db.scalars(select(Group).where(Group.id.in_(selected),Group.user_id==u.id)).all()
    if len(groups)!=len(selected):raise HTTPException(400,"Один або декілька чатів не знайдено.")
    if any(not group.permission_checked or not group.bot_verified for group in groups):
        raise HTTPException(400,"Для кожного чату потрібно підтвердити дозвіл адміністратора та перевірити права бота.")
    if not body.strip() or len(body)>3900:raise HTTPException(400,"Текст має бути від 1 до 3900 символів")
    try:
        dt=datetime.fromisoformat(scheduled_at)
        if dt.tzinfo is None:dt=dt.replace(tzinfo=ZoneInfo("Europe/Kyiv"))
        dt=dt.astimezone(timezone.utc)
    except Exception:raise HTTPException(400,"Некоректна дата публікації")
    if dt<=datetime.now(timezone.utc):raise HTTPException(400,"Оберіть час у майбутньому")
    interval_minutes=max(0,min(int(interval_minutes or 0),1440))
    for index,group in enumerate(groups):
        post_time=dt+timedelta(minutes=interval_minutes*index)
        db.add(ScheduledPost(user_id=u.id,group_id=group.id,title=title.strip()[:160] or "Вакансія",body=body.strip(),scheduled_at=post_time,status="queued"))
    db.commit()
    return RedirectResponse("/dashboard?created="+str(len(groups))+"#schedule",303)

@app.post("/posts/{pid}/mark-sent")
def mark_post_sent(pid:int,request:Request,csrf:str=Form(...),db:Session=Depends(db_dep)):
    u,s=require_user(request,db)
    if not csrf_valid(csrf,s):raise HTTPException(403)
    post=db.scalar(select(ScheduledPost).where(ScheduledPost.id==pid,ScheduledPost.user_id==u.id))
    if not post:raise HTTPException(404)
    if post.status=="ready":
        post.status="published"
        post.result="Отмечено тобой после ручной отправки в Telegram."
        db.commit()
    return RedirectResponse("/dashboard#schedule",303)

@app.post("/posts/{pid}/cancel")
def cancel_post(pid:int,request:Request,csrf:str=Form(...),db:Session=Depends(db_dep)):
    u,s=require_user(request,db)
    if not csrf_valid(csrf,s):raise HTTPException(403)
    post=db.scalar(select(ScheduledPost).where(ScheduledPost.id==pid,ScheduledPost.user_id==u.id))
    if post and post.status=="queued":post.status="cancelled";db.commit()
    return RedirectResponse("/dashboard#schedule",303)

async def publish_due_posts():
    """Publish only authorized jobs, claiming each row before contacting Telegram."""
    while True:
        try:
            token=os.getenv("TELEGRAM_BOT_TOKEN","").strip()
            if token:
                now=datetime.now(timezone.utc)
                with SessionLocal() as db:
                    # Ambiguous jobs are stopped, not resent: Telegram may already have accepted them.
                    stale=db.scalars(select(ScheduledPost).where(ScheduledPost.status=="sending", ScheduledPost.sending_started_at < now-timedelta(minutes=10))).all()
                    for item in stale:
                        item.status="failed"
                        item.result="Результат отправки не подтверждён после сбоя. Проверь чат вручную; автоматического повтора не будет."
                        add_notification(db,item.user_id,"Проверь результат публикации вручную.","/dashboard#schedule")
                    if stale: db.commit()
                    due_ids=db.scalars(select(ScheduledPost.id).where(ScheduledPost.status=="queued",ScheduledPost.scheduled_at<=now).order_by(ScheduledPost.scheduled_at).limit(20)).all()
                async with httpx.AsyncClient(timeout=20) as client:
                    for post_id in due_ids:
                        with SessionLocal() as db:
                            claim=db.execute(update(ScheduledPost).where(ScheduledPost.id==post_id,ScheduledPost.status=="queued").values(status="sending",sending_started_at=datetime.now(timezone.utc)))
                            db.commit()
                            if claim.rowcount != 1: continue
                            post=db.get(ScheduledPost,post_id)
                            group=db.get(Group,post.group_id) if post else None
                            if not post: continue
                            user_id=post.user_id
                            if not group or group.user_id!=user_id or not group.permission_checked or not group.bot_verified:
                                post.status="failed"; post.result="Чат не найден или разрешение администратора не подтверждено."
                                add_notification(db,user_id,"Публикация остановлена: проверь чат и разрешение.","/dashboard#schedule"); db.commit(); continue
                            chat_id=(group.telegram_chat_id or "").strip()
                            if not chat_id:
                                path=urlparse(group.url).path.strip("/")
                                if path and "/" not in path and not path.startswith(("+","joinchat","c/")): chat_id="@"+path
                            title=post.title; body=post.body; group_title=group.title
                            if not chat_id:
                                post.status="failed"; post.result="Для приватного чата укажи числовой Telegram Chat ID."
                                add_notification(db,user_id,"Не удалось определить Chat ID.","/dashboard#schedule"); db.commit(); continue
                        try:
                            response=await client.post(f"https://api.telegram.org/bot{token}/sendMessage",json={"chat_id":chat_id,"text":body,"disable_web_page_preview":True})
                            payload=response.json()
                            with SessionLocal() as db:
                                post=db.get(ScheduledPost,post_id)
                                if not post or post.status!="sending": continue
                                if response.is_success and payload.get("ok"):
                                    sent=(payload.get("result") or {})
                                    post.status="published"; post.telegram_message_id=str(sent.get("message_id") or "") or None
                                    post.result="Автоматически опубликовано ботом VACANCY DESK."
                                    add_notification(db,user_id,f"Вакансия «{title}» опубликована в {group_title}.","/dashboard#schedule")
                                else:
                                    post.status="failed"; post.result=("Telegram: "+str(payload.get("description","ошибка API")))[:500]
                                    add_notification(db,user_id,f"Не удалось опубликовать «{title}» в {group_title}.","/dashboard#schedule")
                                db.commit()
                        except Exception as exc:
                            with SessionLocal() as db:
                                post=db.get(ScheduledPost,post_id)
                                if post and post.status=="sending":
                                    post.status="failed"; post.result=("Не подтверждён ответ Telegram; проверь чат вручную. "+str(exc))[:500]
                                    add_notification(db,user_id,"Не удалось подтвердить результат публикации. Проверь чат вручную.","/dashboard#schedule"); db.commit()
                        await asyncio.sleep(1)
        except Exception:
            pass
        await asyncio.sleep(5)

@app.on_event("startup")
async def start_telegram_scheduler():
    asyncio.create_task(publish_due_posts())

@app.post("/support")
def support(request:Request,body:str=Form(...),csrf:str=Form(...),db:Session=Depends(db_dep)):
    u,s=require_user(request,db)
    if not csrf_valid(csrf,s):raise HTTPException(403)
    body=body.strip()
    if body and len(body)<=4000:db.add(SupportMessage(user_id=u.id,sender_id=u.id,body=body));db.commit()
    return RedirectResponse("/dashboard#support",303)

@app.get("/admin")
def admin(request:Request,db:Session=Depends(db_dep)):
    u,s=auth(request,db)
    if not u:return RedirectResponse("/login",303)
    if not u.is_admin:raise HTTPException(403,"Admin only")
    users=db.scalars(select(User).order_by(desc(User.created_at))).all()
    messages=db.scalars(select(SupportMessage).order_by(desc(SupportMessage.created_at)).limit(100)).all()
    owners={x.id:x.email for x in users}
    return render(request,"admin.html",{"user":u,"session":s,"users":users,"messages":messages,"owners":owners})
@app.post("/admin/reply/{uid}")
def admin_reply(uid:int,request:Request,body:str=Form(...),csrf:str=Form(...),db:Session=Depends(db_dep)):
    u,s=require_user(request,db)
    if not u.is_admin:raise HTTPException(403)
    if not csrf_valid(csrf,s):raise HTTPException(403)
    if not db.get(User,uid):raise HTTPException(404)
    body=body.strip()
    if body and len(body)<=4000:
        db.add(SupportMessage(user_id=uid,sender_id=u.id,body=body))
        add_notification(db,uid,"Підтримка відповіла на ваше звернення.","/dashboard#support")
        db.commit()
    return RedirectResponse("/admin",303)
