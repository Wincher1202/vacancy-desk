import os, secrets, hashlib, hmac, csv, io, asyncio, re
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo
import httpx
from urllib.parse import urlparse
from fastapi import FastAPI, Request, Form, Depends, HTTPException, UploadFile, File
from fastapi.responses import HTMLResponse, RedirectResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy import create_engine, String, Integer, Boolean, DateTime, ForeignKey, Text, select, desc, inspect, text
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
    permission_checked: Mapped[bool]=mapped_column(Boolean,default=False)
    created_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),default=lambda:datetime.now(timezone.utc))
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
    created_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),default=lambda:datetime.now(timezone.utc))

Base.metadata.create_all(engine)
# Lightweight additive migration for existing Render databases.
with engine.begin() as conn:
    group_columns={col["name"] for col in inspect(conn).get_columns("groups")}
    if "folder" not in group_columns:
        conn.execute(text("ALTER TABLE groups ADD COLUMN folder VARCHAR(40) NOT NULL DEFAULT 'Мої групи'"))
    user_columns={col["name"] for col in inspect(conn).get_columns("users")}
    if "display_name" not in user_columns:
        conn.execute(text("ALTER TABLE users ADD COLUMN display_name VARCHAR(80) NOT NULL DEFAULT ''"))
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
    return render(request,"dashboard.html",{"user":u,"session":s,"groups":groups,"posts":posts})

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
    return render(request,"profile.html",{"user":u,"session":s})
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

@app.post("/notifications/read")
def read_notifications(request:Request,csrf:str=Form(...),db:Session=Depends(db_dep)):
    u,s=require_user(request,db)
    if not csrf_valid(csrf,s):raise HTTPException(403)
    db.query(Notification).filter(Notification.user_id==u.id,Notification.is_read==False).update({Notification.is_read:True},synchronize_session=False)
    db.commit()
    return RedirectResponse("/dashboard#notifications",303)

@app.post("/groups")
def add_group(request:Request,title:str=Form(""),folder:str=Form("Мої групи"),url:str=Form(...),csrf:str=Form(...),db:Session=Depends(db_dep)):
    u,s=require_user(request,db)
    if not csrf_valid(csrf,s):raise HTTPException(403)
    url=url.strip();p=urlparse(url)
    if p.scheme not in ("https","http") or p.netloc not in ("t.me","www.t.me"):raise HTTPException(400,"Use a valid t.me link")
    db.add(Group(user_id=u.id,title=title.strip()[:120] or p.path.strip("/") or "Telegram group",folder=folder.strip()[:40] or "Мої групи",url=url));db.commit()
    return RedirectResponse("/dashboard#groups",303)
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
                folder="Приватні — перевірити вручну" if private else "Імпортовані",
                url=val))
            added+=1
    db.commit()
    return RedirectResponse(f"/dashboard?imported={added}#groups",303)
@app.post("/groups/{gid}/check")
async def check_group(gid:int,request:Request,csrf:str=Form(...),db:Session=Depends(db_dep)):
    u,s=require_user(request,db)
    if not csrf_valid(csrf,s):raise HTTPException(403)
    g=db.scalar(select(Group).where(Group.id==gid,Group.user_id==u.id))
    if not g:raise HTTPException(404)
    token=os.getenv("TELEGRAM_BOT_TOKEN","").strip()
    if not token:
        return RedirectResponse("/dashboard?group_check=not_configured#groups",303)
    parsed=urlparse(g.url)
    username=parsed.path.strip("/").split("/")[0]
    if not username or username.startswith("+") or username.startswith("joinchat"):
        g.permission_checked=False
        db.commit()
        return RedirectResponse("/dashboard?group_check=private_link#groups",303)
    chat="@"+username.lstrip("@")
    try:
        async with httpx.AsyncClient(timeout=12) as client:
            me=await client.get(f"https://api.telegram.org/bot{token}/getMe")
            me.raise_for_status()
            me_data=me.json()
            if not me_data.get("ok"): raise RuntimeError("bot_unavailable")
            bot_id=me_data["result"]["id"]
            info=await client.get(f"https://api.telegram.org/bot{token}/getChat",params={"chat_id":chat})
            info.raise_for_status()
            info_data=info.json()
            if not info_data.get("ok"): raise RuntimeError("chat_unavailable")
            member=await client.get(f"https://api.telegram.org/bot{token}/getChatMember",params={"chat_id":chat,"user_id":bot_id})
            member.raise_for_status()
            member_data=member.json()
            if not member_data.get("ok"): raise RuntimeError("membership_unavailable")
            status=member_data["result"].get("status")
            chat_type=info_data["result"].get("type")
            if status not in ("administrator","creator"):
                g.permission_checked=False
                db.commit()
                return RedirectResponse("/dashboard?group_check=bot_not_admin#groups",303)
            if chat_type=="channel" and member_data["result"].get("can_post_messages") is False:
                g.permission_checked=False
                db.commit()
                return RedirectResponse("/dashboard?group_check=no_post_rights#groups",303)
        g.permission_checked=True
        db.commit()
        return RedirectResponse("/dashboard?group_check=ok#groups",303)
    except Exception:
        g.permission_checked=False
        db.commit()
        return RedirectResponse("/dashboard?group_check=failed#groups",303)
@app.post("/groups/{gid}/delete")
def del_group(gid:int,request:Request,csrf:str=Form(...),db:Session=Depends(db_dep)):
    u,s=require_user(request,db)
    if not csrf_valid(csrf,s):raise HTTPException(403)
    g=db.scalar(select(Group).where(Group.id==gid,Group.user_id==u.id))
    if g:db.delete(g);db.commit()
    return RedirectResponse("/dashboard#groups",303)
@app.post("/drafts")
def save_draft(request:Request,title:str=Form(...),body:str=Form(...),csrf:str=Form(...),db:Session=Depends(db_dep)):
    u,s=require_user(request,db)
    if not csrf_valid(csrf,s):raise HTTPException(403)
    if body.strip():db.add(Draft(user_id=u.id,title=title.strip()[:160] or "Вакансія",body=body.strip()));db.commit()
    return RedirectResponse("/dashboard#drafts",303)
@app.post("/drafts/{did}/delete")
def del_draft(did:int,request:Request,csrf:str=Form(...),db:Session=Depends(db_dep)):
    u,s=require_user(request,db)
    if not csrf_valid(csrf,s):raise HTTPException(403)
    d=db.scalar(select(Draft).where(Draft.id==did,Draft.user_id==u.id))
    if d:db.delete(d);db.commit()
    return RedirectResponse("/dashboard#drafts",303)

@app.post("/posts")
def create_post(request:Request,group_ids:list[int]=Form(...),title:str=Form(...),body:str=Form(...),scheduled_at:str=Form(...),csrf:str=Form(...),db:Session=Depends(db_dep)):
    u,s=require_user(request,db)
    if not csrf_valid(csrf,s):raise HTTPException(403)
    selected=list(dict.fromkeys(group_ids))
    if not selected or len(selected)>10:raise HTTPException(400,"Оберіть від 1 до 10 дозволених чатів для однієї кампанії.")
    groups=db.scalars(select(Group).where(Group.id.in_(selected),Group.user_id==u.id)).all()
    if len(groups)!=len(selected):raise HTTPException(400,"Один або декілька чатів не знайдено.")
    if any(not group.permission_checked for group in groups):
        raise HTTPException(400,"Публікація доступна лише в чатах, де перевірені права бота.")
    if not body.strip() or len(body)>3900:raise HTTPException(400,"Текст має бути від 1 до 3900 символів")
    try:
        dt=datetime.fromisoformat(scheduled_at)
        if dt.tzinfo is None:dt=dt.replace(tzinfo=ZoneInfo("Europe/Kyiv"))
        dt=dt.astimezone(timezone.utc)
    except Exception:raise HTTPException(400,"Некоректна дата публікації")
    if dt<=datetime.now(timezone.utc):raise HTTPException(400,"Оберіть час у майбутньому")
    for group in groups:
        db.add(ScheduledPost(user_id=u.id,group_id=group.id,title=title.strip()[:160] or "Вакансія",body=body.strip(),scheduled_at=dt,status="queued"))
    db.commit()
    return RedirectResponse("/dashboard?created="+str(len(groups))+"#schedule",303)

@app.post("/posts/{pid}/cancel")
def cancel_post(pid:int,request:Request,csrf:str=Form(...),db:Session=Depends(db_dep)):
    u,s=require_user(request,db)
    if not csrf_valid(csrf,s):raise HTTPException(403)
    post=db.scalar(select(ScheduledPost).where(ScheduledPost.id==pid,ScheduledPost.user_id==u.id))
    if post and post.status=="queued":post.status="cancelled";db.commit()
    return RedirectResponse("/dashboard#schedule",303)

async def telegram_publish_due():
    token=os.getenv("TELEGRAM_BOT_TOKEN","").strip()
    if not token:return
    while True:
        try:
            with SessionLocal() as db:
                due=db.scalars(select(ScheduledPost).where(ScheduledPost.status=="queued",ScheduledPost.scheduled_at<=datetime.now(timezone.utc)).order_by(ScheduledPost.scheduled_at).limit(1)).all()
                for post in due:
                    group=db.get(Group,post.group_id)
                    if not group:
                        post.status="failed";post.result="Групу видалено";db.commit();continue
                    parsed=urlparse(group.url)
                    username=parsed.path.strip("/").split("/")[0]
                    if not username or username.startswith("+") or username.startswith("joinchat"):
                        post.status="failed";post.result="Для приватного запрошення потрібне налаштування chat_id";db.commit();continue
                    chat="@"+username.lstrip("@")
                    try:
                        async with httpx.AsyncClient(timeout=15) as client:
                            me=await client.get(f"https://api.telegram.org/bot{token}/getMe")
                            me.raise_for_status(); bot_id=me.json()["result"]["id"]
                            chat_info=await client.get(f"https://api.telegram.org/bot{token}/getChat",params={"chat_id":chat})
                            chat_info.raise_for_status()
                            member=await client.get(f"https://api.telegram.org/bot{token}/getChatMember",params={"chat_id":chat,"user_id":bot_id})
                            member.raise_for_status()
                            status=member.json()["result"]["status"]
                            if status not in ("administrator","creator"):
                                raise RuntimeError("Додайте бота адміністратором цієї групи/каналу")
                            sent=await client.post(f"https://api.telegram.org/bot{token}/sendMessage",json={"chat_id":chat,"text":post.body,"disable_web_page_preview":False})
                            sent.raise_for_status()
                        post.status="published";post.result="Опубліковано в Telegram"
                        add_notification(db,post.user_id,f"Публікацію «{post.title}» успішно надіслано.","/dashboard#schedule")
                    except Exception as exc:
                        post.status="failed";post.result=str(exc)[:480]
                        add_notification(db,post.user_id,f"Не вдалося опублікувати «{post.title}»: {str(exc)[:150]}","/dashboard#schedule")
                    db.commit()
        except Exception:
            pass
        await asyncio.sleep(15)

@app.on_event("startup")
async def start_publisher():
    asyncio.create_task(telegram_publish_due())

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
