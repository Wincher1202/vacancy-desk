import os, secrets, hashlib, hmac, re, base64, asyncio, calendar, logging, time as time_module
from datetime import datetime, timedelta, timezone, date
from zoneinfo import ZoneInfo
from urllib.parse import urlparse, urlencode
from html import escape, unescape
from html.parser import HTMLParser
import httpx
import jwt
from fastapi import FastAPI, Request, Form, Depends, HTTPException, UploadFile, File
from fastapi.responses import HTMLResponse, RedirectResponse, StreamingResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from fastapi.exceptions import RequestValidationError
from sqlalchemy import create_engine, String, Integer, Boolean, DateTime, Date, ForeignKey, Text, select, desc, asc, inspect, text, update, delete, func, case, Index, UniqueConstraint
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker, Session

APP_NAME = "VACANCY DESK"
DEFAULT_TZ = "Europe/Kyiv"
MAX_MESSAGE_CHARS = 3900
COOKIE = "vd_session"
DAYS = 30
COOKIE_SECURE = os.getenv("COOKIE_SECURE", "1").strip().lower() not in ("0", "false", "no", "off")
logger = logging.getLogger("vacancy_desk")


def utcnow():
    return datetime.now(timezone.utc)


def as_utc(value):
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


database_url = os.getenv("DATABASE_URL", "sqlite:///./vacancy_desk.db")
if database_url.startswith("postgres://"):
    database_url = database_url.replace("postgres://", "postgresql+psycopg://", 1)
elif database_url.startswith("postgresql://") and "+psycopg" not in database_url:
    database_url = database_url.replace("postgresql://", "postgresql+psycopg://", 1)
engine = create_engine(database_url, pool_pre_ping=True, connect_args={"check_same_thread": False} if database_url.startswith("sqlite") else {})
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    email: Mapped[str] = mapped_column(String(254), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(256))
    is_admin: Mapped[bool] = mapped_column(Boolean, default=False)
    display_name: Mapped[str] = mapped_column(String(80), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class LoginSession(Base):
    __tablename__ = "login_sessions"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    csrf_token: Mapped[str] = mapped_column(String(64))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)


class Notification(Base):
    __tablename__ = "notifications"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    message: Mapped[str] = mapped_column(String(240))
    target: Mapped[str] = mapped_column(String(80), default="/dashboard")
    is_read: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Group(Base):
    __tablename__ = "groups"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    title: Mapped[str] = mapped_column(String(120))
    folder: Mapped[str] = mapped_column(String(40), default="Мои группы")
    url: Mapped[str] = mapped_column(String(500))
    telegram_chat_id: Mapped[str | None] = mapped_column(String(120), nullable=True)
    permission_checked: Mapped[bool] = mapped_column(Boolean, default=False)
    bot_verified: Mapped[bool] = mapped_column(Boolean, default=False)
    bot_status: Mapped[str] = mapped_column(String(24), default="unverified")
    chat_type: Mapped[str] = mapped_column(String(24), default="unknown")
    username: Mapped[str] = mapped_column(String(120), default="")
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    last_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str] = mapped_column(String(500), default="")
    last_published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    published_count: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True, default=utcnow)


class TelegramIdentity(Base):
    __tablename__ = "telegram_identities"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), unique=True, index=True)
    telegram_id: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    username: Mapped[str] = mapped_column(String(64), default="")
    first_name: Mapped[str] = mapped_column(String(120), default="")
    photo_url: Mapped[str] = mapped_column(String(500), default="")
    connected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class TelegramOIDCState(Base):
    __tablename__ = "telegram_oidc_states"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    state_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    nonce: Mapped[str] = mapped_column(String(128))
    code_verifier: Mapped[str] = mapped_column(String(128))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)


class Draft(Base):
    """Reusable text template. The legacy table name is kept for existing databases."""
    __tablename__ = "drafts"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    title: Mapped[str] = mapped_column(String(160))
    body: Mapped[str] = mapped_column(Text)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Vacancy(Base):
    __tablename__ = "vacancies"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    title: Mapped[str] = mapped_column(String(160))
    description: Mapped[str] = mapped_column(Text, default="")
    salary: Mapped[str] = mapped_column(String(160), default="")
    work_schedule: Mapped[str] = mapped_column(String(200), default="")
    city: Mapped[str] = mapped_column(String(160), default="")
    requirements: Mapped[str] = mapped_column(Text, default="")
    contacts: Mapped[str] = mapped_column(String(300), default="")
    link: Mapped[str] = mapped_column(String(500), default="")
    extra: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True, default=utcnow)


class VacancyVariant(Base):
    __tablename__ = "vacancy_variants"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    vacancy_id: Mapped[int] = mapped_column(ForeignKey("vacancies.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(120), default="Вариант")
    body: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True, default=utcnow)


class Schedule(Base):
    __tablename__ = "schedules"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    vacancy_id: Mapped[int | None] = mapped_column(ForeignKey("vacancies.id", ondelete="SET NULL"), nullable=True, index=True)
    timezone: Mapped[str] = mapped_column(String(64), default=DEFAULT_TZ)
    recurrence: Mapped[str] = mapped_column(String(16), default="once")
    unit: Mapped[str] = mapped_column(String(8), default="day")
    interval: Mapped[int] = mapped_column(Integer, default=1)
    weekdays: Mapped[str] = mapped_column(String(32), default="")
    month_day: Mapped[int | None] = mapped_column(Integer, nullable=True)
    local_time: Mapped[str] = mapped_column(String(5), default="10:00")
    start_date: Mapped[date] = mapped_column(Date)
    end_date: Mapped[date | None] = mapped_column(Date, nullable=True)
    next_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True, index=True)
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    status: Mapped[str] = mapped_column(String(16), default="active", index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True, default=utcnow)


class ScheduleTarget(Base):
    __tablename__ = "schedule_targets"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    schedule_id: Mapped[int] = mapped_column(ForeignKey("schedules.id", ondelete="CASCADE"), index=True)
    group_id: Mapped[int] = mapped_column(ForeignKey("groups.id", ondelete="CASCADE"), index=True)
    variant_id: Mapped[int | None] = mapped_column(ForeignKey("vacancy_variants.id", ondelete="SET NULL"), nullable=True)
    __table_args__ = (UniqueConstraint("schedule_id", "group_id", name="uq_schedule_group"),)


class SupportMessage(Base):
    __tablename__ = "support_messages"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    sender_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    body: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ScheduledPost(Base):
    __tablename__ = "scheduled_posts"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    group_id: Mapped[int] = mapped_column(ForeignKey("groups.id", ondelete="CASCADE"), index=True)
    title: Mapped[str] = mapped_column(String(160))
    body: Mapped[str] = mapped_column(Text)
    scheduled_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    status: Mapped[str] = mapped_column(String(24), default="queued")
    result: Mapped[str] = mapped_column(String(500), default="")
    sending_started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    telegram_message_id: Mapped[str | None] = mapped_column(String(80), nullable=True)
    schedule_id: Mapped[int | None] = mapped_column(ForeignKey("schedules.id", ondelete="SET NULL"), nullable=True, index=True)
    vacancy_id: Mapped[int | None] = mapped_column(ForeignKey("vacancies.id", ondelete="SET NULL"), nullable=True, index=True)
    variant_id: Mapped[int | None] = mapped_column(ForeignKey("vacancy_variants.id", ondelete="SET NULL"), nullable=True)
    occurrence_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    timezone: Mapped[str] = mapped_column(String(64), default=DEFAULT_TZ)
    group_title: Mapped[str] = mapped_column(String(120), default="")
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    retryable: Mapped[bool] = mapped_column(Boolean, default=False)
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True, default=utcnow)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    __table_args__ = (Index("uq_schedule_occurrence_group", "schedule_id", "occurrence_at", "group_id", unique=True),)


def _add_column(conn, table, name, ddl):
    columns = {col["name"] for col in inspect(conn).get_columns(table)}
    if name not in columns:
        conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {name} {ddl}"))
        return True
    return False


Base.metadata.create_all(engine)
with engine.begin() as conn:
    group_added = {}
    for name, ddl in {
        "folder": "VARCHAR(40) NOT NULL DEFAULT 'Мои группы'",
        "telegram_chat_id": "VARCHAR(120)",
        "bot_verified": "BOOLEAN NOT NULL DEFAULT FALSE",
        "bot_status": "VARCHAR(24) NOT NULL DEFAULT 'unverified'",
        "chat_type": "VARCHAR(24) NOT NULL DEFAULT 'unknown'",
        "username": "VARCHAR(120) NOT NULL DEFAULT ''",
        "is_active": "BOOLEAN NOT NULL DEFAULT TRUE",
        "last_checked_at": "TIMESTAMP NULL",
        "last_error": "VARCHAR(500) NOT NULL DEFAULT ''",
        "last_published_at": "TIMESTAMP NULL",
        "published_count": "INTEGER NOT NULL DEFAULT 0",
        "updated_at": "TIMESTAMP NULL",
    }.items():
        group_added[name] = _add_column(conn, "groups", name, ddl)
    for name, ddl in {
        "display_name": "VARCHAR(80) NOT NULL DEFAULT ''",
    }.items():
        _add_column(conn, "users", name, ddl)
    post_added = {}
    for name, ddl in {
        "sending_started_at": "TIMESTAMP NULL",
        "telegram_message_id": "VARCHAR(80) NULL",
        "schedule_id": "INTEGER NULL",
        "vacancy_id": "INTEGER NULL",
        "variant_id": "INTEGER NULL",
        "occurrence_at": "TIMESTAMP NULL",
        "timezone": "VARCHAR(64) NOT NULL DEFAULT 'Europe/Kyiv'",
        "group_title": "VARCHAR(120) NOT NULL DEFAULT ''",
        "attempts": "INTEGER NOT NULL DEFAULT 0",
        "retryable": "BOOLEAN NOT NULL DEFAULT FALSE",
        "published_at": "TIMESTAMP NULL",
        "updated_at": "TIMESTAMP NULL",
    }.items():
        post_added[name] = _add_column(conn, "scheduled_posts", name, ddl)
    if group_added.get("bot_status"):
        conn.execute(text("UPDATE groups SET bot_status='ready' WHERE bot_verified = TRUE AND bot_status = 'unverified'"))
    if group_added.get("published_count") or group_added.get("last_published_at"):
        conn.execute(text("UPDATE groups SET published_count = (SELECT COUNT(*) FROM scheduled_posts p WHERE p.group_id = groups.id AND p.status = 'published'), last_published_at = (SELECT MAX(COALESCE(p.published_at, p.scheduled_at)) FROM scheduled_posts p WHERE p.group_id = groups.id AND p.status = 'published')"))
    conn.execute(text("CREATE UNIQUE INDEX IF NOT EXISTS uq_schedule_occurrence_group ON scheduled_posts (schedule_id, occurrence_at, group_id)"))

app = FastAPI(title=APP_NAME)
app.mount("/static", StaticFiles(directory="static"), name="static")
templates = Jinja2Templates(directory="templates")


# ---------------------------------------------------------------------------
# Formatting, validation and shared helpers
# ---------------------------------------------------------------------------

ALLOWED_HTML_TAGS = {"b", "strong", "i", "em", "u", "ins", "s", "strike", "del", "code", "pre", "blockquote", "a"}
URL_SCHEMES = {"http", "https", "tg", "mailto"}


def _safe_href(value):
    text = (value or "").strip()
    if not text or len(text) > 2048 or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in text) or "\\" in text:
        return False
    try:
        parsed = urlparse(text)
        scheme = (parsed.scheme or "").lower()
        if scheme not in URL_SCHEMES:
            return False
        if parsed.username is not None or parsed.password is not None:
            return False
        if scheme in ("http", "https"):
            host = parsed.hostname
            _ = parsed.port  # Access validates the port; invalid ports raise ValueError.
            if not host:
                return False
            if host.lower() == "localhost":
                return True
            ascii_host = host.encode("idna").decode("ascii").lower()
            if len(ascii_host) > 253 or "." not in ascii_host:
                return False
            return all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in ascii_host.split("."))
        if scheme == "tg":
            return bool(parsed.netloc or parsed.path)
        return scheme == "mailto" and "@" in parsed.path
    except Exception:
        return False


class _TelegramHTML(HTMLParser):
    RAW_TAGS = ("script", "style")

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.out = []
        self.stack = []
        # script/style are raw text in HTML until their matching end tag. A slash on
        # <script/> does not close it in a browser, so there is only one raw mode.
        self.raw = False

    def _anchor_href(self, attrs):
        for key, value in attrs:
            if key.lower() == "href":
                return (value or "").strip()
        return ""

    def handle_starttag(self, tag, attrs):
        tag = tag.lower()
        if tag in self.RAW_TAGS:
            self.raw = True
            return
        if self.raw:
            return
        if tag == "br":
            self.out.append("\n")
            return
        if tag not in ALLOWED_HTML_TAGS:
            return
        if tag == "a":
            href = self._anchor_href(attrs)
            if "a" in self.stack or not _safe_href(href):
                return
            self.out.append(f'<a href="{escape(href, quote=True)}">')
        else:
            self.out.append(f"<{tag}>")
        self.stack.append(tag)

    def handle_startendtag(self, tag, attrs):
        tag = tag.lower()
        if tag in self.RAW_TAGS:
            if not self.raw:
                self.raw = True
            return
        if self.raw:
            return
        if tag == "br":
            self.out.append("\n")
            return
        if tag not in ALLOWED_HTML_TAGS:
            return
        if tag == "a":
            href = self._anchor_href(attrs)
            if "a" not in self.stack and _safe_href(href):
                self.out.append(f'<a href="{escape(href, quote=True)}"></a>')
            return
        self.out.append(f"<{tag}></{tag}>")

    def handle_endtag(self, tag):
        tag = tag.lower()
        if tag in self.RAW_TAGS:
            # HTMLParser recognizes the first closing tag even inside a quoted JS
            # string. Browsers do too, so never pass this token stream to Telegram.
            if self.raw:
                self.raw = False
            return
        if self.raw or tag not in ALLOWED_HTML_TAGS or tag not in self.stack:
            return
        while self.stack:
            current = self.stack.pop()
            self.out.append(f"</{current}>")
            if current == tag:
                break

    def handle_data(self, data):
        if not self.raw:
            self.out.append(escape(data, quote=False))

    def handle_comment(self, data):
        return

    def finish(self):
        while self.stack:
            self.out.append(f"</{self.stack.pop()}>")
        self.close()
        return "".join(self.out)


def sanitize_telegram_html(raw):
    parser = _TelegramHTML()
    try:
        parser.feed(str(raw or ""))
        result = parser.finish()
    except Exception:
        # A parser failure must never turn unvalidated markup into active HTML.
        result = escape(str(raw or ""), quote=False)
    return result.strip()


def message_plain_text(safe_html):
    return unescape(re.sub(r"<[^>]+>", "", safe_html or ""))


def clean_message(raw, empty_message="Текст сообщения не может быть пустым."):
    safe = sanitize_telegram_html(raw)
    plain = message_plain_text(safe).strip()
    if not plain:
        raise HTTPException(400, empty_message)
    if len(plain) > MAX_MESSAGE_CHARS:
        raise HTTPException(400, f"Текст сообщения слишком длинный: {len(plain)} из {MAX_MESSAGE_CHARS} символов.")
    return safe


def clean_optional_html(raw, max_chars=MAX_MESSAGE_CHARS):
    value = str(raw or "").strip()
    if not value:
        return ""
    safe = sanitize_telegram_html(value)
    if len(message_plain_text(safe)) > max_chars:
        raise HTTPException(400, "Один из текстовых блоков слишком длинный.")
    return safe


def normalize_user_link(raw):
    value = str(raw or "").strip()
    if not value:
        return ""
    if len(value) > 500 or any(ch in value for ch in "\r\n\t "):
        raise HTTPException(400, "Ссылка должна быть одним адресом без пробелов (до 500 символов).")
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", value):
        value = "https://" + value
    if not _safe_href(value):
        raise HTTPException(400, "Ссылка должна начинаться с https://, http://, tg:// или mailto:.")
    return value


def build_vacancy_body(vacancy):
    lines = [f"<b>{escape(str(vacancy.title or '').strip())}</b>"]
    description = sanitize_telegram_html(vacancy.description or "")
    if message_plain_text(description).strip():
        lines += ["", description]
    details = []
    if (vacancy.salary or "").strip():
        details.append(f"💰 <b>Зарплата:</b> {escape(vacancy.salary.strip())}")
    if (vacancy.work_schedule or "").strip():
        details.append(f"🕒 <b>График:</b> {escape(vacancy.work_schedule.strip())}")
    if (vacancy.city or "").strip():
        details.append(f"📍 <b>Город:</b> {escape(vacancy.city.strip())}")
    if details:
        lines += [""] + details
    requirements = sanitize_telegram_html(vacancy.requirements or "")
    if message_plain_text(requirements).strip():
        lines += ["", "✅ <b>Требования:</b>", requirements]
    if (vacancy.contacts or "").strip():
        lines += ["", f"📞 <b>Контакты:</b> {escape(vacancy.contacts.strip())}"]
    if (vacancy.link or "").strip():
        href = vacancy.link.strip()
        if _safe_href(href):
            lines += ["", f'🔗 <a href="{escape(href, quote=True)}">{escape(href)}</a>']
        else:
            lines += ["", f"🔗 {escape(href)}"]
    extra = sanitize_telegram_html(vacancy.extra or "")
    if message_plain_text(extra).strip():
        lines += ["", extra]
    return "\n".join(lines).strip()


def validate_vacancy_body(vacancy):
    body = build_vacancy_body(vacancy)
    plain = message_plain_text(body).strip()
    if not plain:
        raise HTTPException(400, "Заполните название вакансии.")
    if len(plain) > MAX_MESSAGE_CHARS:
        raise HTTPException(400, f"Итоговый текст вакансии слишком длинный: {len(plain)} из {MAX_MESSAGE_CHARS} символов.")
    return body


def resolve_chat_id(group):
    chat_id = (group.telegram_chat_id or "").strip()
    if chat_id:
        return chat_id
    path = urlparse(group.url).path.strip("/")
    if path and "/" not in path and not path.startswith(("+", "joinchat", "c/")):
        return "@" + path
    return ""


def chat_handle(group):
    if (group.username or "").strip():
        return "@" + group.username.strip().lstrip("@")
    chat_id = (group.telegram_chat_id or "").strip()
    if chat_id:
        return chat_id if chat_id.startswith("@") else chat_id
    path = urlparse(group.url).path.strip("/")
    if path and "/" not in path and not path.startswith(("+", "joinchat", "c/")):
        return "@" + path
    return "ID не указан"


CHAT_TYPE_LABELS = {"group": "Группа", "supergroup": "Супергруппа", "channel": "Канал", "bot": "Бот", "private": "Личный чат", "unknown": "Не определён"}
BOT_STATUS_LABELS = {"unverified": "Не проверен", "ready": "Права подтверждены", "no_permission": "Нет прав на публикацию", "unreachable": "Чат недоступен боту"}
JOB_STATUS_LABELS = {"queued": "Запланировано", "ready": "Готово к отправке", "sending": "Отправляется", "published": "Опубликовано", "failed": "Ошибка", "cancelled": "Отменено", "paused": "На паузе"}
SCHEDULE_STATUS_LABELS = {"active": "Активно", "paused": "На паузе", "completed": "Завершено", "cancelled": "Отменено"}
WEEKDAY_SHORT = {0: "Пн", 1: "Вт", 2: "Ср", 3: "Чт", 4: "Пт", 5: "Сб", 6: "Вс"}
WEEKDAY_LONG = {0: "понедельник", 1: "вторник", 2: "среда", 3: "четверг", 4: "пятница", 5: "суббота", 6: "воскресенье"}
COMMON_TIMEZONES = ["Europe/Kyiv", "Europe/Moscow", "Europe/Minsk", "Europe/Kaliningrad", "Europe/Warsaw", "Europe/Berlin", "Europe/London", "Europe/Paris", "Europe/Istanbul", "Asia/Almaty", "Asia/Tbilisi", "Asia/Yerevan", "Asia/Baku", "Asia/Tashkent", "Asia/Bishkek", "Asia/Dushanbe", "Asia/Ashgabat", "Asia/Dubai", "Asia/Yekaterinburg", "Asia/Novosibirsk", "Asia/Krasnoyarsk", "Asia/Irkutsk", "Asia/Yakutsk", "Asia/Vladivostok", "Asia/Magadan", "Asia/Kamchatka", "America/New_York", "America/Chicago", "America/Denver", "America/Los_Angeles", "UTC"]


def local_time_filter(value, tz_name=DEFAULT_TZ):
    if value is None:
        return "—"
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    try:
        return value.astimezone(ZoneInfo(tz_name or DEFAULT_TZ)).strftime("%d.%m.%Y %H:%M")
    except Exception:
        return value.astimezone(ZoneInfo(DEFAULT_TZ)).strftime("%d.%m.%Y %H:%M")


def weekday_short_list(csv_value):
    return [WEEKDAY_SHORT[d] for d in parse_weekdays(csv_value)]


def parse_weekdays(raw):
    if isinstance(raw, (list, tuple, set)):
        candidates = raw
    else:
        candidates = str(raw or "").split(",")
    result = []
    for item in candidates:
        try:
            value = int(str(item).strip())
            if 0 <= value <= 6 and value not in result:
                result.append(value)
        except Exception:
            pass
    return sorted(result)


def describe_recurrence(schedule):
    time_label = schedule.local_time or "—"
    if schedule.recurrence == "once":
        text = "Однократно"
    elif schedule.recurrence == "daily":
        text = "Ежедневно" if int(schedule.interval or 1) == 1 else f"Каждые {schedule.interval} дн."
    elif schedule.recurrence == "weekly":
        days = ", ".join(weekday_short_list(schedule.weekdays)) or "—"
        text = ("Еженедельно: " if int(schedule.interval or 1) == 1 else f"Каждые {schedule.interval} нед.: ") + days
    elif schedule.unit == "month":
        text = ("Ежемесячно" if int(schedule.interval or 1) == 1 else f"Каждые {schedule.interval} мес.") + f", {schedule.month_day or schedule.start_date.day} число"
    elif schedule.unit == "week":
        days = ", ".join(weekday_short_list(schedule.weekdays)) or "—"
        text = ("Еженедельно: " if int(schedule.interval or 1) == 1 else f"Каждые {schedule.interval} нед.: ") + days
    else:
        text = "Ежедневно" if int(schedule.interval or 1) == 1 else f"Каждые {schedule.interval} дн."
    text += f" в {time_label}"
    if schedule.end_date and schedule.recurrence != "once":
        text += f", до {schedule.end_date.strftime('%d.%m.%Y')}"
    return text


templates.env.filters["local_time"] = local_time_filter
templates.env.filters["kyiv_time"] = local_time_filter
templates.env.globals.update(
    chat_handle=chat_handle,
    chat_type_label=lambda value: CHAT_TYPE_LABELS.get(value or "unknown", "Не определён"),
    bot_status_label=lambda value: BOT_STATUS_LABELS.get(value or "unverified", "Не проверен"),
    job_status_label=lambda value: JOB_STATUS_LABELS.get(value or "queued", value or ""),
    schedule_status_label=lambda value: SCHEDULE_STATUS_LABELS.get(value or "active", value or ""),
    describe_recurrence=describe_recurrence,
    weekday_short=WEEKDAY_SHORT,
    weekday_short_list=weekday_short_list,
    common_timezones=COMMON_TIMEZONES,
    default_timezone=DEFAULT_TZ,
    max_message_chars=MAX_MESSAGE_CHARS,
)


def db_dep():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def hash_text(s):
    return hashlib.sha256(s.encode()).hexdigest()


def pw_hash(password):
    salt = secrets.token_bytes(16)
    return salt.hex() + ":" + hashlib.scrypt(password.encode(), salt=salt, n=2 ** 14, r=8, p=1).hex()


def pw_check(password, stored):
    try:
        sh, dh = stored.split(":", 1)
        return hmac.compare_digest(hashlib.scrypt(password.encode(), salt=bytes.fromhex(sh), n=2 ** 14, r=8, p=1).hex(), dh)
    except Exception:
        return False


def auth(request, db):
    raw = request.cookies.get(COOKIE)
    if not raw:
        return None, None
    session = db.scalar(select(LoginSession).where(LoginSession.token_hash == hash_text(raw)))
    if not session:
        return None, None
    if as_utc(session.expires_at) < utcnow():
        db.delete(session)
        db.commit()
        return None, None
    return db.get(User, session.user_id), session


def csrf_valid(token, session):
    return bool(session and token and hmac.compare_digest(str(token), session.csrf_token))


def require_user(request, db):
    user, session = auth(request, db)
    if not user:
        raise HTTPException(401, "Сначала войдите в аккаунт.")
    return user, session


def add_notification(db, user_id, message, target="/dashboard"):
    db.add(Notification(user_id=user_id, message=message[:240], target=target[:80]))


def flash_redirect(path, msg=None, err=None, **params):
    base, separator, fragment = path.partition("#")
    query = {k: v for k, v in params.items() if v is not None}
    if msg:
        query["msg"] = msg
    if err:
        query["err"] = err
    location = base + (("?" + urlencode(query)) if query else "")
    if separator:
        location += "#" + fragment
    return RedirectResponse(location, status_code=303)


def render(request, name, ctx=None, status=200):
    context = {"request": request, "app_name": APP_NAME}
    if ctx:
        context.update(ctx)
    return templates.TemplateResponse(name, context, status_code=status)


def start_session(resp, db, user):
    raw = secrets.token_urlsafe(36)
    csrf_token = secrets.token_urlsafe(24)
    db.add(LoginSession(token_hash=hash_text(raw), user_id=user.id, csrf_token=csrf_token, expires_at=utcnow() + timedelta(days=DAYS)))
    db.commit()
    resp.set_cookie(COOKIE, raw, max_age=DAYS * 86400, httponly=True, secure=COOKIE_SECURE, samesite="lax", path="/")
    return csrf_token


def oidc_configured():
    return bool(os.getenv("TELEGRAM_OIDC_CLIENT_ID", "").strip() and os.getenv("TELEGRAM_OIDC_CLIENT_SECRET", "").strip() and os.getenv("PUBLIC_BASE_URL", "").strip())


def bot_token_configured():
    return bool(os.getenv("TELEGRAM_BOT_TOKEN", "").strip())


# ---------------------------------------------------------------------------
# Authentication, profile, support and admin
# ---------------------------------------------------------------------------

@app.get("/health")
def health():
    return {"status": "ok", "service": APP_NAME}


@app.get("/")
def home(request: Request, db: Session = Depends(db_dep)):
    user, _ = auth(request, db)
    return RedirectResponse("/dashboard" if user else "/login", 303)


@app.get("/register")
def register_page(request: Request):
    return render(request, "auth.html", {"mode": "register", "error": None})


@app.post("/register")
def register(request: Request, email: str = Form(...), password: str = Form(...), password2: str = Form(...), db: Session = Depends(db_dep)):
    email = email.strip().lower()
    if "@" not in email or len(email) > 254:
        return render(request, "auth.html", {"mode": "register", "error": "Укажите корректный email."}, 400)
    if len(password) < 10:
        return render(request, "auth.html", {"mode": "register", "error": "Пароль должен содержать минимум 10 символов."}, 400)
    if password != password2:
        return render(request, "auth.html", {"mode": "register", "error": "Пароли не совпадают."}, 400)
    if db.scalar(select(User).where(User.email == email)):
        return render(request, "auth.html", {"mode": "register", "error": "Этот email уже зарегистрирован."}, 409)
    admin_email = os.getenv("ADMIN_EMAIL", "").strip().lower()
    user = User(email=email, password_hash=pw_hash(password), is_admin=bool(admin_email and email == admin_email), display_name=email.split("@")[0][:80])
    db.add(user)
    db.commit()
    db.refresh(user)
    response = RedirectResponse("/dashboard", 303)
    start_session(response, db, user)
    return response


@app.get("/login")
def login_page(request: Request):
    return render(request, "auth.html", {"mode": "login", "error": None})


@app.post("/login")
def login(request: Request, email: str = Form(...), password: str = Form(...), db: Session = Depends(db_dep)):
    normalized_email = email.strip().lower()
    user = db.scalar(select(User).where(User.email == normalized_email))
    if not user or not pw_check(password, user.password_hash):
        return render(request, "auth.html", {"mode": "login", "error": "Неверный email или пароль."}, 401)
    admin_email = os.getenv("ADMIN_EMAIL", "").strip().lower()
    if admin_email and normalized_email == admin_email and not user.is_admin:
        user.is_admin = True
        db.commit()
    response = RedirectResponse("/dashboard", 303)
    start_session(response, db, user)
    return response


@app.post("/logout")
def logout(request: Request, csrf: str = Form(...), db: Session = Depends(db_dep)):
    user, session = require_user(request, db)
    if not csrf_valid(csrf, session):
        raise HTTPException(403, "Недействительный токен формы.")
    db.delete(session)
    db.commit()
    response = RedirectResponse("/login", 303)
    response.delete_cookie(COOKIE, path="/")
    return response


@app.get("/profile")
def profile_page(request: Request, db: Session = Depends(db_dep)):
    user, session = auth(request, db)
    if not user:
        return RedirectResponse("/login", 303)
    chat_count = db.scalar(select(func.count(Group.id)).where(Group.user_id == user.id)) or 0
    identity = db.scalar(select(TelegramIdentity).where(TelegramIdentity.user_id == user.id))
    return render(request, "profile.html", {"user": user, "session": session, "nav_chat_count": chat_count, "telegram_identity": identity, "oidc_configured": oidc_configured(), "bot_configured": bot_token_configured()})


@app.post("/profile")
def update_profile(request: Request, display_name: str = Form(""), csrf: str = Form(...), db: Session = Depends(db_dep)):
    user, session = require_user(request, db)
    if not csrf_valid(csrf, session):
        raise HTTPException(403, "Недействительный токен формы.")
    user.display_name = display_name.strip()[:80]
    db.commit()
    return flash_redirect("/profile", msg="Данные профиля сохранены.")


@app.post("/profile/password")
def change_password(request: Request, current_password: str = Form(...), new_password: str = Form(...), confirm_password: str = Form(...), csrf: str = Form(...), db: Session = Depends(db_dep)):
    user, session = require_user(request, db)
    if not csrf_valid(csrf, session):
        raise HTTPException(403, "Недействительный токен формы.")
    if not pw_check(current_password, user.password_hash):
        return flash_redirect("/profile", err="Текущий пароль введён неверно.")
    if len(new_password) < 10:
        return flash_redirect("/profile", err="Новый пароль должен содержать минимум 10 символов.")
    if new_password != confirm_password:
        return flash_redirect("/profile", err="Новые пароли не совпадают.")
    user.password_hash = pw_hash(new_password)
    db.query(LoginSession).filter(LoginSession.user_id == user.id, LoginSession.id != session.id).delete(synchronize_session=False)
    db.commit()
    return flash_redirect("/profile", msg="Пароль изменён. Остальные активные сессии завершены.")


@app.post("/notifications/read")
def read_notifications(request: Request, csrf: str = Form(...), db: Session = Depends(db_dep)):
    user, session = require_user(request, db)
    if not csrf_valid(csrf, session):
        raise HTTPException(403, "Недействительный токен формы.")
    db.query(Notification).filter(Notification.user_id == user.id, Notification.is_read == False).update({Notification.is_read: True}, synchronize_session=False)
    db.commit()
    return RedirectResponse("/dashboard#notifications", 303)


@app.post("/support")
def support(request: Request, body: str = Form(...), csrf: str = Form(...), db: Session = Depends(db_dep)):
    user, session = require_user(request, db)
    if not csrf_valid(csrf, session):
        raise HTTPException(403, "Недействительный токен формы.")
    body = body.strip()
    if body and len(body) <= 4000:
        db.add(SupportMessage(user_id=user.id, sender_id=user.id, body=body))
        db.commit()
    return RedirectResponse("/dashboard#support", 303)


@app.get("/admin")
def admin(request: Request, db: Session = Depends(db_dep)):
    user, session = auth(request, db)
    if not user:
        return RedirectResponse("/login", 303)
    if not user.is_admin:
        raise HTTPException(403, "Доступно только администратору.")
    users = db.scalars(select(User).order_by(desc(User.created_at))).all()
    messages = db.scalars(select(SupportMessage).order_by(desc(SupportMessage.created_at)).limit(100)).all()
    owners = {x.id: x.email for x in users}
    return render(request, "admin.html", {"user": user, "session": session, "users": users, "messages": messages, "owners": owners})


@app.post("/admin/reply/{uid}")
def admin_reply(uid: int, request: Request, body: str = Form(...), csrf: str = Form(...), db: Session = Depends(db_dep)):
    user, session = require_user(request, db)
    if not user.is_admin:
        raise HTTPException(403, "Доступно только администратору.")
    if not csrf_valid(csrf, session):
        raise HTTPException(403, "Недействительный токен формы.")
    if not db.get(User, uid):
        raise HTTPException(404, "Пользователь не найден.")
    body = body.strip()
    if body and len(body) <= 4000:
        db.add(SupportMessage(user_id=uid, sender_id=user.id, body=body))
        add_notification(db, uid, "Поддержка ответила на ваше обращение.", "/dashboard#support")
        db.commit()
    return RedirectResponse("/admin", 303)


# ---------------------------------------------------------------------------
# Telegram Account
# ---------------------------------------------------------------------------

_bot_status_cache = {"at": 0.0, "token": "", "data": None}


async def check_bot_connection(force=False):
    token = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
    if not token:
        return {"configured": False, "ok": False, "error": "TELEGRAM_BOT_TOKEN не настроен в переменных окружения Render."}
    now = time_module.monotonic()
    if not force and _bot_status_cache["data"] and _bot_status_cache["token"] == token and now - _bot_status_cache["at"] < 60:
        return _bot_status_cache["data"]
    result = {"configured": True, "ok": False, "error": "Не удалось связаться с Telegram Bot API."}
    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            response = await client.get(f"https://api.telegram.org/bot{token}/getMe")
            payload = response.json()
        if response.is_success and payload.get("ok"):
            info = payload.get("result") or {}
            result = {"configured": True, "ok": True, "id": info.get("id"), "username": info.get("username") or "", "first_name": info.get("first_name") or "", "error": ""}
        elif payload.get("description"):
            result["error"] = "Telegram отклонил проверку бота: " + str(payload.get("description"))[:200]
    except Exception:
        result = {"configured": True, "ok": False, "error": "Не удалось связаться с Telegram Bot API. Проверьте токен и доступ к сети."}
    _bot_status_cache.update({"at": now, "token": token, "data": result})
    return result


@app.get("/telegram")
async def telegram_page(request: Request, db: Session = Depends(db_dep)):
    user, session = auth(request, db)
    if not user:
        return RedirectResponse("/login", 303)
    identity = db.scalar(select(TelegramIdentity).where(TelegramIdentity.user_id == user.id))
    bot = await check_bot_connection()
    chat_count = db.scalar(select(func.count(Group.id)).where(Group.user_id == user.id)) or 0
    verified_chats = db.scalar(select(func.count(Group.id)).where(Group.user_id == user.id, Group.bot_verified == True, Group.permission_checked == True)) or 0
    return render(request, "telegram.html", {"user": user, "session": session, "identity": identity, "bot": bot, "oidc_ready": oidc_configured(), "nav_chat_count": chat_count, "verified_chats": verified_chats})


@app.post("/telegram/check")
async def telegram_check(request: Request, csrf: str = Form(...), db: Session = Depends(db_dep)):
    user, session = require_user(request, db)
    if not csrf_valid(csrf, session):
        raise HTTPException(403, "Недействительный токен формы.")
    bot = await check_bot_connection(force=True)
    if bot.get("ok"):
        return flash_redirect("/telegram", msg=f"Бот на связи: @{bot.get('username', '')}. Проверка состояния завершена.")
    return flash_redirect("/telegram", err=bot.get("error") or "Не удалось проверить состояние бота.")


@app.get("/telegram/connect")
def telegram_connect(request: Request, db: Session = Depends(db_dep)):
    user, session = require_user(request, db)
    client_id = os.getenv("TELEGRAM_OIDC_CLIENT_ID", "").strip()
    base_url = os.getenv("PUBLIC_BASE_URL", "").strip().rstrip("/")
    if not client_id or not os.getenv("TELEGRAM_OIDC_CLIENT_SECRET", "").strip() or not base_url:
        raise HTTPException(503, "Telegram Login не настроен: нужны TELEGRAM_OIDC_CLIENT_ID, TELEGRAM_OIDC_CLIENT_SECRET и PUBLIC_BASE_URL.")
    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    db.add(TelegramOIDCState(state_hash=hash_text(state), user_id=user.id, nonce=nonce, code_verifier=verifier, expires_at=utcnow() + timedelta(minutes=10)))
    db.commit()
    callback = base_url + "/telegram/callback"
    params = {"client_id": client_id, "redirect_uri": callback, "response_type": "code", "scope": "openid profile", "state": state, "nonce": nonce, "code_challenge": challenge, "code_challenge_method": "S256"}
    return RedirectResponse("https://oauth.telegram.org/auth?" + urlencode(params), 303)


@app.get("/telegram/callback")
async def telegram_callback(request: Request, state: str = "", code: str = "", error: str = "", db: Session = Depends(db_dep)):
    user, session = require_user(request, db)
    if error:
        raise HTTPException(400, "Вход через Telegram отменён или не выполнен.")
    if not state or not code:
        raise HTTPException(400, "Telegram не вернул код авторизации.")
    pending = db.scalar(select(TelegramOIDCState).where(TelegramOIDCState.state_hash == hash_text(state), TelegramOIDCState.user_id == user.id))
    if not pending:
        raise HTTPException(400, "Ссылка авторизации недействительна или уже использована.")
    expiry = as_utc(pending.expires_at)
    if expiry < utcnow():
        db.delete(pending)
        db.commit()
        raise HTTPException(400, "Время авторизации истекло. Попробуйте ещё раз.")
    nonce = pending.nonce
    verifier = pending.code_verifier
    db.delete(pending)
    db.commit()
    client_id = os.getenv("TELEGRAM_OIDC_CLIENT_ID", "").strip()
    secret = os.getenv("TELEGRAM_OIDC_CLIENT_SECRET", "").strip()
    base_url = os.getenv("PUBLIC_BASE_URL", "").strip().rstrip("/")
    callback = base_url + "/telegram/callback"
    try:
        async with httpx.AsyncClient(timeout=20) as client:
            token_response = await client.post("https://oauth.telegram.org/token", auth=(client_id, secret), data={"grant_type": "authorization_code", "code": code, "redirect_uri": callback, "client_id": client_id, "code_verifier": verifier})
        token_data = token_response.json()
    except Exception:
        raise HTTPException(400, "Не удалось получить ответ от Telegram при проверке входа.")
    if not token_response.is_success or not token_data.get("id_token"):
        raise HTTPException(400, "Telegram не подтвердил авторизацию.")
    try:
        signing_key = jwt.PyJWKClient("https://oauth.telegram.org/.well-known/jwks.json").get_signing_key_from_jwt(token_data["id_token"]).key
        claims = jwt.decode(token_data["id_token"], signing_key, algorithms=["RS256"], audience=client_id, issuer="https://oauth.telegram.org")
        if not hmac.compare_digest(str(claims.get("nonce", "")), nonce):
            raise ValueError("Invalid nonce")
    except Exception:
        raise HTTPException(400, "Не удалось проверить подпись или данные Telegram Login.")
    telegram_id = str(claims.get("sub") or "")
    if not telegram_id:
        raise HTTPException(400, "Telegram не вернул идентификатор аккаунта.")
    linked = db.scalar(select(TelegramIdentity).where(TelegramIdentity.telegram_id == telegram_id))
    if linked and linked.user_id != user.id:
        raise HTTPException(409, "Этот Telegram уже подключён к другому аккаунту VACANCY DESK.")
    identity = db.scalar(select(TelegramIdentity).where(TelegramIdentity.user_id == user.id))
    if identity and identity.telegram_id != telegram_id:
        db.delete(identity)
        db.flush()
        identity = None
    if not identity:
        identity = TelegramIdentity(user_id=user.id, telegram_id=telegram_id)
    identity.username = str(claims.get("preferred_username") or "")[:64]
    identity.first_name = str(claims.get("given_name") or claims.get("name") or "")[:120]
    identity.photo_url = str(claims.get("picture") or "")[:500]
    identity.connected_at = utcnow()
    db.add(identity)
    db.commit()
    return flash_redirect("/telegram", msg="Telegram-аккаунт успешно подключён. Это подтверждение личности; публикации по-прежнему отправляет бот.")


@app.post("/telegram/disconnect")
def telegram_disconnect(request: Request, csrf: str = Form(...), db: Session = Depends(db_dep)):
    user, session = require_user(request, db)
    if not csrf_valid(csrf, session):
        raise HTTPException(403, "Недействительный токен формы.")
    identity = db.scalar(select(TelegramIdentity).where(TelegramIdentity.user_id == user.id))
    if identity:
        db.delete(identity)
        db.commit()
    return flash_redirect("/telegram", msg="Telegram-аккаунт отключён. Публикующий бот и чаты остались без изменений.")


# ---------------------------------------------------------------------------
# Error handling
# ---------------------------------------------------------------------------

def safe_back_url(request):
    fallback = "/dashboard"
    referer = request.headers.get("referer") or ""
    # Validate the header as received: trimming would hide CR/LF or edge whitespace.
    if not referer or len(referer) > 4096 or "\\" in referer or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in referer):
        return fallback
    try:
        parsed = urlparse(referer)
        if referer.startswith("/") and not referer.startswith("//"):
            return referer if not parsed.scheme and not parsed.netloc else fallback
        if parsed.scheme.lower() in ("http", "https") and parsed.netloc.lower() == request.url.netloc.lower():
            return referer
    except Exception:
        pass
    return fallback


@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: HTTPException):
    if request.url.path.startswith("/health") or request.url.path.startswith("/internal/"):
        return JSONResponse({"detail": exc.detail}, status_code=exc.status_code)
    detail = exc.detail if isinstance(exc.detail, str) else "Не удалось выполнить действие."
    return render(request, "error.html", {"status_code": exc.status_code, "detail": detail, "back_url": safe_back_url(request)}, status=exc.status_code)


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    if request.url.path.startswith("/health"):
        return JSONResponse({"detail": "validation error"}, status_code=400)
    return render(request, "error.html", {"status_code": 400, "detail": "Проверьте заполнение полей формы и попробуйте снова.", "back_url": safe_back_url(request)}, status=400)


# ---------------------------------------------------------------------------
# Chats
# ---------------------------------------------------------------------------

def normalize_tme_url(url):
    value = (url or "").strip()
    parsed = urlparse(value)
    if parsed.scheme not in ("https", "http") or parsed.netloc.lower() not in ("t.me", "www.t.me"):
        raise HTTPException(400, "Укажите корректную ссылку вида https://t.me/username.")
    if not parsed.path.strip("/"):
        raise HTTPException(400, "В ссылке нет имени чата.")
    return value


def username_from_tme(url):
    path = urlparse(url).path.strip("/")
    if path and "/" not in path and not path.startswith(("+", "joinchat", "c/")):
        return path.lower()[:120]
    return ""


@app.get("/chats")
def chats_page(request: Request, db: Session = Depends(db_dep)):
    user, session = auth(request, db)
    if not user:
        return RedirectResponse("/login", 303)
    groups = db.scalars(select(Group).where(Group.user_id == user.id).order_by(Group.folder.asc(), Group.title.asc())).all()
    folders = sorted({(g.folder or "Мои группы") for g in groups})
    ready_count = sum(1 for g in groups if g.permission_checked and g.bot_verified and g.is_active)
    return render(request, "chats.html", {"user": user, "session": session, "groups": groups, "folders": folders, "ready_count": ready_count, "nav_chat_count": len(groups)})


@app.post("/groups")
def add_group(request: Request, title: str = Form(""), folder: str = Form("Мои группы"), url: str = Form(...), telegram_chat_id: str = Form(""), csrf: str = Form(...), db: Session = Depends(db_dep)):
    user, session = require_user(request, db)
    if not csrf_valid(csrf, session):
        raise HTTPException(403, "Недействительный токен формы.")
    url = normalize_tme_url(url)
    path = urlparse(url).path.strip("/")
    now = utcnow()
    group = Group(
        user_id=user.id,
        title=title.strip()[:120] or path.split("/")[-1][:120] or "Telegram-чат",
        folder=folder.strip()[:40] or "Мои группы",
        url=url,
        telegram_chat_id=telegram_chat_id.strip()[:120] or None,
        username=username_from_tme(url),
        bot_verified=False,
        bot_status="unverified",
        permission_checked=False,
        is_active=True,
        created_at=now,
        updated_at=now,
    )
    db.add(group)
    db.commit()
    return flash_redirect("/chats", msg="Чат добавлен. Подтвердите разрешение администратора и проверьте права бота.")


@app.post("/groups/import")
async def import_groups(request: Request, csrf: str = Form(...), links_text: str = Form(""), file: UploadFile | None = File(None), db: Session = Depends(db_dep)):
    user, session = require_user(request, db)
    if not csrf_valid(csrf, session):
        raise HTTPException(403, "Недействительный токен формы.")
    raw = links_text or ""
    if file is not None:
        if file.size and file.size > 1024 * 1024:
            raise HTTPException(413, "Файл больше 1 МБ.")
        raw += "\n" + (await file.read()).decode("utf-8-sig", errors="ignore")
    links = re.findall(r"https?://(?:www\.)?t\.me/[A-Za-z0-9_+/-]+", raw, re.IGNORECASE)
    added = 0
    now = utcnow()
    for value in dict.fromkeys(link.rstrip("/") if not link.rstrip("/").endswith("joinchat") else link for link in links):
        parsed = urlparse(value)
        path = parsed.path.strip("/")
        if not path:
            continue
        private = path.startswith("+") or path.startswith("joinchat")
        exists = db.scalar(select(Group).where(Group.user_id == user.id, Group.url == value))
        if not exists:
            db.add(Group(
                user_id=user.id,
                title=path.split("/")[-1][:120] or "Telegram-чат",
                folder="Приватные — укажите Chat ID" if private else "Импортированные",
                url=value,
                telegram_chat_id=None,
                username="" if private else username_from_tme(value),
                bot_verified=False,
                bot_status="unverified",
                is_active=True,
                created_at=now,
                updated_at=now,
            ))
            added += 1
    db.commit()
    return flash_redirect("/chats", msg=f"Импорт завершён: добавлено новых чатов — {added}.", imported=added)


@app.post("/groups/{gid}/confirm")
def confirm_group_permission(gid: int, request: Request, csrf: str = Form(...), confirmed: bool = Form(False), db: Session = Depends(db_dep)):
    user, session = require_user(request, db)
    if not csrf_valid(csrf, session):
        raise HTTPException(403, "Недействительный токен формы.")
    group = db.scalar(select(Group).where(Group.id == gid, Group.user_id == user.id))
    if not group:
        raise HTTPException(404, "Чат не найден.")
    if not confirmed:
        raise HTTPException(400, "Подтвердите, что администратор разрешил публикации.")
    group.permission_checked = True
    group.updated_at = utcnow()
    db.commit()
    return flash_redirect("/chats", msg="Разрешение администратора подтверждено. Теперь можно проверить права бота.")


@app.post("/groups/{gid}/verify-bot")
async def verify_group_bot(gid: int, request: Request, csrf: str = Form(...), db: Session = Depends(db_dep)):
    user, session = require_user(request, db)
    if not csrf_valid(csrf, session):
        raise HTTPException(403, "Недействительный токен формы.")
    group = db.scalar(select(Group).where(Group.id == gid, Group.user_id == user.id))
    if not group:
        raise HTTPException(404, "Чат не найден.")
    if not group.permission_checked:
        return flash_redirect("/chats", err="Сначала подтвердите разрешение администратора чата.")
    token = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
    if not token:
        return flash_redirect("/chats", err="TELEGRAM_BOT_TOKEN не настроен на сервере.")
    chat_id = resolve_chat_id(group)
    now = utcnow()
    group.last_checked_at = now
    group.updated_at = now
    if not chat_id:
        group.bot_verified = False
        group.bot_status = "unreachable"
        group.last_error = "Не удалось определить Chat ID. Укажите числовой ID или публичный @username."
        db.commit()
        return flash_redirect("/chats", err=group.last_error)
    failure_kind = None
    chat_info = {}
    member_info = {}
    try:
        async with httpx.AsyncClient(timeout=15) as client:
            me_response = await client.get(f"https://api.telegram.org/bot{token}/getMe")
            me_data = me_response.json()
            if not me_response.is_success or not me_data.get("ok"):
                failure_kind = "bot"
                raise RuntimeError("bot_check_failed")
            bot_id = (me_data.get("result") or {}).get("id")
            chat_response = await client.get(f"https://api.telegram.org/bot{token}/getChat", params={"chat_id": chat_id})
            chat_data = chat_response.json()
            if not chat_response.is_success or not chat_data.get("ok"):
                failure_kind = "chat"
                raise LookupError("chat_unavailable")
            chat_info = chat_data.get("result") or {}
            member_response = await client.get(f"https://api.telegram.org/bot{token}/getChatMember", params={"chat_id": chat_id, "user_id": bot_id})
            member_data = member_response.json()
            if not member_response.is_success or not member_data.get("ok"):
                failure_kind = "member"
                raise PermissionError("member_unavailable")
            member_info = member_data.get("result") or {}
    except Exception:
        if failure_kind == "bot":
            message = "Не удалось проверить бота: Telegram не принял токен или вернул ошибку."
        elif failure_kind == "chat":
            message = "Telegram не подтвердил доступ бота к этому чату. Проверьте Chat ID, ссылку и добавление бота."
        elif failure_kind == "member":
            message = "Не удалось получить права бота в этом чате. Проверьте, что бот добавлен в чат."
        else:
            message = "Не удалось связаться с Telegram API. Попробуйте проверить чат ещё раз чуть позже."
        group.bot_verified = False
        group.bot_status = "unreachable"
        group.last_error = message
        db.commit()
        return flash_redirect("/chats", err=message)
    group.chat_type = str(chat_info.get("type") or "unknown")[:24]
    group.username = str(chat_info.get("username") or group.username or "")[:120]
    status = member_info.get("status")
    allowed = status in ("administrator", "creator")
    if allowed and member_info.get("can_post_messages") is False:
        allowed = False
    group.bot_verified = allowed
    group.bot_status = "ready" if allowed else "no_permission"
    group.last_error = "" if allowed else "Бот должен быть администратором чата или канала с правом публикации."
    db.commit()
    if not allowed:
        return flash_redirect("/chats", err=group.last_error)
    return flash_redirect("/chats", msg="Права Telegram-бота подтверждены. Чат готов к автоматическим публикациям.")


@app.post("/groups/{gid}/toggle")
def toggle_group(gid: int, request: Request, csrf: str = Form(...), db: Session = Depends(db_dep)):
    user, session = require_user(request, db)
    if not csrf_valid(csrf, session):
        raise HTTPException(403, "Недействительный токен формы.")
    group = db.scalar(select(Group).where(Group.id == gid, Group.user_id == user.id))
    if not group:
        raise HTTPException(404, "Чат не найден.")
    group.is_active = not group.is_active
    group.updated_at = utcnow()
    db.commit()
    return flash_redirect("/chats", msg="Чат включён для кампаний." if group.is_active else "Чат отключён для кампаний. Возобновить публикации в него нельзя до повторного включения.")


@app.post("/groups/{gid}/edit")
def edit_group(gid: int, request: Request, title: str = Form(""), folder: str = Form("Мои группы"), url: str = Form(...), telegram_chat_id: str = Form(""), csrf: str = Form(...), db: Session = Depends(db_dep)):
    user, session = require_user(request, db)
    if not csrf_valid(csrf, session):
        raise HTTPException(403, "Недействительный токен формы.")
    group = db.scalar(select(Group).where(Group.id == gid, Group.user_id == user.id))
    if not group:
        raise HTTPException(404, "Чат не найден.")
    url = normalize_tme_url(url)
    new_chat_id = telegram_chat_id.strip()[:120] or None
    identity_changed = (group.url != url) or ((group.telegram_chat_id or "") != (new_chat_id or ""))
    group.title = title.strip()[:120] or group.title
    group.folder = folder.strip()[:40] or "Мои группы"
    group.url = url
    group.telegram_chat_id = new_chat_id
    if identity_changed:
        group.permission_checked = False
        group.bot_verified = False
        group.bot_status = "unverified"
        group.chat_type = "unknown"
        group.username = username_from_tme(url)
        group.last_checked_at = None
        group.last_error = ""
    group.updated_at = utcnow()
    db.commit()
    if identity_changed:
        return flash_redirect("/chats", msg="Чат изменён. Так как изменилась ссылка или Chat ID, разрешение и права бота нужно подтвердить заново.")
    return flash_redirect("/chats", msg="Информация о чате сохранена.")


@app.post("/groups/{gid}/delete")
def del_group(gid: int, request: Request, csrf: str = Form(...), db: Session = Depends(db_dep)):
    user, session = require_user(request, db)
    if not csrf_valid(csrf, session):
        raise HTTPException(403, "Недействительный токен формы.")
    group = db.scalar(select(Group).where(Group.id == gid, Group.user_id == user.id))
    if not group:
        return flash_redirect("/chats", msg="Чат уже удалён.")
    in_use = db.scalar(select(ScheduleTarget.id).join(Schedule, Schedule.id == ScheduleTarget.schedule_id).where(ScheduleTarget.group_id == gid, Schedule.user_id == user.id, Schedule.status.in_(("active", "paused"))).limit(1))
    if in_use:
        return flash_redirect("/chats", err="Чат входит в активное или приостановленное расписание. Сначала завершите или отмените его либо измените расписание. История чата сохраняется.")
    history = db.scalar(select(ScheduledPost.id).where(ScheduledPost.group_id == gid, ScheduledPost.user_id == user.id).limit(1))
    if history:
        return flash_redirect("/chats", err="У чата есть история публикаций. Она сохраняется для отчётности; удалить такой чат нельзя. Отключите чат для кампаний, чтобы остановить новые публикации.")
    own_schedule_ids = select(Schedule.id).where(Schedule.user_id == user.id)
    # Completed/cancelled schedules never produce new posts. Remove only their own
    # stale target rows; a target of another account is never ours to delete.
    foreign_target = db.scalar(select(ScheduleTarget.id).where(ScheduleTarget.group_id == gid, ScheduleTarget.schedule_id.not_in(own_schedule_ids)).limit(1))
    if foreign_target:
        raise HTTPException(409, "Чат связан с расписанием другого аккаунта. Удаление остановлено.")
    db.execute(delete(ScheduleTarget).where(ScheduleTarget.group_id == gid, ScheduleTarget.schedule_id.in_(own_schedule_ids)))
    db.delete(group)
    db.commit()
    return flash_redirect("/chats", msg="Чат удалён из списка. История публикаций не затрагивается.")


# ---------------------------------------------------------------------------
# Vacancies and reusable templates
# ---------------------------------------------------------------------------

def vacancy_or_404(db, user, vid):
    vacancy = db.scalar(select(Vacancy).where(Vacancy.id == vid, Vacancy.user_id == user.id))
    if not vacancy:
        raise HTTPException(404, "Вакансия не найдена.")
    return vacancy


def vacancy_variants(db, vacancy_id):
    return db.scalars(select(VacancyVariant).where(VacancyVariant.vacancy_id == vacancy_id).order_by(VacancyVariant.id.asc())).all()


def apply_vacancy_form(vacancy, title, description, salary, work_schedule, city, requirements, contacts, link, extra):
    title = (title or "").strip()
    if not title:
        raise HTTPException(400, "Укажите название вакансии.")
    if len(title) > 160:
        raise HTTPException(400, "Название вакансии должно быть не длиннее 160 символов.")
    plain_limits = [("salary", salary, 160, "Зарплата"), ("work_schedule", work_schedule, 200, "График"), ("city", city, 160, "Город"), ("contacts", contacts, 300, "Контакты")]
    for _, value, limit, label in plain_limits:
        if len((value or "").strip()) > limit:
            raise HTTPException(400, f"Поле «{label}» должно быть не длиннее {limit} символов.")
    for value in (description, requirements, extra):
        if len(str(value or "")) > 12000:
            raise HTTPException(400, "Текстовый блок слишком длинный (максимум 12 000 символов в поле).")
    vacancy.title = title
    vacancy.description = clean_optional_html(description)
    vacancy.salary = (salary or "").strip()
    vacancy.work_schedule = (work_schedule or "").strip()
    vacancy.city = (city or "").strip()
    vacancy.requirements = clean_optional_html(requirements)
    vacancy.contacts = (contacts or "").strip()
    vacancy.link = normalize_user_link(link)
    vacancy.extra = clean_optional_html(extra)
    validate_vacancy_body(vacancy)
    vacancy.updated_at = utcnow()


@app.get("/vacancies")
def vacancies_page(request: Request, db: Session = Depends(db_dep)):
    user, session = auth(request, db)
    if not user:
        return RedirectResponse("/login", 303)
    vacancies = db.scalars(select(Vacancy).where(Vacancy.user_id == user.id).order_by(desc(Vacancy.updated_at), desc(Vacancy.id))).all()
    variant_counts = dict(db.execute(select(VacancyVariant.vacancy_id, func.count(VacancyVariant.id)).where(VacancyVariant.user_id == user.id).group_by(VacancyVariant.vacancy_id)).all())
    schedule_counts = dict(db.execute(select(Schedule.vacancy_id, func.count(Schedule.id)).where(Schedule.user_id == user.id, Schedule.status.in_(("active", "paused"))).group_by(Schedule.vacancy_id)).all())
    rows = [{"vacancy": v, "variants": int(variant_counts.get(v.id, 0)), "schedules": int(schedule_counts.get(v.id, 0)), "preview": message_plain_text(build_vacancy_body(v))[:220]} for v in vacancies]
    chat_count = db.scalar(select(func.count(Group.id)).where(Group.user_id == user.id)) or 0
    return render(request, "vacancies.html", {"user": user, "session": session, "rows": rows, "nav_chat_count": chat_count})


@app.get("/vacancies/new")
def vacancy_new_page(request: Request, db: Session = Depends(db_dep)):
    user, session = auth(request, db)
    if not user:
        return RedirectResponse("/login", 303)
    templates_list = db.scalars(select(Draft).where(Draft.user_id == user.id).order_by(desc(Draft.updated_at))).all()
    chat_count = db.scalar(select(func.count(Group.id)).where(Group.user_id == user.id)) or 0
    return render(request, "vacancy_form.html", {"user": user, "session": session, "vacancy": None, "templates": templates_list, "nav_chat_count": chat_count, "heading": "Новая вакансия"})


@app.post("/vacancies")
def create_vacancy(request: Request, title: str = Form(""), description: str = Form(""), salary: str = Form(""), work_schedule: str = Form(""), city: str = Form(""), requirements: str = Form(""), contacts: str = Form(""), link: str = Form(""), extra: str = Form(""), csrf: str = Form(...), db: Session = Depends(db_dep)):
    user, session = require_user(request, db)
    if not csrf_valid(csrf, session):
        raise HTTPException(403, "Недействительный токен формы.")
    now = utcnow()
    vacancy = Vacancy(user_id=user.id, created_at=now, updated_at=now)
    apply_vacancy_form(vacancy, title, description, salary, work_schedule, city, requirements, contacts, link, extra)
    db.add(vacancy)
    db.commit()
    db.refresh(vacancy)
    return flash_redirect(f"/vacancies/{vacancy.id}", msg="Вакансия сохранена. Проверьте предварительный просмотр.")


@app.get("/vacancies/{vid}/edit")
def vacancy_edit_page(vid: int, request: Request, db: Session = Depends(db_dep)):
    user, session = auth(request, db)
    if not user:
        return RedirectResponse("/login", 303)
    vacancy = vacancy_or_404(db, user, vid)
    templates_list = db.scalars(select(Draft).where(Draft.user_id == user.id).order_by(desc(Draft.updated_at))).all()
    chat_count = db.scalar(select(func.count(Group.id)).where(Group.user_id == user.id)) or 0
    return render(request, "vacancy_form.html", {"user": user, "session": session, "vacancy": vacancy, "templates": templates_list, "nav_chat_count": chat_count, "heading": "Редактирование вакансии"})


@app.post("/vacancies/{vid}")
def update_vacancy(vid: int, request: Request, title: str = Form(""), description: str = Form(""), salary: str = Form(""), work_schedule: str = Form(""), city: str = Form(""), requirements: str = Form(""), contacts: str = Form(""), link: str = Form(""), extra: str = Form(""), csrf: str = Form(...), db: Session = Depends(db_dep)):
    user, session = require_user(request, db)
    if not csrf_valid(csrf, session):
        raise HTTPException(403, "Недействительный токен формы.")
    vacancy = vacancy_or_404(db, user, vid)
    apply_vacancy_form(vacancy, title, description, salary, work_schedule, city, requirements, contacts, link, extra)
    db.commit()
    return flash_redirect(f"/vacancies/{vid}", msg="Изменения вакансии сохранены.")


@app.get("/vacancies/{vid}")
def vacancy_detail(vid: int, request: Request, db: Session = Depends(db_dep)):
    user, session = auth(request, db)
    if not user:
        return RedirectResponse("/login", 303)
    vacancy = vacancy_or_404(db, user, vid)
    variants = vacancy_variants(db, vid)
    preview_html = validate_vacancy_body(vacancy)
    chat_count = db.scalar(select(func.count(Group.id)).where(Group.user_id == user.id)) or 0
    return render(request, "vacancy_detail.html", {"user": user, "session": session, "vacancy": vacancy, "variants": variants, "preview_html": preview_html, "nav_chat_count": chat_count})


@app.post("/vacancies/{vid}/duplicate")
def duplicate_vacancy(vid: int, request: Request, csrf: str = Form(...), db: Session = Depends(db_dep)):
    user, session = require_user(request, db)
    if not csrf_valid(csrf, session):
        raise HTTPException(403, "Недействительный токен формы.")
    source = vacancy_or_404(db, user, vid)
    now = utcnow()
    copy_vacancy = Vacancy(user_id=user.id, title=(source.title + " (копия)")[:160], description=source.description, salary=source.salary, work_schedule=source.work_schedule, city=source.city, requirements=source.requirements, contacts=source.contacts, link=source.link, extra=source.extra, created_at=now, updated_at=now)
    db.add(copy_vacancy)
    db.flush()
    for variant in vacancy_variants(db, source.id):
        db.add(VacancyVariant(user_id=user.id, vacancy_id=copy_vacancy.id, name=variant.name, body=variant.body, created_at=now, updated_at=now))
    db.commit()
    return flash_redirect(f"/vacancies/{copy_vacancy.id}/edit", msg="Создана копия вакансии.")


@app.post("/vacancies/{vid}/delete")
def delete_vacancy(vid: int, request: Request, csrf: str = Form(...), db: Session = Depends(db_dep)):
    user, session = require_user(request, db)
    if not csrf_valid(csrf, session):
        raise HTTPException(403, "Недействительный токен формы.")
    vacancy = vacancy_or_404(db, user, vid)
    in_use = db.scalar(select(Schedule.id).where(Schedule.vacancy_id == vid, Schedule.status.in_(("active", "paused"))).limit(1))
    if in_use:
        return flash_redirect(f"/vacancies/{vid}", err="Вакансия используется в активном или приостановленном расписании. Сначала отмените такие расписания.")
    variant_ids = [v.id for v in vacancy_variants(db, vid)]
    if variant_ids:
        db.execute(update(ScheduleTarget).where(ScheduleTarget.variant_id.in_(variant_ids)).values(variant_id=None))
        db.execute(update(ScheduledPost).where(ScheduledPost.variant_id.in_(variant_ids)).values(variant_id=None))
    db.execute(update(Schedule).where(Schedule.vacancy_id == vid).values(vacancy_id=None))
    db.execute(update(ScheduledPost).where(ScheduledPost.vacancy_id == vid).values(vacancy_id=None))
    db.execute(delete(VacancyVariant).where(VacancyVariant.vacancy_id == vid))
    db.delete(vacancy)
    db.commit()
    return flash_redirect("/vacancies", msg="Вакансия удалена. История уже отправленных публикаций сохранена.")


@app.post("/vacancies/{vid}/to-template")
def vacancy_to_template(vid: int, request: Request, csrf: str = Form(...), db: Session = Depends(db_dep)):
    user, session = require_user(request, db)
    if not csrf_valid(csrf, session):
        raise HTTPException(403, "Недействительный токен формы.")
    vacancy = vacancy_or_404(db, user, vid)
    body = validate_vacancy_body(vacancy)
    db.add(Draft(user_id=user.id, title=vacancy.title[:160], body=body, updated_at=utcnow()))
    db.commit()
    return flash_redirect("/templates", msg="Вакансия сохранена как текстовый шаблон.")


@app.post("/vacancies/{vid}/variants")
def create_variant(vid: int, request: Request, name: str = Form(""), body: str = Form(""), csrf: str = Form(...), db: Session = Depends(db_dep)):
    user, session = require_user(request, db)
    if not csrf_valid(csrf, session):
        raise HTTPException(403, "Недействительный токен формы.")
    vacancy = vacancy_or_404(db, user, vid)
    if len(vacancy_variants(db, vid)) >= 20:
        return flash_redirect(f"/vacancies/{vid}#variants", err="Для одной вакансии можно создать не более 20 вариантов текста.")
    clean_body = clean_message(body, "Текст варианта не может быть пустым.")
    clean_name = name.strip()[:120] or f"Вариант {len(vacancy_variants(db, vid)) + 1}"
    now = utcnow()
    db.add(VacancyVariant(user_id=user.id, vacancy_id=vid, name=clean_name, body=clean_body, created_at=now, updated_at=now))
    db.commit()
    return flash_redirect(f"/vacancies/{vid}#variants", msg="Вариант текста добавлен. Его можно выбрать для конкретного чата в расписании.")


@app.post("/vacancies/{vid}/variants/{variant_id}")
def update_variant(vid: int, variant_id: int, request: Request, name: str = Form(""), body: str = Form(""), csrf: str = Form(...), db: Session = Depends(db_dep)):
    user, session = require_user(request, db)
    if not csrf_valid(csrf, session):
        raise HTTPException(403, "Недействительный токен формы.")
    vacancy = vacancy_or_404(db, user, vid)
    variant = db.scalar(select(VacancyVariant).where(VacancyVariant.id == variant_id, VacancyVariant.vacancy_id == vid, VacancyVariant.user_id == user.id))
    if not variant:
        raise HTTPException(404, "Вариант текста не найден.")
    variant.name = name.strip()[:120] or variant.name or f"Вариант {variant.id}"
    variant.body = clean_message(body, "Текст варианта не может быть пустым.")
    variant.updated_at = utcnow()
    db.commit()
    return flash_redirect(f"/vacancies/{vid}#variants", msg="Вариант текста обновлён.")


@app.post("/vacancies/{vid}/variants/{variant_id}/delete")
def delete_variant(vid: int, variant_id: int, request: Request, csrf: str = Form(...), db: Session = Depends(db_dep)):
    user, session = require_user(request, db)
    if not csrf_valid(csrf, session):
        raise HTTPException(403, "Недействительный токен формы.")
    vacancy = vacancy_or_404(db, user, vid)
    variant = db.scalar(select(VacancyVariant).where(VacancyVariant.id == variant_id, VacancyVariant.vacancy_id == vid, VacancyVariant.user_id == user.id))
    if variant:
        db.execute(update(ScheduleTarget).where(ScheduleTarget.variant_id == variant_id).values(variant_id=None))
        db.execute(update(ScheduledPost).where(ScheduledPost.variant_id == variant_id).values(variant_id=None))
        db.delete(variant)
        db.commit()
    return flash_redirect(f"/vacancies/{vid}#variants", msg="Вариант текста удалён. Чаты, где он был выбран, будут использовать основной текст.")


@app.get("/templates")
def templates_page(request: Request, db: Session = Depends(db_dep)):
    user, session = auth(request, db)
    if not user:
        return RedirectResponse("/login", 303)
    templates_list = db.scalars(select(Draft).where(Draft.user_id == user.id).order_by(desc(Draft.updated_at))).all()
    chat_count = db.scalar(select(func.count(Group.id)).where(Group.user_id == user.id)) or 0
    return render(request, "templates.html", {"user": user, "session": session, "drafts": templates_list, "nav_chat_count": chat_count})


@app.get("/drafts")
def legacy_drafts_redirect():
    return RedirectResponse("/templates", 303)


@app.post("/drafts")
def save_draft(request: Request, title: str = Form(...), body: str = Form(...), csrf: str = Form(...), db: Session = Depends(db_dep)):
    user, session = require_user(request, db)
    if not csrf_valid(csrf, session):
        raise HTTPException(403, "Недействительный токен формы.")
    clean_body = clean_message(body, "Текст шаблона не может быть пустым.")
    db.add(Draft(user_id=user.id, title=title.strip()[:160] or "Шаблон", body=clean_body, updated_at=utcnow()))
    db.commit()
    return flash_redirect("/templates", msg="Шаблон сохранён. Его можно вставить в описание вакансии.")


@app.post("/drafts/{did}/update")
def update_draft(did: int, request: Request, title: str = Form(...), body: str = Form(...), csrf: str = Form(...), db: Session = Depends(db_dep)):
    user, session = require_user(request, db)
    if not csrf_valid(csrf, session):
        raise HTTPException(403, "Недействительный токен формы.")
    draft = db.scalar(select(Draft).where(Draft.id == did, Draft.user_id == user.id))
    if not draft:
        raise HTTPException(404, "Шаблон не найден.")
    draft.title = title.strip()[:160] or "Шаблон"
    draft.body = clean_message(body, "Текст шаблона не может быть пустым.")
    draft.updated_at = utcnow()
    db.commit()
    return flash_redirect("/templates", msg="Шаблон обновлён.")


@app.post("/drafts/{did}/delete")
def del_draft(did: int, request: Request, csrf: str = Form(...), db: Session = Depends(db_dep)):
    user, session = require_user(request, db)
    if not csrf_valid(csrf, session):
        raise HTTPException(403, "Недействительный токен формы.")
    draft = db.scalar(select(Draft).where(Draft.id == did, Draft.user_id == user.id))
    if draft:
        db.delete(draft)
        db.commit()
    return flash_redirect("/templates", msg="Шаблон удалён.")


# ---------------------------------------------------------------------------
# Scheduling engine
# ---------------------------------------------------------------------------

def parse_local_time(value):
    match = re.fullmatch(r"([01]\d|2[0-3]):([0-5]\d)", (value or "").strip())
    if not match:
        raise HTTPException(400, "Укажите время в формате ЧЧ:ММ.")
    return int(match.group(1)), int(match.group(2))


def zone_for(tz_name):
    name = (tz_name or DEFAULT_TZ).strip()
    if len(name) > 64:
        raise HTTPException(400, "Слишком длинное имя часового пояса.")
    try:
        return ZoneInfo(name)
    except Exception:
        raise HTTPException(400, "Неизвестный часовой пояс. Выберите значение из списка.")


def _occurrence_datetime(day, tz, hour, minute):
    return datetime(day.year, day.month, day.day, hour, minute, tzinfo=tz).astimezone(timezone.utc)


def next_occurrence_after(schedule, after):
    """Return the first UTC occurrence strictly after ``after`` or None."""
    after = as_utc(after)
    tz = zone_for(schedule.timezone)
    hour, minute = parse_local_time(schedule.local_time)
    if schedule.recurrence == "once":
        candidate = _occurrence_datetime(schedule.start_date, tz, hour, minute)
        if candidate > after:
            return candidate
        return None
    if schedule.end_date and schedule.start_date and schedule.start_date > schedule.end_date:
        return None
    after_local = after.astimezone(tz)
    lower = max(schedule.start_date, after_local.date())
    interval = max(1, int(schedule.interval or 1))
    if schedule.unit == "day":
        diff = (lower - schedule.start_date).days
        step = max(0, (diff + interval - 1) // interval)
        day = schedule.start_date + timedelta(days=step * interval)
        for _ in range(10000):
            if schedule.end_date and day > schedule.end_date:
                return None
            candidate = _occurrence_datetime(day, tz, hour, minute)
            if candidate > after:
                return candidate
            day += timedelta(days=interval)
        return None
    if schedule.unit == "week":
        weekdays = parse_weekdays(schedule.weekdays)
        if not weekdays:
            return None
        anchor = schedule.start_date - timedelta(days=schedule.start_date.weekday())
        day = lower
        for _ in range(367 * 5):
            if schedule.end_date and day > schedule.end_date:
                return None
            week_index = (day - anchor).days // 7
            if week_index >= 0 and week_index % interval == 0 and day.weekday() in weekdays:
                candidate = _occurrence_datetime(day, tz, hour, minute)
                if candidate > after:
                    return candidate
            day += timedelta(days=1)
        return None
    if schedule.unit == "month":
        month_day = max(1, min(31, int(schedule.month_day or schedule.start_date.day)))
        start_index = schedule.start_date.year * 12 + (schedule.start_date.month - 1)
        lower_index = lower.year * 12 + (lower.month - 1)
        base_index = max(start_index, lower_index)
        step = max(0, (base_index - start_index + interval - 1) // interval)
        for _ in range(1000):
            month_index = start_index + step * interval
            year, month_zero = divmod(month_index, 12)
            month = month_zero + 1
            day_number = min(month_day, calendar.monthrange(year, month)[1])
            day = date(year, month, day_number)
            if schedule.end_date and day > schedule.end_date:
                return None
            if day >= schedule.start_date:
                candidate = _occurrence_datetime(day, tz, hour, minute)
                if candidate > after:
                    return candidate
            step += 1
        return None
    return None


def parse_schedule_form(form, now):
    def field(name, default=""):
        value = form.get(name)
        return value.strip() if isinstance(value, str) else default

    recurrence = field("recurrence").lower()
    if recurrence not in ("once", "daily", "weekly", "custom"):
        raise HTTPException(400, "Выберите режим расписания: однократно, ежедневно, еженедельно или свой график.")
    tz_name = field("timezone") or DEFAULT_TZ
    zone_for(tz_name)
    try:
        start_date = date.fromisoformat(field("start_date"))
    except Exception:
        raise HTTPException(400, "Укажите корректную дату первой публикации.")
    local_time = field("local_time")
    parse_local_time(local_time)
    try:
        start_hour, start_minute = map(int, local_time.split(":"))
    except Exception:
        raise HTTPException(400, "Укажите корректное время публикации.")
    if recurrence == "once":
        probe = Schedule(timezone=tz_name, recurrence="once", unit="day", interval=1, weekdays="", month_day=None, local_time=f"{start_hour:02d}:{start_minute:02d}", start_date=start_date, end_date=None)
        if next_occurrence_after(probe, now) is None:
            raise HTTPException(400, "Для однократной публикации выберите время в будущем.")
        return {"timezone": tz_name, "recurrence": "once", "unit": "day", "interval": 1, "weekdays": "", "month_day": None, "local_time": f"{start_hour:02d}:{start_minute:02d}", "start_date": start_date, "end_date": None, "next_run_at": next_occurrence_after(probe, now)}
    raw_interval = field("interval") or "1"
    try:
        interval = int(raw_interval)
    except Exception:
        raise HTTPException(400, "Интервал повторения должен быть целым числом.")
    weekdays = parse_weekdays(form.getlist("weekdays"))
    month_day = None
    if recurrence == "daily":
        unit = "day"
        if not 1 <= interval <= 365:
            raise HTTPException(400, "Интервал для ежедневного графика должен быть от 1 до 365 дней.")
        weekdays_value = ""
    elif recurrence == "weekly":
        unit = "week"
        if not 1 <= interval <= 52:
            raise HTTPException(400, "Интервал для еженедельного графика должен быть от 1 до 52 недель.")
        if not weekdays:
            raise HTTPException(400, "Выберите хотя бы один день недели для еженедельного графика.")
        weekdays_value = ",".join(str(x) for x in weekdays)
    else:
        unit = field("custom_unit") or "day"
        if unit not in ("day", "week", "month"):
            raise HTTPException(400, "Выберите единицу интервала для своего графика: дни, недели или месяцы.")
        limits = {"day": 365, "week": 52, "month": 12}
        minimum = 1
        if not minimum <= interval <= limits[unit]:
            raise HTTPException(400, f"Интервал для своего графика должен быть от 1 до {limits[unit]}.")
        if unit == "week":
            if not weekdays:
                raise HTTPException(400, "Для графика по неделям выберите хотя бы один день недели.")
            weekdays_value = ",".join(str(x) for x in weekdays)
        else:
            weekdays_value = ""
        if unit == "month":
            raw_month_day = field("month_day") or str(start_date.day)
            try:
                month_day = int(raw_month_day)
            except Exception:
                raise HTTPException(400, "Укажите день месяца для ежемесячного графика.")
            if not 1 <= month_day <= 31:
                raise HTTPException(400, "День месяца должен быть от 1 до 31.")
    end_date = None
    raw_end_date = field("end_date")
    if raw_end_date:
        try:
            end_date = date.fromisoformat(raw_end_date)
        except Exception:
            raise HTTPException(400, "Укажите корректную дату окончания расписания или оставьте поле пустым.")
        if end_date < start_date:
            raise HTTPException(400, "Дата окончания не может быть раньше даты первой публикации.")
    probe = Schedule(timezone=tz_name, recurrence=recurrence, unit=unit, interval=interval, weekdays=weekdays_value, month_day=month_day, local_time=f"{start_hour:02d}:{start_minute:02d}", start_date=start_date, end_date=end_date)
    next_run = next_occurrence_after(probe, now)
    if next_run is None:
        raise HTTPException(400, "В выбранном графике нет будущих публикаций. Проверьте дату первой публикации, дни недели и дату окончания.")
    return {"timezone": tz_name, "recurrence": recurrence, "unit": unit, "interval": interval, "weekdays": weekdays_value, "month_day": month_day, "local_time": f"{start_hour:02d}:{start_minute:02d}", "start_date": start_date, "end_date": end_date, "next_run_at": next_run}


def schedule_views(db, user, schedules):
    if not schedules:
        return []
    ids = [s.id for s in schedules]
    targets = db.scalars(select(ScheduleTarget).where(ScheduleTarget.schedule_id.in_(ids)).order_by(ScheduleTarget.id.asc())).all()
    group_ids = {t.group_id for t in targets}
    groups_map = {}
    if group_ids:
        groups_map = {g.id: g for g in db.scalars(select(Group).where(Group.id.in_(group_ids), Group.user_id == user.id)).all()}
    variant_ids = {t.variant_id for t in targets if t.variant_id}
    variants_map = {}
    if variant_ids:
        variants_map = {v.id: v for v in db.scalars(select(VacancyVariant).where(VacancyVariant.id.in_(variant_ids), VacancyVariant.user_id == user.id)).all()}
    vacancy_ids = {s.vacancy_id for s in schedules if s.vacancy_id}
    vacancies_map = {}
    if vacancy_ids:
        vacancies_map = {v.id: v for v in db.scalars(select(Vacancy).where(Vacancy.id.in_(vacancy_ids), Vacancy.user_id == user.id)).all()}
    grouped = {}
    for target in targets:
        grouped.setdefault(target.schedule_id, []).append({"target": target, "group": groups_map.get(target.group_id), "variant": variants_map.get(target.variant_id) if target.variant_id else None})
    return [{"schedule": s, "vacancy": vacancies_map.get(s.vacancy_id) if s.vacancy_id else None, "targets": grouped.get(s.id, [])} for s in schedules]


@app.get("/schedule")
def schedule_page(request: Request, db: Session = Depends(db_dep)):
    user, session = auth(request, db)
    if not user:
        return RedirectResponse("/login", 303)
    status_filter = request.query_params.get("status", "all")
    schedules = db.scalars(select(Schedule).where(Schedule.user_id == user.id)).all()
    counts = {key: 0 for key in SCHEDULE_STATUS_LABELS}
    for schedule in schedules:
        counts[schedule.status] = counts.get(schedule.status, 0) + 1
    if status_filter not in SCHEDULE_STATUS_LABELS:
        status_filter = "all"
    visible = [s for s in schedules if status_filter == "all" or s.status == status_filter]
    priority = {"active": 0, "paused": 1, "completed": 2, "cancelled": 3}
    visible.sort(key=lambda s: (priority.get(s.status, 9), as_utc(s.next_run_at) or datetime.max.replace(tzinfo=timezone.utc), -s.id))
    views = schedule_views(db, user, visible)
    chat_count = db.scalar(select(func.count(Group.id)).where(Group.user_id == user.id)) or 0
    return render(request, "schedule.html", {"user": user, "session": session, "views": views, "status_filter": status_filter, "counts": counts, "total": len(schedules), "nav_chat_count": chat_count})


@app.get("/schedule/new")
def schedule_new_page(request: Request, db: Session = Depends(db_dep)):
    user, session = auth(request, db)
    if not user:
        return RedirectResponse("/login", 303)
    try:
        vacancy_id = int(request.query_params.get("vacancy_id", ""))
    except Exception:
        return flash_redirect("/vacancies", err="Выберите вакансию, для которой хотите создать расписание.")
    vacancy = vacancy_or_404(db, user, vacancy_id)
    groups = db.scalars(select(Group).where(Group.user_id == user.id, Group.is_active == True, Group.permission_checked == True, Group.bot_verified == True).order_by(Group.title.asc())).all()
    all_group_count = db.scalar(select(func.count(Group.id)).where(Group.user_id == user.id)) or 0
    variants = vacancy_variants(db, vacancy.id)
    now = utcnow()
    default_start = (now.astimezone(ZoneInfo(DEFAULT_TZ)) + timedelta(days=1)).date().isoformat()
    return render(request, "schedule_form.html", {"user": user, "session": session, "mode": "new", "vacancy": vacancy, "variants": variants, "groups": groups, "blocked_group_count": max(0, all_group_count - len(groups)), "schedule": None, "default_start": default_start, "default_time": "10:00", "chat_count": all_group_count, "nav_chat_count": all_group_count})


def read_form_int(form, name):
    try:
        return int(str(form.get(name) or "").strip())
    except Exception:
        return None


@app.post("/schedule")
async def create_schedule(request: Request, db: Session = Depends(db_dep)):
    form = await request.form()
    user, session = require_user(request, db)
    if not csrf_valid(str(form.get("csrf") or ""), session):
        raise HTTPException(403, "Недействительный токен формы.")
    vacancy_id = read_form_int(form, "vacancy_id")
    if not vacancy_id:
        raise HTTPException(400, "Не выбрана вакансия для расписания.")
    vacancy = vacancy_or_404(db, user, vacancy_id)
    selected = []
    for raw in form.getlist("group_ids"):
        try:
            gid = int(str(raw))
        except Exception:
            continue
        if gid not in selected:
            selected.append(gid)
    if not 1 <= len(selected) <= 10:
        raise HTTPException(400, "Выберите от 1 до 10 чатов для одного расписания.")
    groups = {g.id: g for g in db.scalars(select(Group).where(Group.id.in_(selected), Group.user_id == user.id)).all()}
    if len(groups) != len(selected):
        raise HTTPException(400, "Один или несколько выбранных чатов не найдены.")
    for gid in selected:
        group = groups[gid]
        if not group.is_active:
            raise HTTPException(400, f"Чат «{group.title}» отключён для кампаний. Включите его в разделе «Чаты».")
        if not group.permission_checked or not group.bot_verified:
            raise HTTPException(400, f"Чат «{group.title}» не готов: нужно подтверждение администратора и проверка прав бота.")
    fields = parse_schedule_form(form, utcnow())
    variant_ids = {}
    for gid in selected:
        raw_variant = form.get(f"variant_for_{gid}")
        if raw_variant is None or not str(raw_variant).strip():
            variant_ids[gid] = None
            continue
        try:
            variant_id = int(str(raw_variant))
        except Exception:
            raise HTTPException(400, "Некорректный вариант текста для чата.")
        variant = db.scalar(select(VacancyVariant).where(VacancyVariant.id == variant_id, VacancyVariant.vacancy_id == vacancy.id, VacancyVariant.user_id == user.id))
        if not variant:
            raise HTTPException(400, "Выбранный вариант текста не относится к этой вакансии.")
        variant_ids[gid] = variant.id
    now = utcnow()
    schedule = Schedule(user_id=user.id, vacancy_id=vacancy.id, created_at=now, updated_at=now, status="active", **fields)
    db.add(schedule)
    db.flush()
    for gid in selected:
        db.add(ScheduleTarget(schedule_id=schedule.id, group_id=gid, variant_id=variant_ids[gid]))
    db.commit()
    first_label = local_time_filter(schedule.next_run_at, schedule.timezone)
    return flash_redirect("/schedule", msg=f"Расписание создано: {len(selected)} чат(ов), первая публикация {first_label} ({schedule.timezone}).")


@app.get("/schedule/{sid}/edit")
def schedule_edit_page(sid: int, request: Request, db: Session = Depends(db_dep)):
    user, session = auth(request, db)
    if not user:
        return RedirectResponse("/login", 303)
    schedule = db.scalar(select(Schedule).where(Schedule.id == sid, Schedule.user_id == user.id))
    if not schedule:
        raise HTTPException(404, "Расписание не найдено.")
    if schedule.status not in ("active", "paused"):
        return flash_redirect("/schedule", err="Завершённое или отменённое расписание нельзя редактировать. Создайте новое расписание для вакансии.")
    vacancy = db.get(Vacancy, schedule.vacancy_id) if schedule.vacancy_id else None
    variants = vacancy_variants(db, schedule.vacancy_id) if schedule.vacancy_id else []
    views = schedule_views(db, user, [schedule])
    chat_count = db.scalar(select(func.count(Group.id)).where(Group.user_id == user.id)) or 0
    return render(request, "schedule_form.html", {"user": user, "session": session, "mode": "edit", "schedule": schedule, "vacancy": vacancy, "variants": variants, "groups": [], "blocked_group_count": 0, "default_start": schedule.start_date.isoformat(), "default_time": schedule.local_time, "targets": views[0]["targets"] if views else [], "chat_count": chat_count, "nav_chat_count": chat_count})


@app.post("/schedule/{sid}/edit")
async def update_schedule(sid: int, request: Request, db: Session = Depends(db_dep)):
    form = await request.form()
    user, session = require_user(request, db)
    if not csrf_valid(str(form.get("csrf") or ""), session):
        raise HTTPException(403, "Недействительный токен формы.")
    schedule = db.scalar(select(Schedule).where(Schedule.id == sid, Schedule.user_id == user.id))
    if not schedule:
        raise HTTPException(404, "Расписание не найдено.")
    if schedule.status not in ("active", "paused"):
        return flash_redirect("/schedule", err="Завершённое или отменённое расписание нельзя редактировать.")
    fields = parse_schedule_form(form, utcnow())
    for key, value in fields.items():
        setattr(schedule, key, value)
    schedule.updated_at = utcnow()
    pending = db.scalars(select(ScheduledPost).where(ScheduledPost.schedule_id == sid, ScheduledPost.status.in_(("queued", "paused")))).all()
    for job in pending:
        job.status = "cancelled"
        job.result = "Расписание изменено пользователем; эта попытка отменена."
        job.updated_at = utcnow()
    db.commit()
    return flash_redirect("/schedule", msg="Расписание обновлено. Новое время первой публикации: " + local_time_filter(schedule.next_run_at, schedule.timezone) + ".")


@app.post("/schedule/{sid}/pause")
def pause_schedule(sid: int, request: Request, csrf: str = Form(...), db: Session = Depends(db_dep)):
    user, session = require_user(request, db)
    if not csrf_valid(csrf, session):
        raise HTTPException(403, "Недействительный токен формы.")
    schedule = db.scalar(select(Schedule).where(Schedule.id == sid, Schedule.user_id == user.id))
    if not schedule:
        raise HTTPException(404, "Расписание не найдено.")
    if schedule.status != "active":
        return flash_redirect("/schedule", err="Приостановить можно только активное расписание.")
    now = utcnow()
    schedule.status = "paused"
    schedule.updated_at = now
    jobs = db.scalars(select(ScheduledPost).where(ScheduledPost.schedule_id == sid, ScheduledPost.status == "queued")).all()
    for job in jobs:
        job.status = "paused"
        job.result = "Ожидает возобновления расписания."
        job.updated_at = now
    db.commit()
    return flash_redirect("/schedule", msg="Расписание приостановлено. Новые публикации не будут отправляться до возобновления.")


@app.post("/schedule/{sid}/resume")
def resume_schedule(sid: int, request: Request, csrf: str = Form(...), db: Session = Depends(db_dep)):
    user, session = require_user(request, db)
    if not csrf_valid(csrf, session):
        raise HTTPException(403, "Недействительный токен формы.")
    schedule = db.scalar(select(Schedule).where(Schedule.id == sid, Schedule.user_id == user.id))
    if not schedule:
        raise HTTPException(404, "Расписание не найдено.")
    if schedule.status != "paused":
        return flash_redirect("/schedule", err="Возобновить можно только приостановленное расписание.")
    now = utcnow()
    paused_jobs = db.scalars(select(ScheduledPost).where(ScheduledPost.schedule_id == sid, ScheduledPost.status == "paused")).all()
    if schedule.recurrence == "once":
        for job in paused_jobs:
            job.status = "queued"
            job.result = ""
            job.updated_at = now
        if schedule.next_run_at is None:
            schedule.next_run_at = now
        elif as_utc(schedule.next_run_at) <= now:
            schedule.next_run_at = now
        schedule.status = "active"
        schedule.updated_at = now
        db.commit()
        return flash_redirect("/schedule", msg="Однократное расписание возобновлено и будет обработано ближайшим циклом планировщика.")
    for job in paused_jobs:
        job.status = "cancelled"
        job.result = "Пропущено: расписание было приостановлено."
        job.updated_at = now
    next_run = next_occurrence_after(schedule, now)
    schedule.updated_at = now
    if next_run is None:
        schedule.status = "completed"
        schedule.next_run_at = None
        db.commit()
        return flash_redirect("/schedule", msg="Расписание возобновлено, но у него больше нет будущих дат — оно завершено.")
    schedule.status = "active"
    schedule.next_run_at = next_run
    db.commit()
    return flash_redirect("/schedule", msg="Расписание возобновлено. Следующая публикация: " + local_time_filter(next_run, schedule.timezone) + ".")


@app.post("/schedule/{sid}/cancel")
def cancel_schedule(sid: int, request: Request, csrf: str = Form(...), db: Session = Depends(db_dep)):
    user, session = require_user(request, db)
    if not csrf_valid(csrf, session):
        raise HTTPException(403, "Недействительный токен формы.")
    schedule = db.scalar(select(Schedule).where(Schedule.id == sid, Schedule.user_id == user.id))
    if not schedule:
        raise HTTPException(404, "Расписание не найдено.")
    if schedule.status not in ("active", "paused", "completed"):
        return flash_redirect("/schedule", err="Это расписание уже отменено.")
    now = utcnow()
    if schedule.status in ("active", "paused"):
        schedule.status = "cancelled"
        schedule.next_run_at = None
        schedule.updated_at = now
    jobs = db.scalars(select(ScheduledPost).where(ScheduledPost.schedule_id == sid, ScheduledPost.status.in_(("queued", "paused")))).all()
    if schedule.status == "completed" and not jobs:
        return flash_redirect("/schedule", err="Расписание уже завершено, отменять нечего.")
    for job in jobs:
        job.status = "cancelled"
        job.result = "Отменено пользователем."
        job.updated_at = now
    db.commit()
    return flash_redirect("/schedule", msg="Расписание отменено. Запланированные, но ещё не отправленные публикации отменены.")


@app.post("/schedule/{sid}/delete")
def delete_schedule(sid: int, request: Request, csrf: str = Form(...), db: Session = Depends(db_dep)):
    user, session = require_user(request, db)
    if not csrf_valid(csrf, session):
        raise HTTPException(403, "Недействительный токен формы.")
    schedule = db.scalar(select(Schedule).where(Schedule.id == sid, Schedule.user_id == user.id))
    if not schedule:
        return flash_redirect("/schedule", msg="Расписание уже удалено.")
    if schedule.status not in ("completed", "cancelled"):
        return flash_redirect("/schedule", err="Удалить можно только завершённое или отменённое расписание. Активное или приостановленное сначала отмените.")
    db.execute(update(ScheduledPost).where(ScheduledPost.schedule_id == sid).values(schedule_id=None))
    db.execute(delete(ScheduleTarget).where(ScheduleTarget.schedule_id == sid))
    db.delete(schedule)
    db.commit()
    return flash_redirect("/schedule", msg="Расписание удалено. История публикаций сохранена.")


# ---------------------------------------------------------------------------
# Individual deliveries: retry / cancellation and history
# ---------------------------------------------------------------------------

@app.post("/posts/{pid}/mark-sent")
def mark_post_sent(pid: int, request: Request, csrf: str = Form(...), db: Session = Depends(db_dep)):
    user, session = require_user(request, db)
    if not csrf_valid(csrf, session):
        raise HTTPException(403, "Недействительный токен формы.")
    post = db.scalar(select(ScheduledPost).where(ScheduledPost.id == pid, ScheduledPost.user_id == user.id))
    if not post:
        raise HTTPException(404, "Публикация не найдена.")
    if post.status == "ready":
        post.status = "published"
        post.result = "Отмечено вами после ручной отправки в Telegram."
        post.published_at = utcnow()
        post.updated_at = utcnow()
        db.commit()
    return RedirectResponse("/history", 303)


@app.post("/posts/{pid}/cancel")
def cancel_post(pid: int, request: Request, csrf: str = Form(...), db: Session = Depends(db_dep)):
    user, session = require_user(request, db)
    if not csrf_valid(csrf, session):
        raise HTTPException(403, "Недействительный токен формы.")
    post = db.scalar(select(ScheduledPost).where(ScheduledPost.id == pid, ScheduledPost.user_id == user.id))
    if not post:
        raise HTTPException(404, "Публикация не найдена.")
    if post.status in ("queued", "paused", "ready"):
        post.status = "cancelled"
        post.result = "Отменено пользователем."
        post.updated_at = utcnow()
        db.commit()
        return flash_redirect("/history", msg="Публикация в этот чат отменена.")
    return flash_redirect("/history", err="Эту публикацию уже нельзя отменить: она отправляется или завершена.")


@app.post("/posts/{pid}/retry")
def retry_post(pid: int, request: Request, csrf: str = Form(...), db: Session = Depends(db_dep)):
    user, session = require_user(request, db)
    if not csrf_valid(csrf, session):
        raise HTTPException(403, "Недействительный токен формы.")
    post = db.scalar(select(ScheduledPost).where(ScheduledPost.id == pid, ScheduledPost.user_id == user.id))
    if not post:
        raise HTTPException(404, "Публикация не найдена.")
    if post.status != "failed":
        return flash_redirect("/history", err="Повторить можно только неудачную публикацию.")
    if not post.retryable:
        return flash_redirect("/history", err="Эту ошибку нельзя безопасно повторить автоматически: Telegram мог принять сообщение. Проверьте чат вручную и при необходимости создайте новую публикацию.")
    if post.schedule_id:
        schedule = db.get(Schedule, post.schedule_id)
        if schedule and schedule.status in ("paused", "cancelled"):
            return flash_redirect("/history", err="Расписание приостановлено или отменено. Повторная отправка недоступна.")
    now = utcnow()
    post.status = "queued"
    post.scheduled_at = now
    post.sending_started_at = None
    post.result = "Ожидает повторной попытки после ошибки Telegram."
    post.updated_at = now
    db.commit()
    return flash_redirect("/history", msg="Публикация поставлена в очередь на повторную отправку.")


@app.get("/history")
def history_page(request: Request, db: Session = Depends(db_dep)):
    user, session = auth(request, db)
    if not user:
        return RedirectResponse("/login", 303)
    status_filter = (request.query_params.get("status") or "all").strip()
    query_text = (request.query_params.get("q") or "").strip()[:100]
    try:
        page = max(1, int(request.query_params.get("page") or "1"))
    except Exception:
        page = 1
    per_page = 25
    statement = select(ScheduledPost).where(ScheduledPost.user_id == user.id)
    if status_filter in JOB_STATUS_LABELS:
        statement = statement.where(ScheduledPost.status == status_filter)
    else:
        status_filter = "all"
    if query_text:
        pattern = "%" + query_text.lower() + "%"
        statement = statement.where(or_(
            func.lower(ScheduledPost.title).like(pattern),
            func.lower(ScheduledPost.body).like(pattern),
            func.lower(ScheduledPost.result).like(pattern),
            func.lower(ScheduledPost.group_title).like(pattern),
        ))
    total = db.scalar(select(func.count()).select_from(statement.subquery())) or 0
    pages = max(1, (total + per_page - 1) // per_page)
    page = min(page, pages)
    jobs = db.scalars(statement.order_by(desc(ScheduledPost.scheduled_at), desc(ScheduledPost.id)).offset((page - 1) * per_page).limit(per_page)).all()
    group_ids = {j.group_id for j in jobs}
    groups_map = {}
    if group_ids:
        groups_map = {g.id: g for g in db.scalars(select(Group).where(Group.id.in_(group_ids), Group.user_id == user.id)).all()}
    rows = []
    for job in jobs:
        group = groups_map.get(job.group_id)
        rows.append({"post": job, "group": group, "chat_title": group.title if group else (job.group_title or f"Чат #{job.group_id}"), "plain": message_plain_text(job.body)})
    status_counts = {key: 0 for key in JOB_STATUS_LABELS}
    for key, count in db.execute(select(ScheduledPost.status, func.count(ScheduledPost.id)).where(ScheduledPost.user_id == user.id).group_by(ScheduledPost.status)).all():
        status_counts[key] = int(count)
    base_params = {}
    if status_filter != "all":
        base_params["status"] = status_filter
    if query_text:
        base_params["q"] = query_text
    prev_url = "/history?" + urlencode({**base_params, "page": page - 1}) if page > 1 else None
    next_url = "/history?" + urlencode({**base_params, "page": page + 1}) if page < pages else None
    chat_count = db.scalar(select(func.count(Group.id)).where(Group.user_id == user.id)) or 0
    return render(request, "history.html", {"user": user, "session": session, "rows": rows, "status_filter": status_filter, "query_text": query_text, "page": page, "pages": pages, "total": total, "status_counts": status_counts, "prev_url": prev_url, "next_url": next_url, "page_start": ((page - 1) * per_page + 1) if total else 0, "page_end": min(page * per_page, total), "nav_chat_count": chat_count})


# ---------------------------------------------------------------------------
# Dashboard
# ---------------------------------------------------------------------------

@app.get("/dashboard")
def dashboard(request: Request, db: Session = Depends(db_dep)):
    user, session = auth(request, db)
    if not user:
        return RedirectResponse("/login", 303)
    groups = db.scalars(select(Group).where(Group.user_id == user.id)).all()
    groups_map = {g.id: g for g in groups}
    total_chats = len(groups)
    ready_chats = sum(1 for g in groups if g.permission_checked and g.bot_verified and g.is_active)
    active_schedules = db.scalar(select(func.count(Schedule.id)).where(Schedule.user_id == user.id, Schedule.status == "active")) or 0
    queued_jobs = db.scalar(select(func.count(ScheduledPost.id)).where(ScheduledPost.user_id == user.id, ScheduledPost.status.in_(("queued", "paused", "sending")))) or 0
    published_total = db.scalar(select(func.count(ScheduledPost.id)).where(ScheduledPost.user_id == user.id, ScheduledPost.status == "published")) or 0
    vacancies_total = db.scalar(select(func.count(Vacancy.id)).where(Vacancy.user_id == user.id)) or 0
    templates_total = db.scalar(select(func.count(Draft.id)).where(Draft.user_id == user.id)) or 0
    recent = db.scalars(select(ScheduledPost).where(ScheduledPost.user_id == user.id).order_by(desc(ScheduledPost.scheduled_at), desc(ScheduledPost.id)).limit(8)).all()
    recent_rows = []
    for job in recent:
        group = groups_map.get(job.group_id)
        recent_rows.append({"post": job, "chat_title": group.title if group else (job.group_title or f"Чат #{job.group_id}"), "plain": message_plain_text(job.body)[:180]})
    upcoming = db.scalars(select(Schedule).where(Schedule.user_id == user.id, Schedule.status == "active", Schedule.next_run_at.is_not(None)).order_by(asc(Schedule.next_run_at)).limit(5)).all()
    upcoming_views = schedule_views(db, user, upcoming)
    unread = db.scalars(select(Notification).where(Notification.user_id == user.id, Notification.is_read == False).order_by(desc(Notification.created_at)).limit(4)).all()
    return render(request, "dashboard.html", {
        "user": user, "session": session, "nav_chat_count": total_chats,
        "total_chats": total_chats, "ready_chats": ready_chats, "active_schedules": active_schedules,
        "queued_jobs": queued_jobs, "published_total": published_total, "vacancies_total": vacancies_total,
        "templates_total": templates_total, "recent_rows": recent_rows, "upcoming_views": upcoming_views, "unread": unread,
    })


# ---------------------------------------------------------------------------
# Automated publishing worker
# ---------------------------------------------------------------------------

_tick_lock = asyncio.Lock()
_scheduler_task = None


def expire_stale_sending(db, now):
    cutoff = now - timedelta(minutes=10)
    stale = db.scalars(select(ScheduledPost).where(ScheduledPost.status == "sending", ScheduledPost.sending_started_at.is_not(None), ScheduledPost.sending_started_at < cutoff)).all()
    for item in stale:
        item.status = "failed"
        item.retryable = False
        item.result = "Результат отправки не подтверждён после сбоя. Проверьте чат вручную; автоматического повтора не будет."
        item.updated_at = now
        add_notification(db, item.user_id, "Проверьте результат публикации вручную.", "/history")
    if stale:
        db.commit()
    return len(stale)


def create_jobs_for_occurrence(db, schedule, occurrence_at):
    vacancy = db.get(Vacancy, schedule.vacancy_id) if schedule.vacancy_id else None
    if not vacancy or vacancy.user_id != schedule.user_id:
        return 0
    targets = db.scalars(select(ScheduleTarget).where(ScheduleTarget.schedule_id == schedule.id).order_by(ScheduleTarget.id.asc())).all()
    if not targets:
        return 0
    default_body = validate_vacancy_body(vacancy)
    now = utcnow()
    created = 0
    for target in targets:
        existing = db.scalar(select(ScheduledPost.id).where(ScheduledPost.schedule_id == schedule.id, ScheduledPost.occurrence_at == occurrence_at, ScheduledPost.group_id == target.group_id))
        if existing:
            continue
        group = db.get(Group, target.group_id)
        if not group or group.user_id != schedule.user_id:
            continue
        variant = db.get(VacancyVariant, target.variant_id) if target.variant_id else None
        body = default_body
        variant_id = None
        if variant and variant.vacancy_id == vacancy.id and variant.user_id == schedule.user_id:
            body = variant.body
            variant_id = variant.id
        db.add(ScheduledPost(
            user_id=schedule.user_id, group_id=group.id, title=vacancy.title[:160], body=body,
            scheduled_at=occurrence_at, status="queued", schedule_id=schedule.id, vacancy_id=vacancy.id,
            variant_id=variant_id, occurrence_at=occurrence_at, timezone=schedule.timezone,
            group_title=(group.title or "")[:120], attempts=0, retryable=False, created_at=now, updated_at=now,
        ))
        created += 1
    db.flush()
    return created


def materialize_due_schedules(db, now):
    now = as_utc(now)
    schedules = db.scalars(select(Schedule).where(Schedule.status == "active", Schedule.next_run_at.is_not(None), Schedule.next_run_at <= now).order_by(Schedule.next_run_at.asc()).limit(50)).all()
    created = 0
    for schedule in schedules:
        schedule_id = schedule.id
        try:
            occurrence = as_utc(schedule.next_run_at)
            if occurrence is None:
                continue
            if schedule.recurrence == "once":
                created += create_jobs_for_occurrence(db, schedule, occurrence)
                schedule.next_run_at = None
                schedule.status = "completed"
                schedule.last_run_at = now
                schedule.updated_at = now
                db.commit()
                continue
            latest = occurrence
            following = next_occurrence_after(schedule, occurrence)
            guard = 0
            while following is not None and as_utc(following) <= now and guard < 10000:
                latest = following
                following = next_occurrence_after(schedule, following)
                guard += 1
            created += create_jobs_for_occurrence(db, schedule, latest)
            schedule.next_run_at = following
            if following is None:
                schedule.status = "completed"
            schedule.last_run_at = now
            schedule.updated_at = now
            db.commit()
        except Exception as exc:
            db.rollback()
            logger.error("Could not materialize schedule %s: %s", schedule_id, type(exc).__name__)
    return created


async def process_due_jobs(now, token):
    stats = {"attempted": 0, "published": 0, "failed": 0}
    now = as_utc(now)
    with SessionLocal() as db:
        due_ids = db.scalars(select(ScheduledPost.id).where(ScheduledPost.status == "queued", ScheduledPost.scheduled_at <= now).order_by(ScheduledPost.scheduled_at.asc(), ScheduledPost.id.asc()).limit(20)).all()
    if not due_ids:
        return stats
    async with httpx.AsyncClient(timeout=20) as client:
        for post_id in due_ids:
            with SessionLocal() as db:
                claim = db.execute(update(ScheduledPost).where(ScheduledPost.id == post_id, ScheduledPost.status == "queued").values(status="sending", sending_started_at=now, attempts=ScheduledPost.attempts + 1, updated_at=now))
                db.commit()
                if claim.rowcount != 1:
                    continue
                post = db.get(ScheduledPost, post_id)
                if not post:
                    continue
                schedule = db.get(Schedule, post.schedule_id) if post.schedule_id else None
                if schedule and schedule.status == "paused":
                    post.status = "paused"
                    post.sending_started_at = None
                    post.result = "Ожидает возобновления расписания."
                    post.updated_at = utcnow()
                    db.commit()
                    continue
                if schedule and schedule.status == "cancelled":
                    post.status = "cancelled"
                    post.sending_started_at = None
                    post.result = "Расписание отменено."
                    post.updated_at = utcnow()
                    db.commit()
                    continue
                group = db.get(Group, post.group_id)
                block_reason = None
                chat_id = ""
                if not group or group.user_id != post.user_id:
                    block_reason = "Чат не найден или был удалён."
                elif not group.is_active:
                    block_reason = "Чат отключён для кампаний."
                elif not group.permission_checked:
                    block_reason = "Не подтверждено разрешение администратора чата."
                elif not group.bot_verified:
                    block_reason = "Права бота в чате не подтверждены."
                else:
                    chat_id = resolve_chat_id(group)
                    if not chat_id:
                        block_reason = "Не удалось определить Telegram Chat ID для этого чата."
                if block_reason:
                    post.status = "failed"
                    post.result = block_reason[:500]
                    post.retryable = True
                    post.updated_at = utcnow()
                    add_notification(db, post.user_id, f"Публикация в «{group.title if group else 'чат'}» не отправлена: проверьте чат.", "/history")
                    db.commit()
                    stats["failed"] += 1
                    continue
                user_id = post.user_id
                title = post.title
                group_title = group.title
                body = sanitize_telegram_html(post.body)
            stats["attempted"] += 1
            response = None
            payload = None
            try:
                response = await client.post(f"https://api.telegram.org/bot{token}/sendMessage", json={"chat_id": chat_id, "text": body, "parse_mode": "HTML", "disable_web_page_preview": True})
                payload = response.json()
            except Exception:
                response = None
            with SessionLocal() as db:
                post = db.get(ScheduledPost, post_id)
                if not post or post.status != "sending":
                    continue
                response_time = utcnow()
                message_id = None
                outcome = None
                if response is not None and isinstance(payload, dict) and response.is_success and payload.get("ok") is True:
                    sent = payload.get("result")
                    if isinstance(sent, dict) and isinstance(sent.get("message_id"), int) and not isinstance(sent.get("message_id"), bool) and sent["message_id"] > 0:
                        message_id = str(sent["message_id"])
                    else:
                        outcome = "unconfirmed"
                elif response is not None and isinstance(payload, dict) and not response.is_success:
                    if response.status_code == 429:
                        parameters = payload.get("parameters")
                        retry_after = parameters.get("retry_after") if isinstance(parameters, dict) else None
                        if isinstance(retry_after, int) and not isinstance(retry_after, bool) and retry_after > 0:
                            outcome = "rate_limited"
                            delay = min(retry_after, 3600)
                    if outcome is None:
                        outcome = "rejected"
                else:
                    outcome = "unconfirmed"

                if message_id is not None:
                    # A positive Telegram acceptance is the delivery fact. Finishing it is
                    # still required even if the user paused/cancelled while awaiting us.
                    post.status = "published"
                    post.telegram_message_id = message_id
                    post.result = "Автоматически опубликовано ботом VACANCY DESK."
                    post.retryable = False
                    post.published_at = response_time
                    post.updated_at = response_time
                    group = db.get(Group, post.group_id)
                    if group and group.user_id == post.user_id:
                        group.published_count = int(group.published_count or 0) + 1
                        group.last_published_at = response_time
                        group.updated_at = now
                    add_notification(db, user_id, f"Вакансия «{title}» опубликована в «{group_title}».", "/history")
                    stats["published"] += 1
                elif outcome == "rate_limited":
                    schedule = db.get(Schedule, post.schedule_id) if post.schedule_id else None
                    started = as_utc(post.sending_started_at)
                    edited = schedule is not None and schedule.updated_at is not None and started is not None and as_utc(schedule.updated_at) > started
                    if schedule and schedule.status in ("paused", "cancelled"):
                        post.status = schedule.status
                        post.sending_started_at = None
                        post.result = "Ожидает возобновления расписания." if post.status == "paused" else "Расписание отменено."
                        post.retryable = False
                    elif (schedule and schedule.status != "active") or edited:
                        post.status = "failed"
                        post.retryable = True
                        post.result = "Telegram попросил повторить позже, но расписание изменилось во время отправки. Автоповтор не назначен; можно повторить вручную."
                        add_notification(db, user_id, f"Публикация «{title}» в «{group_title}» не отправлена: расписание изменилось. Проверьте историю.", "/history")
                        stats["failed"] += 1
                    else:
                        post.status = "queued"
                        post.scheduled_at = response_time + timedelta(seconds=delay + 2)
                        post.sending_started_at = None
                        post.retryable = False
                        post.result = f"Telegram попросил повторить позже. Повтор назначен через {delay} сек."
                elif outcome == "rejected":
                    description = str(payload.get("description") or f"HTTP {response.status_code}").replace(token, "[скрыт]")[:400]
                    post.status = "failed"
                    post.retryable = True
                    post.result = ("Telegram: " + description)[:500]
                    add_notification(db, user_id, f"Не удалось опубликовать «{title}» в «{group_title}».", "/history")
                    stats["failed"] += 1
                else:
                    post.status = "failed"
                    post.retryable = False
                    post.result = "Ответ Telegram не подтверждён. Проверьте чат вручную; автоматического повтора не будет."
                    add_notification(db, user_id, f"Не удалось подтвердить публикацию «{title}» в «{group_title}». Проверьте чат вручную.", "/history")
                    stats["failed"] += 1
                post.updated_at = response_time
                db.commit()
            await asyncio.sleep(1)
    return stats


async def run_scheduler_tick(now=None):
    async with _tick_lock:
        now = as_utc(now) if now is not None else utcnow()
        with SessionLocal() as db:
            expire_stale_sending(db, now)
        token = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
        if not token:
            return {"ok": True, "configured": False, "jobs_created": 0, "attempted": 0, "published": 0, "failed": 0}
        with SessionLocal() as db:
            created = materialize_due_schedules(db, now)
        stats = await process_due_jobs(now, token)
        return {"ok": True, "configured": True, "jobs_created": created, **stats}


async def scheduler_loop():
    while True:
        try:
            await run_scheduler_tick()
        except Exception as exc:
            logger.error("Scheduler tick failed: %s", type(exc).__name__)
        await asyncio.sleep(5)


@app.post("/internal/tick")
async def internal_tick(request: Request):
    secret = os.getenv("SCHEDULER_SECRET", "").strip()
    provided = request.headers.get("x-scheduler-secret", "")
    if not secret or not provided or not hmac.compare_digest(provided, secret):
        raise HTTPException(403, "forbidden")
    return await run_scheduler_tick()


@app.on_event("startup")
async def start_telegram_scheduler():
    global _scheduler_task
    if os.getenv("DISABLE_SCHEDULER", "").strip().lower() in ("1", "true", "yes", "on"):
        return
    if _scheduler_task is None or _scheduler_task.done():
        _scheduler_task = asyncio.create_task(scheduler_loop())


@app.on_event("shutdown")
async def stop_telegram_scheduler():
    global _scheduler_task
    task = _scheduler_task
    _scheduler_task = None
    if task is not None and not task.done():
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass
