"""VACANCY DESK: safe chat import and Telegram folder integration."""
import re
import hmac
import logging
from datetime import datetime, timezone
from flask import request, redirect, url_for, flash
from flask_login import current_user, login_user
from telethon import types, functions
from telethon.tl.types import Channel, Chat as TgChat

import _vd2_impl as impl

log = logging.getLogger(__name__)
app = impl.flask_app
DB = impl.DB
Chat = impl.Chat
Connection = impl.Connection

# Keep the new page inside the existing application navigation.
impl.TEMPLATE = impl.TEMPLATE.replace(
    "('chats','Чаты'),('messages','Сообщения')",
    "('chats','Чаты'),('chat_import','Импорт / папка'),('messages','Сообщения')",
)
_import_section = r"""
{% elif page=='chat_import' %}
<div class="head"><div><div class="eyebrow">CHAT DESTINATIONS</div><h1>Импорт чатов и папка Telegram</h1><p class="muted">Ссылки сопоставляются только с чатами, в которых твой аккаунт уже состоит. Автоматического вступления по ссылкам нет.</p></div></div>
<div class="two">
 <div class="panel">
  <h2>1. Вставь список ссылок</h2>
  <form method="post" class="stack">
   <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
   <input type="hidden" name="action" value="import">
   <label>Ссылки t.me (по одной или списком)<textarea name="links" rows="9" placeholder="https://t.me/example_group&#10;https://t.me/another_channel" required>{{ pasted or '' }}</textarea></label>
   <button class="btn">Найти мои чаты</button>
  </form>
  <p class="muted small">Приватные invite-ссылки и чаты, в которых аккаунт ещё не состоит, будут пропущены. Сначала вступи в нужный чат самостоятельно, затем синхронизируй список.</p>
 </div>
 <div class="panel">
  <h2>2. Создать папку в Telegram</h2>
  <p class="muted">В папку «📢 Рассылка» попадут только чаты, которые ты отдельно отметил и где подтверждены права администратора/владельца.</p>
  <form method="post"><input type="hidden" name="csrf_token" value="{{ csrf_token() }}"><input type="hidden" name="action" value="folder"><button class="btn">＋ Добавить выбранные в папку Telegram</button></form>
  <p class="muted small">Папка создаётся в Telegram на подключённом личном аккаунте. Уже существующая папка с таким названием обновится, остальные папки не затрагиваются.</p>
 </div>
</div>
{% if matches is not none %}
<div class="panel"><div class="head"><h2>Найденные чаты ({{ matches|length }})</h2></div>
{% if matches %}
<form method="post"><input type="hidden" name="csrf_token" value="{{ csrf_token() }}"><input type="hidden" name="action" value="add">
{% for c in matches %}<label class="row chat"><input type="checkbox" name="chat_ids" value="{{ c.id }}" {% if c.selected %}checked{% endif %} {% if c.access!='can_post' %}disabled{% endif %}><span class="grow"><b>{{ c.title }}</b><small>{{ c.kind }} · {{ c.tg_id }}</small></span><span class="pill {{ 'sent' if c.access=='can_post' else 'failed' }}">{{ 'Админ-доступ подтверждён' if c.access=='can_post' else 'Только чтение' }}</span></label>{% endfor %}
<button class="btn">Добавить отмеченные в VACANCY DESK</button></form>
{% else %}<div class="empty">Подходящих чатов не найдено. Проверь ссылки и участие аккаунта.</div>{% endif %}
{% if skipped %}<p class="muted small">Пропущено ссылок или адресов: {{ skipped }}. Приватные приглашения не открываются автоматически.</p>{% endif %}
</div>{% endif %}
"""
impl.TEMPLATE = impl.TEMPLATE.replace("{% elif page=='messages' %}", _import_section + "{% elif page=='messages' %}")

def _peer_key(peer):
    for field in ("channel_id", "chat_id", "user_id"):
        value = getattr(peer, field, None)
        if value is not None:
            return (type(peer).__name__, int(value))
    return (type(peer).__name__, repr(peer))

async def _can_publish(client, entity, me):
    if bool(getattr(entity, "creator", False)):
        return True
    if isinstance(entity, Channel):
        rights = getattr(entity, "admin_rights", None)
        if bool(getattr(entity, "broadcast", False)):
            return bool(rights and getattr(rights, "post_messages", False))
        return bool(rights)
    if isinstance(entity, TgChat):
        try:
            permissions = await client.get_permissions(entity, me)
            return bool(getattr(permissions, "is_admin", False) or getattr(permissions, "is_creator", False))
        except Exception:
            return False
    return False

async def _strict_sync(connection):
    client = impl.tg_client(impl.dec_session(connection.session_encrypted))
    await client.connect()
    try:
        me = await client.get_me()
        rows = []
        async for dialog in client.iter_dialogs():
            entity = dialog.entity
            if not isinstance(entity, (Channel, TgChat)):
                continue
            kind = "channel" if isinstance(entity, Channel) and getattr(entity, "broadcast", False) else ("supergroup" if isinstance(entity, Channel) else "group")
            allowed = await _can_publish(client, entity, me)
            rows.append((int(dialog.id), dialog.name or "Без названия", kind, "can_post" if allowed else "read_only", getattr(entity, "username", None)))
        return rows
    finally:
        await client.disconnect()

async def _folder_sync(connection, selected_chats):
    client = impl.tg_client(impl.dec_session(connection.session_encrypted))
    await client.connect()
    try:
        me = await client.get_me()
        wanted = {int(chat.tg_id) for chat in selected_chats}
        peers = {}
        async for dialog in client.iter_dialogs():
            if int(dialog.id) not in wanted:
                continue
            if not await _can_publish(client, dialog.entity, me):
                continue
            peers[_peer_key(dialog.input_entity)] = dialog.input_entity
        if not peers:
            raise RuntimeError("Не найдено выбранных чатов с подтверждёнными правами администратора.")
        response = await client(functions.messages.GetDialogFiltersRequest())
        filters = getattr(response, "filters", response)
        existing = None
        used_ids = []
        for item in filters:
            if getattr(item, "id", None) is not None:
                used_ids.append(int(item.id))
            title = getattr(item, "title", "")
            title = getattr(title, "text", title)
            if str(title) == "📢 Рассылка":
                existing = item
        folder_id = int(existing.id) if existing else max([1, *used_ids]) + 1
        merged = {}
        if existing:
            for peer in getattr(existing, "include_peers", []) or []:
                merged[_peer_key(peer)] = peer
        merged.update(peers)
        if len(merged) > 100:
            raise RuntimeError("В одну папку можно добавить не более 100 чатов за раз.")
        folder = types.DialogFilter(
            id=folder_id,
            title="📢 Рассылка",
            pinned_peers=list(getattr(existing, "pinned_peers", []) or []),
            include_peers=list(merged.values()),
            exclude_peers=list(getattr(existing, "exclude_peers", []) or []),
            contacts=False, non_contacts=False, groups=False, broadcasts=False, bots=False,
            exclude_muted=False, exclude_read=False, exclude_archived=True,
            emoticon="📢",
        )
        await client(functions.messages.UpdateDialogFilterRequest(id=folder_id, filter=folder))
        return len(peers), folder_id
    finally:
        await client.disconnect()

def _parse_links(raw):
    found = re.findall(r"(?:https?://)?(?:www\.)?(?:t\.me|telegram\.me)/([A-Za-z0-9_+-]+?)(?=https?://|[/?#\s]|$)", raw or "", flags=re.I)
    handles, skipped = [], 0
    for item in found:
        item = item.strip("/")
        if not item or item.startswith("+") or item.lower().startswith("joinchat"):
            skipped += 1
            continue
        handle = item.split("/")[0].lstrip("@").lower()
        if len(handle) < 5 or not re.fullmatch(r"[a-z0-9_]{5,}", handle):
            skipped += 1
            continue
        if handle not in handles:
            handles.append(handle)
    return handles, skipped

@app.route("/chat-import", methods=["GET", "POST"])
@impl.login_required
def chat_import():
    connection = Connection.query.filter_by(user_id=current_user.id, status="connected").first()
    if not connection:
        flash("Сначала подключи Telegram.", "error")
        return redirect(url_for("telegram"))
    matches = None
    skipped = 0
    pasted = ""
    if request.method == "POST":
        action = request.form.get("action")
        if action == "import":
            pasted = request.form.get("links", "")[:100000]
            handles, skipped = _parse_links(pasted)
            try:
                rows = impl.asyncio.run(_strict_sync(connection))
                by_username = {username.lower(): (tg_id, title, kind, access) for tg_id, title, kind, access, username in rows if username}
                for handle in handles:
                    item = by_username.get(handle)
                    if not item:
                        skipped += 1
                        continue
                    tg_id, title, kind, access = item
                    chat = Chat.query.filter_by(connection_id=connection.id, tg_id=tg_id).first()
                    if not chat:
                        chat = Chat(connection_id=connection.id, tg_id=tg_id, title=title, kind=kind, access=access)
                        DB.session.add(chat)
                    else:
                        chat.title, chat.kind, chat.access = title, kind, access
                    matches_item = chat
                    if access != "can_post":
                        matches_item.selected = False
                DB.session.commit()
                matches = Chat.query.filter_by(connection_id=connection.id).filter(Chat.tg_id.in_([x[0] for x in by_username.values() if x[0] in {r[0] for r in rows}])).order_by(Chat.title).all()
                # Restrict display to links that actually matched.
                matched_ids = {by_username[h][0] for h in handles if h in by_username}
                matches = [c for c in matches if c.tg_id in matched_ids]
                if not matches:
                    flash("Совпадений не найдено. Убедись, что аккаунт уже состоит в этих чатах.", "error")
            except Exception as exc:
                DB.session.rollback()
                flash("Не удалось проверить список: " + str(exc)[:180], "error")
                matches = []
        elif action == "add":
            ids = {int(x) for x in request.form.getlist("chat_ids") if x.isdigit()}
            rows = Chat.query.filter_by(connection_id=connection.id).all()
            for chat in rows:
                if chat.id in ids and chat.access == "can_post":
                    chat.selected = True
            DB.session.commit()
            flash("Выбор сохранён. Теперь можно создать папку Telegram или расписание.", "success")
            return redirect(url_for("chat_import"))
        elif action == "folder":
            selected = Chat.query.filter_by(connection_id=connection.id, selected=True, access="can_post").all()
            try:
                count, folder_id = impl.asyncio.run(_folder_sync(connection, selected))
                flash(f"Папка «📢 Рассылка» обновлена: {count} выбранных чатов добавлено/проверено (ID папки {folder_id}).", "success")
            except Exception as exc:
                flash("Не удалось обновить папку Telegram: " + str(exc)[:220], "error")
            return redirect(url_for("chat_import"))
    return impl.page("chat_import", "Импорт / папка", matches=matches, skipped=skipped, pasted=pasted)

# Apply the same stricter ownership/admin checks to the existing chat sync and
# delivery pipeline, not just to the import page.
async def _sync_authorized(connection):
    return [row[:4] for row in await _strict_sync(connection)]

async def _send_message_authorized(connection, chat, message):
    client = impl.tg_client(impl.dec_session(connection.session_encrypted))
    await client.connect()
    try:
        entity = await client.get_entity(chat.tg_id)
        me = await client.get_me()
        if not await _can_publish(client, entity, me):
            raise RuntimeError("Публикация остановлена: нет подтверждённых прав администратора/владельца.")
        sent = await client.send_message(entity, message.body, parse_mode=message.parse_mode or None, link_preview=False)
        return int(sent.id)
    finally:
        await client.disconnect()

impl._sync = _sync_authorized
impl._send_message = _send_message_authorized

# Repair an existing admin row whose stored password hash predates the current Render
# ADMIN_PASSWORD setting. The configured secret is never exposed to the page or logs.
def _login_with_env_password_recovery():
    if impl.current_user.is_authenticated:
        return impl.redirect(impl.url_for("dashboard"))
    if impl.request.method == "POST":
        email = impl.request.form.get("email", "").strip().lower()
        password = impl.request.form.get("password", "")
        user = impl.User.query.filter_by(email=email).first()
        valid = bool(user and user.check_password(password))
        configured = impl.flask_app.config.get("ADMIN_PASSWORD", "")
        admin_email = impl.flask_app.config.get("ADMIN_EMAIL", "")
        if user and not valid and email == admin_email and configured and hmac.compare_digest(password, configured):
            user.set_password(configured)
            impl.DB.session.commit()
            valid = True
        if valid:
            user.last_login_at = impl.datetime.now(impl.timezone.utc)
            impl.DB.session.commit()
            impl.login_user(user)
            return impl.redirect(impl.url_for("dashboard"))
        impl.flash("Неверный email или пароль.", "error")
    return impl.page("login", "Вход")

app.view_functions["login"] = impl.LIMITER.limit("5 per 15 minutes", methods=["POST"])(_login_with_env_password_recovery)

