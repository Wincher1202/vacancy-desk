"""VACANCY DESK: permission checks for chat selection and scheduled publishing."""
import hmac
import logging

import _vd2_impl as impl
from telethon.tl.types import Channel, Chat as TgChat

log = logging.getLogger(__name__)

async def _can_publish(client, entity, me):
    """Check effective send rights: group members may post without being admins."""
    if bool(getattr(entity, "creator", False)):
        return True
    if isinstance(entity, Channel) and bool(getattr(entity, "broadcast", False)):
        rights = getattr(entity, "admin_rights", None)
        return bool(rights and getattr(rights, "post_messages", False))
    try:
        permissions = await client.get_permissions(entity, me)
        if bool(getattr(permissions, "is_creator", False) or getattr(permissions, "is_admin", False)):
            return True
        # Telethon returns ChatBannedRights here: True means the
        # participant is restricted from sending. False/None means allowed.
        # Ordinary members do not need admin rights in groups where posting
        # is enabled for members.
        return not bool(getattr(permissions, "send_messages", False))
    except Exception:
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
            kind = (
                "channel"
                if isinstance(entity, Channel) and getattr(entity, "broadcast", False)
                else ("supergroup" if isinstance(entity, Channel) else "group")
            )
            allowed = await _can_publish(client, entity, me)
            rows.append((
                int(dialog.id),
                dialog.name or "Без названия",
                kind,
                "can_post" if allowed else "read_only",
            ))
        return rows
    finally:
        await client.disconnect()

async def _sync_authorized(connection):
    # Keep the normal Chats page as the only place to refresh/select destinations.
    # Read-only chats remain visible but cannot be selected for publishing.
    return await _strict_sync(connection)

async def _send_message_authorized(connection, chat, message):
    client = impl.tg_client(impl.dec_session(connection.session_encrypted))
    await client.connect()
    try:
        entity = await client.get_entity(chat.tg_id)
        me = await client.get_me()
        if not await _can_publish(client, entity, me):
            raise RuntimeError(
                "Публикация остановлена: у аккаунта нет подтверждённых прав на отправку в этот чат."
            )
        sent = await client.send_message(
            entity,
            message.body,
            parse_mode=message.parse_mode or None,
            link_preview=False,
        )
        return int(sent.id)
    finally:
        await client.disconnect()

impl._sync = _sync_authorized
impl._send_message = _send_message_authorized

# Repair an existing owner row if its password hash predates the current
# Render ADMIN_PASSWORD setting. Secrets are never exposed to the page or logs.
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
        if (
            user
            and not valid
            and email == admin_email
            and configured
            and hmac.compare_digest(password, configured)
        ):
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

impl.flask_app.view_functions["login"] = impl.LIMITER.limit(
    "5 per 15 minutes", methods=["POST"]
)(_login_with_env_password_recovery)
