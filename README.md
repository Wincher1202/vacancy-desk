# VACANCY DESK — Full MVP

Multi-user web workspace with:
- Free email/password registration and login
- 30-day HTTP-only login cookie
- PostgreSQL persistence (SQLite local fallback)
- Per-user Telegram group management, Chat ID and permission verification
- Official Telegram OpenID Connect identity linking (no Telegram passwords or login codes stored)
- Bot API scheduled vacancy publishing with per-chat queue and delivery history
- Vacancy draft storage
- Private client-to-support inbox
- Admin panel and support replies
- Responsive dark UI

## Render deployment
1. Create a GitHub repository named vacancy-desk.
2. Upload the contents of this folder to the repository root.
3. In Render select New + → Blueprint, connect the repository and apply render.yaml.
4. Set ADMIN_EMAIL to the email you will use for the first admin account.
5. Set `TELEGRAM_BOT_TOKEN`, `TELEGRAM_OIDC_CLIENT_ID`, `TELEGRAM_OIDC_CLIENT_SECRET`, and `PUBLIC_BASE_URL` in Render. Keep all secrets in Render environment variables; never commit them.
6. In @BotFather, configure Telegram Login for the same bot and add `https://YOUR-RENDER-DOMAIN/telegram/callback` as an allowed redirect URL. Set `PUBLIC_BASE_URL` to the exact HTTPS origin of the deployed app.
7. Add the bot to each target group/channel with administrator rights that allow publishing. In VACANCY DESK, confirm the group administrator's permission and run the bot-permission check before scheduling.
8. Wait for deployment; open the Render URL and register with the `ADMIN_EMAIL` address. It will receive admin privileges.
9. Register a separate test customer to verify that customer data is isolated.

## Security and launch limitations
This is a functional MVP, not yet production-hardened. Before inviting the public, add email verification, password-reset email flow, rate limiting/CAPTCHA, audit logging, database backups, privacy policy/terms, and security review. Admin assignment is based on the ADMIN_EMAIL environment variable at registration; set it before creating the admin account.
Telegram identity linking uses Telegram's official OpenID Connect flow and only confirms the account identity. Message publishing is performed by the configured bot through the Telegram Bot API, never through a personal-user session. The bot must be explicitly added to each target chat and pass the permission check. Group lists are user-provided; publish only where administrators have explicitly allowed vacancy posts. The app does not scrape groups or send unsolicited messages.

## Local test
```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
pip install -r requirements.txt
uvicorn app:app --reload
```
Open http://127.0.0.1:8000
