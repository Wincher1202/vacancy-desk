# VACANCY DESK — Full MVP

Multi-user web workspace with:
- Free email/password registration and login
- 30-day HTTP-only login cookie
- PostgreSQL persistence (SQLite local fallback)
- Per-user Telegram group link management and TXT import
- Vacancy draft storage
- Private client-to-support inbox
- Admin panel and support replies
- Responsive dark UI

## Render deployment
1. Create a GitHub repository named vacancy-desk.
2. Upload the contents of this folder to the repository root.
3. In Render select New + → Blueprint, connect the repository and apply render.yaml.
4. Set ADMIN_EMAIL to the email you will use for the first admin account.
5. Wait for deployment; open the Render URL and register with that email. It will receive admin privileges.
6. Register a separate test customer to verify that customer data is isolated.

## Security and launch limitations
This is a functional MVP, not yet production-hardened. Before inviting the public, add email verification, password-reset email flow, rate limiting/CAPTCHA, audit logging, database backups, privacy policy/terms, and security review. Admin assignment is based on the ADMIN_EMAIL environment variable at registration; set it before creating the admin account.
Telegram account login/API integration and automated mass-posting are intentionally not included. Group lists are user-provided; users must check rules and only publish where explicitly permitted. The app does not scrape groups or send unsolicited bulk messages.

## Local test
```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
pip install -r requirements.txt
uvicorn app:app --reload
```
Open http://127.0.0.1:8000
