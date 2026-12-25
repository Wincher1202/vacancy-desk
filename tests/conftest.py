"""Isolated, offline fixtures. Configuration is fixed before importing the application."""
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
os.chdir(ROOT)

# The test runner's database lives inside the checkout, not the OS temp folder:
# SQLite needs ordinary file write access (restricted temp folders cannot be opened by it).
_TEST_ROOT = ROOT / ".vd-test-data"
_TEST_ROOT.mkdir(exist_ok=True)
_DB_PATH = _TEST_ROOT / f"test-{os.getpid()}.db"
os.environ.update({
    "DATABASE_URL": "sqlite:///" + _DB_PATH.as_posix(),
    "DISABLE_SCHEDULER": "1",
    "COOKIE_SECURE": "0",
    "TELEGRAM_BOT_TOKEN": "",
    "TELEGRAM_OIDC_CLIENT_ID": "",
    "TELEGRAM_OIDC_CLIENT_SECRET": "",
    "PUBLIC_BASE_URL": "",
    "SCHEDULER_SECRET": "",
    "ADMIN_EMAIL": "",
})

import app as application  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402


@pytest.fixture(scope="session")
def app():
    return application


@pytest.fixture(autouse=True)
def clean_database(monkeypatch):
    application.Base.metadata.drop_all(application.engine)
    application.Base.metadata.create_all(application.engine)
    application._bot_status_cache.update({"at": 0.0, "token": "", "data": None})
    monkeypatch.setattr(application, "_tick_lock", application.asyncio.Lock())
    yield


@pytest.fixture
def client():
    with TestClient(application.app) as test_client:
        yield test_client


@pytest.fixture
def register(client):
    def make(email="owner@example.com", password="StrongPass123!"):
        response = client.post("/register", data={"email": email, "password": password, "password2": password}, follow_redirects=False)
        assert response.status_code == 303, response.text
        page = client.get("/dashboard")
        assert page.status_code == 200
        import re
        match = re.search(r'name="csrf" value="([^"]+)"', page.text)
        assert match, "dashboard must contain a CSRF-protected form"
        return match.group(1)
    return make
