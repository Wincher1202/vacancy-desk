# VACANCY DESK 2.0 source bootstrap.
# Telethon clients must always use the same asyncio event loop for their entire
# lifetime. Flask/FastAPI request handlers may otherwise call asyncio.run()
# repeatedly, creating a new loop for every request and breaking an already
# connected TelegramClient.
import asyncio
import os
import tarfile
import threading
import concurrent.futures

_TELEGRAM_LOOP = asyncio.new_event_loop()
_TELEGRAM_LOOP_READY = threading.Event()

def _run_telegram_loop():
    asyncio.set_event_loop(_TELEGRAM_LOOP)
    _TELEGRAM_LOOP_READY.set()
    _TELEGRAM_LOOP.run_forever()

_TELEGRAM_LOOP_THREAD = threading.Thread(
    target=_run_telegram_loop,
    name="vacancy-desk-telegram-loop",
    daemon=True,
)
_TELEGRAM_LOOP_THREAD.start()
_TELEGRAM_LOOP_READY.wait(timeout=10)
if not _TELEGRAM_LOOP.is_running():
    raise RuntimeError("Telegram asyncio loop failed to start")

# Make synchronous request handlers submit work to the one persistent loop.
# This preserves asyncio.run(coro) call sites in the bundled application.
def _persistent_asyncio_run(coro, *, debug=None):
    if threading.current_thread() is _TELEGRAM_LOOP_THREAD:
        raise RuntimeError("Nested asyncio.run() on the Telegram event loop is not supported")
    future = asyncio.run_coroutine_threadsafe(coro, _TELEGRAM_LOOP)
    return future.result()

asyncio.run = _persistent_asyncio_run
# Make TelegramClient instances created during module import capture this loop.
asyncio.set_event_loop(_TELEGRAM_LOOP)

_bundle = os.path.join(os.path.dirname(__file__), "source.tar.gz")
# Expanded source files in the repository take precedence over the legacy archive.
# Keep the archive as a fallback for older deployments only.
if not os.path.isfile(os.path.join(os.path.dirname(__file__), "_vd2_impl.py")):
    with tarfile.open(_bundle, "r:gz") as _tar:
        _tar.extractall(path=os.path.dirname(__file__))

from _vd2_impl import *

# Register permission-aware chat sync, publishing checks and owner login recovery.
import vd_features  # noqa: F401

# Run scheduled Telegram deliveries inside the existing free web service.
import vd_inline_scheduler  # noqa: F401
