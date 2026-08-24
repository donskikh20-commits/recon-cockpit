"""ReconCockpit desktop app — native window via pywebview, no server.
The UI (frontend/index.html) talks to Python directly through the js_api bridge.

    python -m app.desktop
"""
import webview

from .bridge import Api
from .config import FRONTEND_DIR
from .db import connect, init_db
from .seed import seed


def _maybe_seed():
    init_db()
    with connect() as c:
        n = c.execute("SELECT COUNT(*) FROM engagements").fetchone()[0]
    if n == 0:
        seed()


def main():
    _maybe_seed()
    api = Api()
    window = webview.create_window(
        "ReconCockpit", url=str(FRONTEND_DIR / "index.html"),
        js_api=api, width=1440, height=900, min_size=(1000, 640),
    )
    Api.window = window
    # debug=True enables right-click → Inspect Element (WKWebView devtools) for troubleshooting
    webview.start(debug=True)


if __name__ == "__main__":
    main()
