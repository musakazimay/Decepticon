"""Real Chrome provider round trip (no fakes).

Runs only where Node, a Chrome/Chromium binary and the template Node
dependencies are installed (the sandbox image, or a developer machine). It
starts a loopback fixture site, drives the provider through a stateful flow and
checks that the browser daemon is torn down by ``shutdown``.
"""

from __future__ import annotations

import asyncio
import http.server
import json
import os
import shutil
import subprocess
import sys
import threading
from collections.abc import Iterator
from pathlib import Path

import pytest
from decepticon_sandbox.browser.contract import BrowserRequest
from decepticon_sandbox.browser.providers.chrome import ChromeProvider, _pid_alive


def _node_binary() -> str | None:
    configured = os.environ.get("DECEPTICON_NODE_BIN")
    if configured:
        candidate = shutil.which(configured) or configured
        return candidate if Path(candidate).is_file() else None
    return shutil.which("node") or ("/usr/bin/node" if Path("/usr/bin/node").is_file() else None)


def _browser_available() -> bool:
    explicit = os.environ.get("DECEPTICON_CHROME_BIN") or os.environ.get("INSANE_CHROMIUM_PATH")
    if explicit:
        return Path(explicit).is_file()
    if Path("/usr/bin/chromium").is_file() or Path("/usr/bin/google-chrome").is_file():
        return True
    if sys.platform == "win32":
        for root in (os.environ.get("PROGRAMFILES"), os.environ.get("PROGRAMFILES(X86)")):
            if root and (Path(root) / "Google/Chrome/Application/chrome.exe").is_file():
                return True
    if sys.platform == "darwin":
        return Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome").is_file()
    return False


def _modules_available(node: str) -> bool:
    modules = (
        Path(__file__).resolve().parents[2]
        / "decepticon_sandbox"
        / "web"
        / "templates"
        / "node_modules"
    )
    env = dict(os.environ)
    if modules.is_dir():
        env["NODE_PATH"] = str(modules) + (
            os.pathsep + env["NODE_PATH"] if env.get("NODE_PATH") else ""
        )
    try:
        probe = subprocess.run(
            [
                node,
                "-e",
                "require.resolve('patchright') || require.resolve('playwright')",
            ],
            env=env,
            capture_output=True,
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return probe.returncode == 0


def _skip_reason() -> str:
    node = _node_binary()
    if not node:
        return "node runtime not installed"
    if not _browser_available():
        return "Chrome/Chromium binary not installed"
    if not _modules_available(node):
        return "Patchright/Playwright node modules not installed"
    if (
        sys.platform.startswith("linux")
        and not os.environ.get("DISPLAY")
        and os.environ.get("DECEPTICON_CHROME_HEADLESS") not in ("1", "true")
        and os.environ.get("INSANE_HEADLESS") not in ("1", "true")
        and not (
            shutil.which("Xvfb") or Path("/usr/bin/Xvfb").is_file() or shutil.which("xvfb-run")
        )
    ):
        return "headful Chrome needs DISPLAY or Xvfb"
    return ""


_SKIP_REASON = _skip_reason()
pytestmark = pytest.mark.skipif(bool(_SKIP_REASON), reason=_SKIP_REASON or "available")

_INDEX = """<!doctype html><html><head><title>Fixture Login</title></head><body>
<form id="f" action="/welcome.html" method="get">
<label>User <input name="user" id="user"></label>
<label>Role <select name="role" id="role"><option value="user">User</option>
<option value="admin">Admin</option></select></label>
<label>Agree <input type="checkbox" name="agree" id="agree"></label>
<button id="go" type="submit">Sign in</button></form>
<a href="/welcome.html?from=link">Welcome link</a>
<div id="out"></div>
<script>
document.cookie = "fixture_session=abc123; path=/";
localStorage.setItem("fixture_local", "local-123");
console.log("fixture loaded");
fetch("/api.json").then(r => r.json()).then(j => {
  document.getElementById("out").textContent = "api:" + j.status; });
</script></body></html>"""
_WELCOME = """<!doctype html><html><head><title>Welcome</title></head><body><h1 id="w"></h1>
<script>document.getElementById("w").textContent =
"Welcome " + new URLSearchParams(location.search).get("user");</script></body></html>"""


@pytest.fixture
def site(tmp_path: Path) -> Iterator[str]:
    root = tmp_path / "site"
    root.mkdir()
    (root / "index.html").write_text(_INDEX)
    (root / "welcome.html").write_text(_WELCOME)
    (root / "api.json").write_text('{"status":"ok"}')

    class Handler(http.server.SimpleHTTPRequestHandler):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, directory=str(root), **kwargs)

        def log_message(self, format, *args):  # noqa: A002 - quiet fixture server
            pass

    class Server(http.server.ThreadingHTTPServer):
        def handle_error(self, request, client_address) -> None:
            pass  # browser resets during close/navigation are expected

    server = Server(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()


def test_chrome_stateful_flow(tmp_path: Path, site: str) -> None:
    workspace = tmp_path / "workspace"
    provider = ChromeProvider(workspace)

    def run(action: str, **args):
        result = provider.invoke(BrowserRequest(action, args).validate())
        assert result.ok, f"{action}: {result.error_code} {result.error}"
        return result

    try:
        run("navigate", url=f"{site}/index.html", wait_until="load")
        snapshot = run("snapshot", max_chars=4000).text
        assert "Fixture Login" in snapshot and "ref=" in snapshot
        run("wait", selector="#out", timeout_s=10)
        run("wait", text="api:ok", timeout_s=10)
        assert "fixture_session=abc123" in run("evaluate", expression="document.cookie").text
        assert (
            "local-123" in run("evaluate", expression="localStorage.getItem('fixture_local')").text
        )
        run(
            "wait",
            function="document.querySelector('#out').textContent === 'api:ok'",
            timeout_s=10,
        )
        assert "/api.json" in run("network_list").text
        console_entries = json.loads(run("console_list").text)
        assert isinstance(console_entries, list)
        state = json.loads((workspace / ".browser" / "chrome" / "server.json").read_text())
        if state.get("automation") != "patchright":
            # Patchright disables the browser Console API for stealth, so
            # console events are only available under the Playwright fallback.
            assert any("fixture loaded" in str(entry.get("text", "")) for entry in console_entries)
        assert "Welcome link" in run("links").text
        forms = run("forms").text
        assert "/welcome.html" in forms and "user" in forms and "agree" in forms
        assert "fixture loaded" in run("search_text", query="fixture loaded").text
        assert "Fixture Login" in run("markdown").text

        saved = json.loads(run("storage_export", name="login").text)
        saved_path = Path(saved["saved_to"])
        if os.name != "nt":
            assert saved_path.stat().st_mode & 0o077 == 0
        assert saved["cookies"] >= 1 and saved["origins"] >= 1
        if os.name != "nt":
            state_file = workspace / ".browser" / "chrome" / "server.json"
            assert state_file.stat().st_mode & 0o077 == 0
            profile = workspace / ".browser" / "chrome" / "profile"
            assert profile.stat().st_mode & 0o077 == 0

        run(
            "fill_form",
            fields=[
                {"selector": "#user", "value": "bob"},
                {"selector": "#role", "value": "user", "type": "select"},
                {"selector": "#agree", "value": "yes", "type": "check"},
            ],
            submit_selector="#go",
        )
        assert "Welcome bob" in run("markdown").text
        run("back")
        assert "Fixture Login" in run("markdown").text
        run("type_text", selector="#user", text="carol")
        assert "carol" in run("evaluate", expression="document.querySelector('#user').value").text
        run("press", key="Escape", selector="#user")
        run("forward")
        assert "Welcome bob" in run("markdown").text
        run("reload")
        assert "Welcome bob" in run("markdown").text

        run("navigate", url=f"{site}/index.html")
        run("fill", selector="#user", value="alice")
        run("select", selector="#role", value="admin")
        run("click", selector="#go")
        assert "Welcome alice" in run("markdown").text

        run("storage_import", name="login")
        run("tab_new", url=f"{site}/welcome.html?user=tab")
        tabs = run("tab_list").text
        assert "welcome.html?user=tab" in tabs
        run("tab_switch", tab_id=_first_tab_id(tabs, active=False))
        run("tab_close")
        run("tab_close")
        remaining_tabs = json.loads(run("tab_list").text)
        assert len(remaining_tabs) == 1 and remaining_tabs[0]["url"] == "about:blank"

        run("navigate", url=f"{site}/index.html")
        run(
            "evaluate",
            expression=(
                "localStorage.clear();document.cookie='fixture_session=; Max-Age=0; path=/';"
            ),
        )
        assert run("cookies_get").text.strip() == "[]"
        run("close")
        run("storage_import", name="login")
        run("navigate", url=f"{site}/index.html")
        restored_cookies = run("cookies_get", domain="127.0.0.1").text
        assert '"name": "fixture_session"' in restored_cookies
        assert '"value": "abc123"' in restored_cookies
        assert run("cookies_get", domain="example.com").text.strip() == "[]"
        assert (
            "local-123" in run("evaluate", expression="localStorage.getItem('fixture_local')").text
        )
        run("cookies_clear")
        assert run("cookies_get").text.strip() == "[]"
        run("cookie_set", name="manual", value="yes", domain="127.0.0.1", path="/")
        assert "manual" in run("cookies_get", domain="127.0.0.1").text

        shot = run("screenshot", width=640, height=480)
        assert shot.artifacts and Path(shot.artifacts[0].path).read_bytes()[:8] == (
            b"\x89PNG\r\n\x1a\n"
        )
        pdf = run("pdf")
        assert pdf.artifacts and Path(pdf.artifacts[0].path).read_bytes()[:5] == b"%PDF-"

        run("scroll", direction="down", amount=200)
        run("close")
        run("navigate", url=f"{site}/index.html")

        bad = provider.invoke(BrowserRequest("click", {"ref": "e999"}))
        assert not bad.ok and bad.error_code == "action_failed"
        invalid = provider.invoke(BrowserRequest("wait", {}))
        assert not invalid.ok and invalid.error_code == "invalid_request"
    finally:
        state_path = workspace / ".browser" / "chrome" / "server.json"
        state = json.loads(state_path.read_text()) if state_path.exists() else {}
        provider.shutdown()
    assert state and not _pid_alive(state["pid"])
    assert not state_path.exists()


def test_chrome_restart_opens_blank_startup_page(tmp_path: Path, site: str) -> None:
    workspace = tmp_path / "workspace"
    first = ChromeProvider(workspace)
    try:
        result = first.invoke(BrowserRequest("navigate", {"url": f"{site}/index.html"}).validate())
        assert result.ok, result.error
    finally:
        state_path = workspace / ".browser" / "chrome" / "server.json"
        state = json.loads(state_path.read_text()) if state_path.exists() else {}
        first.shutdown()
    assert state and not _pid_alive(state["pid"])

    second = ChromeProvider(workspace)
    try:
        result = second.invoke(BrowserRequest("tab_list", {}).validate())
        assert result.ok, result.error
        tabs = json.loads(result.text)
        assert tabs and all(tab["url"] == "about:blank" for tab in tabs)
    finally:
        second.shutdown()


def _first_tab_id(tab_list_text: str, *, active: bool) -> str:
    tabs = json.loads(tab_list_text)
    for tab in tabs:
        if bool(tab["active"]) is active:
            return tab["id"]
    raise AssertionError(f"no tab with active={active} in {tabs}")


_CAPTCHA_PAGE = """<!doctype html><html><head><title>Captcha Fixture</title></head><body>
<div class="cf-turnstile" data-sitekey="0xTURNSTILE" data-action="managed"
     data-callback="onTurnstile"></div>
<div class="g-recaptcha" data-sitekey="site-v2" data-callback="onRecaptcha"></div>
<script>
window.onTurnstile = function(token) { document.getElementById('turnstile-token').textContent = token; };
window.onRecaptcha = function(token) { document.getElementById('recaptcha-token').textContent = token; };
</script>
<pre id="turnstile-token"></pre><pre id="recaptcha-token"></pre></body></html>"""


_TURNSTILE_BRIDGE_PAGE = """<!doctype html><html><head><title>Explicit Turnstile Fixture</title>
<meta http-equiv="Content-Security-Policy" content="default-src 'self'; script-src 'self'">
</head><body>
<form id="register-form">
<input id="login" name="login">
<div class="turnstile-wrap"><div class="turnstile svelte-test" role="group"
     aria-label="Bot verification"></div></div>
<button type="submit">Create account</button>
</form>
<pre id="explicit-token"></pre>
<script src="/bridge.js"></script></body></html>"""

_TURNSTILE_BRIDGE_SCRIPT = """
window.__config = {"turnstileSiteKey":"0xEXPLICIT"};
const form = document.getElementById('register-form');
let rendered = false;
function renderWidget() {
  if (rendered) return;
  rendered = true;
  if (!window.turnstile || typeof window.turnstile.render !== 'function') {
    document.body.setAttribute('data-turnstile-bridge', 'missing');
    return;
  }
  document.body.setAttribute('data-turnstile-bridge',
    window.turnstile.__decepticonBridge ? 'installed' : 'unknown');
  window.turnstile.render(document.querySelector('.turnstile'), {
    sitekey: '0xEXPLICIT',
    action: 'spin-v1',
    size: 'flexible',
    callback: (token) => {
      document.getElementById('explicit-token').textContent = token;
    },
  });
}
form.addEventListener('focusin', renderWidget, { once: true });
"""

_RECAPTCHA_BRIDGE_PAGE = """<!doctype html><html><head><title>reCAPTCHA Bridge Fixture</title>
<meta http-equiv="Content-Security-Policy" content="default-src 'self'; script-src 'self'">
</head><body>
<form id="login-form">
<input id="email" name="email">
<div id="inline-widget" class="g-recaptcha" data-sitekey="site-recaptcha-inline"
     data-callback="onInlineRecaptcha"></div>
<div id="explicit-slot" class="recaptcha-slot"></div>
<button type="submit">Sign in</button>
</form>
<button type="button" id="check-response">Check response</button>
<button type="button" id="reset-widget">Reset inline</button>
<pre id="explicit-token"></pre><pre id="inline-token"></pre>
<script src="/recaptcha-bridge.js"></script></body></html>"""

_RECAPTCHA_BRIDGE_SCRIPT = """
window.onInlineRecaptcha = function(token) {
  document.getElementById('inline-token').textContent = token;
};
const form = document.getElementById('login-form');
let widgetId = null;
function renderWidget() {
  if (widgetId !== null) return;
  if (!window.grecaptcha || typeof window.grecaptcha.render !== 'function') {
    document.body.setAttribute('data-recaptcha-bridge', 'missing');
    return;
  }
  document.body.setAttribute('data-recaptcha-bridge',
    window.grecaptcha.__decepticonBridge ? 'installed' : 'unknown');
  widgetId = window.grecaptcha.render('explicit-slot', {
    sitekey: 'site-recaptcha-explicit',
    action: 'login',
    callback: (token) => {
      document.getElementById('explicit-token').textContent = token;
    },
  });
}
form.addEventListener('focusin', renderWidget, { once: true });
document.getElementById('check-response').addEventListener('click', () => {
  document.body.setAttribute('data-recaptcha-responses', JSON.stringify({
    explicit: window.grecaptcha.getResponse('site-recaptcha-explicit'),
    inline: window.grecaptcha.getResponse('site-recaptcha-inline'),
  }));
});
document.getElementById('reset-widget').addEventListener('click', () => {
  window.grecaptcha.reset('site-recaptcha-inline');
});
"""


@pytest.fixture
def captcha_site(tmp_path: Path) -> Iterator[str]:
    root = tmp_path / "captcha-site"
    root.mkdir()
    (root / "captcha.html").write_text(_CAPTCHA_PAGE)
    (root / "bridge.html").write_text(_TURNSTILE_BRIDGE_PAGE)
    (root / "bridge.js").write_text(_TURNSTILE_BRIDGE_SCRIPT)
    (root / "recaptcha-bridge.html").write_text(_RECAPTCHA_BRIDGE_PAGE)
    (root / "recaptcha-bridge.js").write_text(_RECAPTCHA_BRIDGE_SCRIPT)

    class Handler(http.server.SimpleHTTPRequestHandler):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, directory=str(root), **kwargs)

        def log_message(self, format, *args):  # noqa: A002 - quiet fixture server
            pass

    class Server(http.server.ThreadingHTTPServer):
        def handle_error(self, request, client_address) -> None:
            pass

    server = Server(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()


def test_chrome_captcha_detect_and_inject(tmp_path: Path, captcha_site: str) -> None:
    workspace = tmp_path / "workspace"
    provider = ChromeProvider(workspace)

    def run(action: str, **args):
        result = provider.invoke(BrowserRequest(action, args).validate())
        assert result.ok, f"{action}: {result.error_code} {result.error}"
        return result

    try:
        run("navigate", url=f"{captcha_site}/captcha.html", wait_until="load")
        detected = json.loads(run("captcha_detect").text)
        assert detected["found"] is True
        found = {(item["type"], item["sitekey"]) for item in detected["captchas"]}
        assert ("turnstile", "0xTURNSTILE") in found
        assert ("recaptcha_v2", "site-v2") in found
        turnstile = next(item for item in detected["captchas"] if item["type"] == "turnstile")
        assert turnstile["action"] == "managed"
        assert turnstile["callback"] == "onTurnstile"
        assert json.loads(run("captcha_detect", type="turnstile").text)["captcha"]["type"] == (
            "turnstile"
        )
        assert json.loads(run("captcha_detect", type="hcaptcha").text)["found"] is False

        injected = json.loads(
            run(
                "captcha_inject",
                type="turnstile",
                sitekey="0xTURNSTILE",
                token="tok-turnstile",
            ).text
        )
        assert injected["injected"] is True
        assert "cf-turnstile-response" in injected["fields"]
        assert "onTurnstile" in injected["callbacks_called"]
        assert (
            run(
                "evaluate", expression="document.getElementById('turnstile-token').textContent"
            ).text.strip()
            == "tok-turnstile"
        )

        injected_v2 = json.loads(
            run(
                "captcha_inject",
                type="recaptcha_v2",
                sitekey="site-v2",
                token="tok-v2",
            ).text
        )
        assert "g-recaptcha-response" in injected_v2["fields"]
        assert "onRecaptcha" in injected_v2["callbacks_called"]
        assert (
            run(
                "evaluate", expression="document.getElementById('recaptcha-token').textContent"
            ).text.strip()
            == "tok-v2"
        )
    finally:
        provider.shutdown()


def test_chrome_turnstile_explicit_render_bridge(tmp_path: Path, captcha_site: str) -> None:
    workspace = tmp_path / "workspace"
    provider = ChromeProvider(workspace)

    def run(action: str, **args):
        result = provider.invoke(BrowserRequest(action, args).validate())
        assert result.ok, f"{action}: {result.error_code} {result.error}"
        return result

    try:
        run("navigate", url=f"{captcha_site}/bridge.html", wait_until="load")
        detected = json.loads(run("captcha_detect").text)
        assert detected["found"] is True
        turnstile = next(
            item
            for item in detected["captchas"]
            if item["type"] == "turnstile" and item["sitekey"] == "0xEXPLICIT"
        )
        assert turnstile["action"] == "spin-v1"
        assert (
            run(
                "evaluate",
                expression="document.body.getAttribute('data-turnstile-bridge')",
            ).text.strip()
            == "installed"
        )
        token = "tok-turnstile-explicit-7f3a9c"
        injected_result = run(
            "captcha_inject", type="turnstile", sitekey="0xEXPLICIT", token=token
        )
        assert token not in injected_result.text
        injected = json.loads(injected_result.text)
        assert injected["injected"] is True
        assert "cf-turnstile-response" in injected["fields"]
        assert "turnstile.render.callback" in injected["callbacks_called"]
        assert injected["callback_errors"] == []
        assert (
            run(
                "evaluate",
                expression="document.getElementById('explicit-token').textContent",
            ).text.strip()
            == token
        )
    finally:
        provider.shutdown()


def test_chrome_recaptcha_csp_bridge_without_google_script(
    tmp_path: Path, captcha_site: str
) -> None:
    workspace = tmp_path / "workspace"
    provider = ChromeProvider(workspace)

    def run(action: str, **args):
        result = provider.invoke(BrowserRequest(action, args).validate())
        assert result.ok, f"{action}: {result.error_code} {result.error}"
        return result

    try:
        run("navigate", url=f"{captcha_site}/recaptcha-bridge.html", wait_until="load")
        run(
            "evaluate",
            expression=(
                "document.getElementById('login-form').dispatchEvent("
                "new FocusEvent('focusin', {bubbles: true}))"
            ),
        )
        assert (
            run(
                "evaluate",
                expression="document.body.getAttribute('data-recaptcha-bridge')",
            ).text.strip()
            == "installed"
        )
        detected = json.loads(run("captcha_detect").text)
        explicit = next(
            item
            for item in detected["captchas"]
            if item["type"] == "recaptcha_v2"
            and item["sitekey"] == "site-recaptcha-explicit"
        )
        assert explicit["action"] == "login"
        assert any(
            item["type"] == "recaptcha_v2" and item["sitekey"] == "site-recaptcha-inline"
            for item in detected["captchas"]
        )

        explicit_token = "tok-recaptcha-explicit-c9a7e2"
        explicit_result = run(
            "captcha_inject",
            type="recaptcha_v2",
            sitekey="site-recaptcha-explicit",
            token=explicit_token,
        )
        assert explicit_token not in explicit_result.text
        injected = json.loads(explicit_result.text)
        assert injected["injected"] is True
        assert "g-recaptcha-response" in injected["fields"]
        assert "grecaptcha.callback" in injected["callbacks_called"]
        assert injected["callback_errors"] == []
        assert (
            run(
                "evaluate",
                expression="document.getElementById('explicit-token').textContent",
            ).text.strip()
            == explicit_token
        )
        read_responses = lambda: json.loads(  # noqa: E731
            run(
                "evaluate",
                expression=(
                    "document.getElementById('check-response').click();"
                    "document.body.getAttribute('data-recaptcha-responses')"
                ),
            ).text.strip()
        )
        assert read_responses()["explicit"] == explicit_token

        inline_token = "tok-recaptcha-inline-4bd1f8"
        inline_result = run(
            "captcha_inject",
            type="recaptcha_v2",
            sitekey="site-recaptcha-inline",
            token=inline_token,
        )
        assert inline_token not in inline_result.text
        inline_injected = json.loads(inline_result.text)
        assert "onInlineRecaptcha" in inline_injected["callbacks_called"]
        assert inline_injected["callback_errors"] == []
        assert (
            run(
                "evaluate",
                expression="document.getElementById('inline-token').textContent",
            ).text.strip()
            == inline_token
        )
        assert read_responses()["inline"] == inline_token
        run("evaluate", expression="document.getElementById('reset-widget').click()")
        assert read_responses()["inline"] == ""
    finally:
        provider.shutdown()


def test_chrome_captcha_solve_with_mock_2captcha_end_to_end(
    tmp_path: Path, captcha_site: str
) -> None:
    twocaptcha = pytest.importorskip("decepticon.tools.browser.twocaptcha")
    httpx = pytest.importorskip("httpx")
    api_key = "test-2captcha-key-not-real"
    token = "turnstile-token-e2e-7f3a9c"
    calls: list[tuple[str, dict]] = []
    polls = {"count": 0}

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
            length = int(self.headers.get("Content-Length") or 0)
            payload = json.loads(self.rfile.read(length) or b"{}")
            calls.append((self.path, payload))
            if self.path == "/createTask":
                response = {"errorId": 0, "taskId": 4242}
            elif self.path == "/getTaskResult":
                polls["count"] += 1
                if polls["count"] == 1:
                    response = {"errorId": 0, "status": "processing"}
                else:
                    response = {
                        "errorId": 0,
                        "status": "ready",
                        "solution": {"token": token},
                    }
            else:
                response = {"errorId": 1, "errorCode": "ERROR_ENDPOINT"}
            body = json.dumps(response).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args) -> None:  # noqa: A002
            pass

    class Server(http.server.ThreadingHTTPServer):
        def handle_error(self, request, client_address) -> None:
            pass

    server = Server(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    workspace = tmp_path / "workspace"
    provider = ChromeProvider(workspace)
    config = twocaptcha.TwoCaptchaConfig(
        api_key=api_key,
        api_base=f"http://127.0.0.1:{server.server_address[1]}",
        timeout_s=10.0,
        poll_interval_s=0.01,
    )
    try:
        result = provider.invoke(
            BrowserRequest(
                "navigate", {"url": f"{captcha_site}/captcha.html", "wait_until": "load"}
            ).validate()
        )
        assert result.ok, result.error
        detected_result = provider.invoke(BrowserRequest("captcha_detect").validate())
        assert detected_result.ok, detected_result.error
        detected = json.loads(detected_result.text)
        captcha = next(
            item
            for item in detected["captchas"]
            if item["type"] == "turnstile" and item["sitekey"] == "0xTURNSTILE"
        )

        async def solve() -> str:
            async with httpx.AsyncClient(trust_env=False, timeout=5.0) as client:
                return await twocaptcha.solve_captcha_task(config, captcha, client=client)

        solved_token = asyncio.run(solve())
        assert solved_token == token
        inject_result = provider.invoke(
            BrowserRequest(
                "captcha_inject",
                {
                    "type": captcha["type"],
                    "sitekey": captcha["sitekey"],
                    "token": solved_token,
                },
            ).validate()
        )
        assert inject_result.ok, inject_result.error
        assert api_key not in inject_result.text
        assert token not in inject_result.text
        injected = json.loads(inject_result.text)
        assert injected["injected"] is True
        assert "cf-turnstile-response" in injected["fields"]
        assert "onTurnstile" in injected["callbacks_called"]
        page_token = provider.invoke(
            BrowserRequest(
                "evaluate",
                {"expression": "document.getElementById('turnstile-token').textContent"},
            ).validate()
        )
        assert page_token.ok and page_token.text.strip() == token
    finally:
        provider.shutdown()
        server.shutdown()
        server.server_close()

    assert [path for path, _payload in calls] == [
        "/createTask",
        "/getTaskResult",
        "/getTaskResult",
    ]
    create_payload = calls[0][1]
    assert create_payload["clientKey"] == api_key
    assert create_payload["task"] == {
        "type": "TurnstileTaskProxyless",
        "websiteURL": f"{captcha_site}/captcha.html",
        "websiteKey": "0xTURNSTILE",
        "action": "managed",
    }
    assert calls[1][1] == {"clientKey": api_key, "taskId": 4242}
    logs = "\n".join(
        path.read_text(encoding="utf-8", errors="replace")
        for path in workspace.glob(".browser/chrome/*.log")
    )
    assert api_key not in logs
    assert token not in logs
