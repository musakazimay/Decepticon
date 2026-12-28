"""Chrome/Patchright browser provider — drives workspace-local real Chrome.

One persistent browser context runs per engagement workspace inside the
sandbox. A small Node daemon (``chrome_server.js``) owns the Chrome process
started through Patchright (or plain Playwright when Patchright is absent),
listening on ``127.0.0.1`` with a random bearer token. Its state and persistent
profile live in ``<workspace>/.browser/chrome`` with owner-only permissions.

The browser runs headful by default (under Xvfb when no X display is present)
with ``launchPersistentContext`` and ``no_viewport`` semantics, without custom
user-agent/header/fingerprint injection. Network scope is NOT enforced here:
the sandbox OpenShell policy compiled from ``plan/roe.json`` is the single
network authority for every connection Chrome makes, including redirects and
subresources. There is no application-layer URL block list.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import hashlib
import json
import os
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from decepticon_sandbox.browser.contract import ACTIONS, Artifact, BrowserRequest, BrowserResult

try:  # POSIX workspace lock; Windows uses msvcrt below.
    import fcntl
except ImportError:  # pragma: no cover - Windows development hosts
    fcntl = None  # type: ignore[assignment]

NAME = "chrome"
NODE_ENV = "DECEPTICON_NODE_BIN"
HEADLESS_ENV = "DECEPTICON_CHROME_HEADLESS"
DEFAULT_TIMEOUT_S = 60.0
START_TIMEOUT_S = 60.0


class ChromeError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _private_dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    os.chmod(path, 0o700)
    return path


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name == "nt":
        import ctypes

        kernel32 = ctypes.windll.kernel32
        kernel32.OpenProcess.restype = ctypes.c_void_p
        kernel32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_bool, ctypes.c_uint32]
        kernel32.GetExitCodeProcess.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_ulong),
        ]
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        handle = kernel32.OpenProcess(0x1000, False, int(pid))
        if not handle:
            return False
        try:
            code = ctypes.c_ulong()
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                return False
            return code.value == 259  # STILL_ACTIVE
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
    except OSError:
        return True
    return stat.rpartition(")")[2].split()[:1] != ["Z"]


def _terminate_tree(pid: int, *, force: bool) -> None:
    if pid <= 0:
        return
    if os.name == "nt":
        subprocess.run(
            ["taskkill", "/PID", str(pid), "/T", "/F"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        return
    sig = signal.SIGKILL if force else signal.SIGTERM
    try:
        os.killpg(pid, sig)
    except (ProcessLookupError, PermissionError, OSError):
        with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
            os.kill(pid, sig)


def _spawn_kwargs() -> dict[str, Any]:
    if os.name == "nt":
        return {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP}
    return {"start_new_session": True}


def _headless() -> bool:
    value = os.environ.get(HEADLESS_ENV)
    if value is None:
        return False  # headful by default; Xvfb supplies a display on Linux
    return value.strip().lower() not in ("0", "false", "no")


# Built by containers/sandbox.Dockerfile; see containers/xvfb-seccomp-compat.c.
XVFB_COMPAT_LIB = Path(__file__).resolve().parents[1] / "libxvfb-seccomp-compat.so"


def _xvfb_compat_env(env: dict[str, str]) -> dict[str, str]:
    """Add the Xvfb Popen compatibility shim when the image provides it."""
    result = dict(env)
    if not XVFB_COMPAT_LIB.is_file():
        return result
    current = result.get("LD_PRELOAD", "").strip()
    result["LD_PRELOAD"] = (
        f"{XVFB_COMPAT_LIB}{os.pathsep}{current}" if current else str(XVFB_COMPAT_LIB)
    )
    return result


def _log_tail(path: Path, limit: int = 2000) -> str:
    try:
        data = path.read_bytes()
    except OSError:
        return ""
    return data[-limit:].decode("utf-8", errors="replace").strip()


class ChromeProvider:
    name = NAME

    def __init__(self, workspace: Path) -> None:
        self.workspace = workspace
        self.state_dir = workspace / ".browser" / NAME
        self.evidence_dir = workspace / "evidence" / "browser"
        self._state_file = self.state_dir / "server.json"
        # loopback only: never route the control channel through a proxy
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    # ── lifecycle ────────────────────────────────────────────────────────
    def capabilities(self) -> frozenset[str]:
        return CAPABILITIES

    @contextlib.contextmanager
    def _locked(self) -> Iterator[None]:
        _private_dir(self.state_dir)
        lock_path = self.state_dir / ".lock"
        with open(lock_path, "a+b") as fh:
            if fcntl is not None:
                fcntl.flock(fh, fcntl.LOCK_EX)
                try:
                    yield
                finally:
                    fcntl.flock(fh, fcntl.LOCK_UN)
            else:  # pragma: no cover - Windows development hosts
                import msvcrt

                fh.seek(0)
                if fh.read(1) == b"":
                    fh.write(b"0")
                    fh.flush()
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_LOCK, 1)
                try:
                    yield
                finally:
                    fh.seek(0)
                    msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)

    def _node(self) -> str:
        configured = os.environ.get(NODE_ENV)
        if configured:
            binary = shutil.which(configured) or configured
            if not Path(binary).is_file():
                raise ChromeError(
                    "provider_unavailable",
                    f"configured node binary {configured!r} is not available (needed by chrome provider)",
                )
            return str(Path(binary).resolve())
        for candidate in (shutil.which("node"), "/usr/bin/node"):
            if candidate and Path(candidate).is_file():
                return candidate
        raise ChromeError(
            "provider_unavailable",
            "node runtime not installed in the sandbox image (needed by chrome provider)",
        )

    @staticmethod
    def _server_script() -> Path:
        return Path(__file__).resolve().parents[1] / "chrome_server.js"

    @staticmethod
    def _node_modules() -> Path:
        return Path(__file__).resolve().parents[2] / "web" / "templates" / "node_modules"

    def _read_state(self) -> dict[str, Any] | None:
        try:
            data = json.loads(self._state_file.read_text())
        except (OSError, ValueError):
            return None
        return data if isinstance(data, dict) else None

    def _request(
        self,
        state: dict[str, Any],
        method: str,
        path: str,
        payload: dict[str, Any] | None = None,
        *,
        timeout: float,
    ) -> dict[str, Any]:
        body = (
            json.dumps(payload, separators=(",", ":")).encode("utf-8")
            if payload is not None
            else None
        )
        req = urllib.request.Request(
            f"http://127.0.0.1:{state['port']}{path}",
            data=body,
            method=method,
            headers={
                "Accept": "application/json",
                "Authorization": f"Bearer {state['token']}",
                **({"Content-Type": "application/json"} if body is not None else {}),
            },
        )
        try:
            with self._opener.open(req, timeout=timeout) as resp:
                raw = resp.read()
        except urllib.error.HTTPError as exc:
            raw = exc.read()
            try:
                parsed = json.loads(raw)
            except ValueError as parse_exc:
                raise ChromeError(
                    "transport_error", f"chrome provider {path}: HTTP {exc.code}"
                ) from parse_exc
            if isinstance(parsed, dict):
                return parsed
            raise ChromeError("protocol_error", "chrome provider returned a non-object") from exc
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise ChromeError("transport_error", f"chrome provider {path}: {exc}") from exc
        try:
            parsed = json.loads(raw)
        except ValueError as exc:
            raise ChromeError(
                "protocol_error", f"chrome provider returned invalid JSON: {exc}"
            ) from exc
        if not isinstance(parsed, dict):
            raise ChromeError("protocol_error", "chrome provider returned a non-object")
        return parsed

    def _healthy(self, state: dict[str, Any]) -> bool:
        port = state.get("port")
        token = state.get("token")
        pid = state.get("pid")
        if (
            not isinstance(pid, int)
            or not _pid_alive(pid)
            or not isinstance(port, int)
            or not 0 < port < 65536
            or not isinstance(token, str)
            or not token
        ):
            return False
        xvfb_pid = state.get("xvfb_pid")
        if isinstance(xvfb_pid, int) and not _pid_alive(xvfb_pid):
            return False
        try:
            payload = self._request(state, "GET", "/health", timeout=3.0)
        except ChromeError:
            return False
        return payload.get("ok") is True

    def _start_xvfb(self, log_path: Path) -> tuple[subprocess.Popen[bytes], str] | None:
        binary = shutil.which("Xvfb") or (
            "/usr/bin/Xvfb" if Path("/usr/bin/Xvfb").is_file() else None
        )
        if not binary:
            return None
        for number in range(90, 190):
            socket_path = Path(f"/tmp/.X11-unix/X{number}")
            lock_path = Path(f"/tmp/.X{number}-lock")
            if socket_path.exists() or lock_path.exists():
                continue
            with open(log_path, "ab") as log:
                os.chmod(log_path, 0o600)
                proc = subprocess.Popen(
                    [
                        binary,
                        f":{number}",
                        "-screen",
                        "0",
                        "1366x900x24",
                        "-nolisten",
                        "tcp",
                        "-ac",
                    ],
                    stdin=subprocess.DEVNULL,
                    stdout=log,
                    stderr=log,
                    env=_xvfb_compat_env(dict(os.environ)),
                    cwd=str(self.state_dir),
                    **_spawn_kwargs(),
                )
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    break
                if socket_path.exists():
                    return proc, f":{number}"
                time.sleep(0.05)
            _terminate_tree(proc.pid, force=True)
            if proc.poll() is None:
                with contextlib.suppress(subprocess.TimeoutExpired):
                    proc.wait(timeout=1.0)
        return None

    def _kill_state(self, state: dict[str, Any]) -> None:
        pid = state.get("pid")
        if isinstance(pid, int) and _pid_alive(pid):
            _terminate_tree(pid, force=False)
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline and _pid_alive(pid):
                time.sleep(0.1)
            if _pid_alive(pid):
                _terminate_tree(pid, force=True)
        xvfb_pid = state.get("xvfb_pid")
        if isinstance(xvfb_pid, int) and _pid_alive(xvfb_pid):
            _terminate_tree(xvfb_pid, force=False)
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline and _pid_alive(xvfb_pid):
                time.sleep(0.1)
            if _pid_alive(xvfb_pid):
                _terminate_tree(xvfb_pid, force=True)

    def _start(self) -> dict[str, Any]:
        node = self._node()
        script = self._server_script()
        if not script.is_file():
            raise ChromeError("provider_unavailable", f"chrome provider daemon missing: {script}")
        port = _free_port()
        token = secrets.token_hex(32)
        profile = _private_dir(self.state_dir / "profile")
        headless = _headless()
        env = dict(os.environ)
        env.update(
            {
                "DECEPTICON_CHROME_PORT": str(port),
                "DECEPTICON_CHROME_TOKEN": token,
                "DECEPTICON_CHROME_PROFILE": str(profile),
                "DECEPTICON_CHROME_HEADLESS": "1" if headless else "0",
            }
        )
        modules = self._node_modules()
        if modules.is_dir():
            existing = env.get("NODE_PATH")
            env["NODE_PATH"] = str(modules) + (os.pathsep + existing if existing else "")
        cmd = [node, str(script)]
        xvfb_proc: subprocess.Popen[bytes] | None = None
        display = ""
        if not headless and sys.platform.startswith("linux") and not env.get("DISPLAY"):
            started = self._start_xvfb(self.state_dir / "xvfb.log")
            if started is not None:
                xvfb_proc, display = started
                env["DISPLAY"] = display
                env.pop("XAUTHORITY", None)
            else:
                xvfb_run = shutil.which("xvfb-run") or (
                    "/usr/bin/xvfb-run" if Path("/usr/bin/xvfb-run").is_file() else None
                )
                if not xvfb_run:
                    raise ChromeError(
                        "provider_unavailable",
                        "headful Chrome needs a display; install xvfb or set "
                        f"{HEADLESS_ENV}=1 for headless operation",
                    )
                cmd = [xvfb_run, "-a", "-s", "-screen 0 1366x900x24", *cmd]
                env.pop("DISPLAY", None)
        log_path = self.state_dir / "server.log"
        state: dict[str, Any] = {
            "pid": 0,
            "port": port,
            "token": token,
            "started_at": time.time(),
            "headless": headless,
            "xvfb_pid": xvfb_proc.pid if xvfb_proc is not None else None,
            "display": display or None,
        }
        try:
            with open(log_path, "ab") as log:
                os.chmod(log_path, 0o600)
                proc = subprocess.Popen(
                    cmd,
                    stdin=subprocess.DEVNULL,
                    stdout=log,
                    stderr=log,
                    env=env,
                    cwd=str(self.state_dir),
                    **_spawn_kwargs(),
                )
        except OSError as exc:
            if xvfb_proc is not None:
                _terminate_tree(xvfb_proc.pid, force=True)
            raise ChromeError(
                "provider_unavailable", f"cannot start chrome provider: {exc}"
            ) from exc
        state["pid"] = proc.pid
        deadline = time.monotonic() + START_TIMEOUT_S
        healthy = False
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                break
            try:
                payload = self._request(state, "GET", "/health", timeout=2.0)
                if payload.get("ok") is True:
                    state["automation"] = payload.get("automation", "")
                    healthy = True
                    break
            except ChromeError:
                pass
            time.sleep(0.25)
        if not healthy:
            if proc.poll() is None:
                _terminate_tree(proc.pid, force=True)
            self._kill_state(state)
            detail = _log_tail(log_path)
            raise ChromeError(
                "provider_unavailable",
                f"chrome provider did not start; see {log_path}"
                + (f": {detail}" if detail else ""),
            )
        tmp = self._state_file.with_suffix(".tmp")
        try:
            tmp.write_text(json.dumps(state))
            os.chmod(tmp, 0o600)
            tmp.replace(self._state_file)
        except OSError as exc:
            self._kill_state(state)
            with contextlib.suppress(OSError):
                tmp.unlink()
            raise ChromeError(
                "provider_unavailable", f"cannot record chrome provider state: {exc}"
            ) from exc
        return state

    def _ensure(self) -> dict[str, Any]:
        state = self._read_state()
        if state and self._healthy(state):
            return state
        if state:
            self._kill_state(state)
        return self._start()

    def shutdown(self) -> None:
        with self._locked():
            state = self._read_state()
            if state:
                self._kill_state(state)
            with contextlib.suppress(FileNotFoundError):
                self._state_file.unlink()

    # ── actions ──────────────────────────────────────────────────────────
    def invoke(self, request: BrowserRequest) -> BrowserResult:
        action, args = request.action, request.args
        try:
            if action == "capabilities":
                return BrowserResult(
                    ok=True,
                    action=action,
                    provider=NAME,
                    text=json.dumps(sorted(CAPABILITIES)),
                )
            if action not in CAPABILITIES:
                return BrowserResult.failure(
                    action, NAME, "unsupported_action", f"{NAME} does not implement {action}"
                )
            with self._locked():
                state = self._ensure()
                if action == "storage_export":
                    return self._storage_export(state, args)
                if action == "storage_import":
                    return self._storage_import(state, args)
                return self._call(state, action, args, self._timeout(args))
        except ChromeError as exc:
            return BrowserResult.failure(action, NAME, exc.code, str(exc))

    @staticmethod
    def _timeout(args: dict[str, Any]) -> float:
        extra = 0.0
        for name, scale in (("timeout_s", 1.0), ("timeout_ms", 0.001)):
            value = args.get(name)
            if value is None:
                continue
            try:
                number = float(value)
            except (TypeError, ValueError):
                continue
            if number > 0:
                extra += number * scale
        return DEFAULT_TIMEOUT_S + extra

    def _call(
        self,
        state: dict[str, Any],
        action: str,
        args: dict[str, Any],
        timeout: float,
    ) -> BrowserResult:
        payload = self._request(
            state,
            "POST",
            "/action",
            {"action": action, "args": args},
            timeout=timeout,
        )
        if not payload.get("ok"):
            return BrowserResult.failure(
                action,
                NAME,
                str(payload.get("error_code") or "action_failed"),
                str(payload.get("error") or "action failed"),
            )
        artifacts: list[Artifact] = []
        for item in payload.get("artifacts") or []:
            if not isinstance(item, dict):
                continue
            data = item.get("data")
            if isinstance(data, str) and data:
                artifacts.append(
                    self._write_artifact(
                        action, data, str(item.get("mimeType") or "application/octet-stream")
                    )
                )
        return BrowserResult(
            ok=True,
            action=action,
            provider=NAME,
            text=str(payload.get("text") or ""),
            artifacts=artifacts,
        )

    def _write_artifact(self, action: str, b64: str, mime: str) -> Artifact:
        try:
            data = base64.b64decode(b64, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ChromeError("protocol_error", f"artifact is not valid base64: {exc}") from exc
        digest = hashlib.sha256(data).hexdigest()
        ext = {"image/png": "png", "application/pdf": "pdf"}.get(mime, "bin")
        out_dir = self.evidence_dir
        out_dir.mkdir(parents=True, exist_ok=True)
        stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
        path = out_dir / f"{stamp}-{action}-{digest[:12]}.{ext}"
        path.write_bytes(data)
        return Artifact(kind=action, path=str(path), mime_type=mime, sha256=digest, bytes=len(data))

    def _storage_path(self, args: dict[str, Any]) -> Path:
        name = str(args.get("name") or "default")
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", name):
            raise ChromeError("invalid_request", "storage name must be [A-Za-z0-9_-]{1,64}")
        return _private_dir(self.workspace / ".browser" / "storage") / f"{name}.json"

    def _storage_export(self, state: dict[str, Any], args: dict[str, Any]) -> BrowserResult:
        result = self._call(state, "_storage_state", {}, DEFAULT_TIMEOUT_S)
        if not result.ok:
            return BrowserResult.failure("storage_export", NAME, result.error_code, result.error)
        try:
            parsed = json.loads(result.text)
        except ValueError as exc:
            raise ChromeError("protocol_error", f"storage state is not JSON: {exc}") from exc
        path = self._storage_path(args)
        path.write_text(json.dumps(parsed))
        os.chmod(path, 0o600)
        cookies = parsed.get("cookies") if isinstance(parsed, dict) else None
        origins = parsed.get("origins") if isinstance(parsed, dict) else None
        summary = {
            "saved_to": str(path),
            "cookies": len(cookies) if isinstance(cookies, list) else None,
            "origins": len(origins) if isinstance(origins, list) else None,
            "keys": sorted(parsed) if isinstance(parsed, dict) else None,
        }
        return BrowserResult(
            ok=True, action="storage_export", provider=NAME, text=json.dumps(summary)
        )

    def _storage_import(self, state: dict[str, Any], args: dict[str, Any]) -> BrowserResult:
        path = self._storage_path(args)
        try:
            parsed = json.loads(path.read_text())
        except (OSError, ValueError) as exc:
            raise ChromeError("invalid_request", f"cannot read saved state {path}: {exc}") from exc
        result = self._call(state, "_set_storage_state", {"state": parsed}, DEFAULT_TIMEOUT_S)
        if not result.ok:
            return BrowserResult.failure("storage_import", NAME, result.error_code, result.error)
        return BrowserResult(
            ok=True,
            action="storage_import",
            provider=NAME,
            text=result.text or "storage state restored",
        )


CAPABILITIES: frozenset[str] = frozenset(ACTIONS)
