"""Browser provider contract, registry and runner CLI."""

from __future__ import annotations

import base64
import io
import json
import os
import shutil
import subprocess
import sys
from importlib.metadata import EntryPoint
from pathlib import Path

import pytest
from decepticon_sandbox.browser import provider as registry
from decepticon_sandbox.browser.__main__ import main
from decepticon_sandbox.browser.contract import (
    ACTIONS,
    MAX_REQUEST_BYTES,
    BrowserContractError,
    BrowserRequest,
    BrowserResult,
)
from decepticon_sandbox.browser.providers.chrome import (
    CAPABILITIES as CHROME_CAPABILITIES,
)
from decepticon_sandbox.browser.providers.chrome import ChromeProvider
from decepticon_sandbox.browser.providers.obscura import CAPABILITIES, ObscuraProvider


def _b64(obj: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode()


def test_request_roundtrip_and_validation() -> None:
    req = BrowserRequest.from_json('{"action":"navigate","args":{"url":"https://a.example/x"}}')
    assert req.action == "navigate"
    assert BrowserRequest.from_json(req.to_json()) == req


@pytest.mark.parametrize(
    "raw",
    [
        '{"action":"teleport"}',
        '{"action":"navigate","args":{"url":"file:///etc/passwd"}}',
        '{"action":"tab_new","args":{"url":"javascript:alert(1)"}}',
        '{"action":"click","args":[]}',
        "not json",
    ],
)
def test_request_rejects_invalid(raw: str) -> None:
    with pytest.raises(BrowserContractError):
        BrowserRequest.from_json(raw)


def test_captcha_detect_and_inject_requests_validate() -> None:
    assert BrowserRequest.from_json('{"action":"captcha_detect","args":{}}').validate()
    assert BrowserRequest.from_json(
        '{"action":"captcha_detect","args":{"type":"turnstile"}}'
    ).validate()
    assert BrowserRequest.from_json(
        '{"action":"captcha_inject","args":{"type":"recaptcha_v2","token":"tok"}}'
    ).validate()
    assert BrowserRequest.from_json(
        '{"action":"captcha_inject","args":{"type":"hcaptcha","sitekey":"sk","token":"tok"}}'
    ).validate()


@pytest.mark.parametrize(
    "raw",
    [
        '{"action":"captcha_detect","args":{"type":"geetest"}}',
        '{"action":"captcha_inject","args":{"type":"geetest","token":"tok"}}',
        '{"action":"captcha_inject","args":{"type":"turnstile"}}',
        '{"action":"captcha_inject","args":{"type":"turnstile","token":""}}',
        '{"action":"captcha_inject","args":{"type":"turnstile","token":123}}',
        json.dumps(
            {"action": "captcha_inject", "args": {"type": "turnstile", "token": "x" * 32_769}}
        ),
        '{"action":"captcha_inject","args":{"type":"turnstile","token":"tok","sitekey":""}}',
        '{"action":"captcha_inject","args":{"type":"turnstile","token":"tok","sitekey":7}}',
        json.dumps(
            {
                "action": "captcha_inject",
                "args": {"type": "turnstile", "token": "tok", "sitekey": "k" * 1025},
            }
        ),
    ],
)
def test_captcha_requests_reject_invalid(raw: str) -> None:
    with pytest.raises(BrowserContractError):
        BrowserRequest.from_json(raw)


def test_result_truncates_text() -> None:
    data = json.loads(
        BrowserResult(ok=True, action="markdown", provider="p", text="x" * 50_000).to_json()
    )
    assert data["truncated"] is True
    assert len(data["text"]) < 50_000


def test_obscura_declares_only_contract_actions() -> None:
    assert CAPABILITIES <= ACTIONS
    assert CAPABILITIES == ACTIONS  # obscura implements the whole contract today


def test_chrome_declares_only_contract_actions() -> None:
    assert CHROME_CAPABILITIES <= ACTIONS
    assert CHROME_CAPABILITIES == ACTIONS


def test_chrome_server_implements_every_contract_action() -> None:
    script = (
        Path(__file__).resolve().parents[3] / "decepticon_sandbox" / "browser" / "chrome_server.js"
    ).read_text(encoding="utf-8")
    for action in ACTIONS:
        assert f"'{action}'" in script


def test_builtin_provider_loads(tmp_path: Path) -> None:
    provider = registry.load_provider("chrome", tmp_path)
    assert isinstance(provider, ChromeProvider)
    assert "chrome" in registry.available_providers()
    provider = registry.load_provider("obscura", tmp_path)
    assert isinstance(provider, ObscuraProvider)
    assert "obscura" in registry.available_providers()
    assert registry.DEFAULT_PROVIDER == "chrome"


def test_runner_default_provider_is_chrome(capsys: pytest.CaptureFixture[str]) -> None:
    rc = main(
        [
            "call",
            "--workspace",
            "/workspace/eng",
            "--request-b64",
            _b64({"action": "capabilities"}),
        ]
    )
    out = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert rc == 0 and out["ok"] and out["provider"] == "chrome" and "navigate" in out["text"]


def test_unknown_provider_is_reported(tmp_path: Path) -> None:
    with pytest.raises(registry.UnknownProviderError):
        registry.load_provider("no-such-browser", tmp_path)


class _EchoProvider:
    name = "echo"

    def __init__(self, workspace: Path) -> None:
        self.workspace = workspace

    def capabilities(self) -> frozenset[str]:
        return frozenset({"navigate"})

    def invoke(self, request: BrowserRequest) -> BrowserResult:
        return BrowserResult(
            ok=True, action=request.action, provider=self.name, text=request.args["url"]
        )

    def shutdown(self) -> None:
        pass


def _entry_points_with_echo(*, group: str):
    assert group == registry.ENTRY_POINT_GROUP
    ep = EntryPoint(name="echo", value=f"{__name__}:_EchoProvider", group=group)
    return [ep]


def test_entry_point_provider_and_capability_gate(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(registry, "entry_points", _entry_points_with_echo)
    assert "echo" in registry.available_providers()

    rc = main(
        [
            "call",
            "--workspace",
            "/workspace/eng",
            "--provider",
            "echo",
            "--request-b64",
            _b64({"action": "navigate", "args": {"url": "https://a.example/"}}),
        ]
    )
    out = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert rc == 0 and out["ok"] and out["text"] == "https://a.example/"

    rc = main(
        [
            "call",
            "--workspace",
            "/workspace/eng",
            "--provider",
            "echo",
            "--request-b64",
            _b64({"action": "screenshot", "args": {}}),
        ]
    )
    out = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert rc == 1 and out["error_code"] == "unsupported_action"


@pytest.mark.parametrize("workspace", ["/tmp/eng", "/workspace/../etc", "/workspacex/eng"])
def test_runner_requires_engagement_workspace(
    workspace: str, capsys: pytest.CaptureFixture[str]
) -> None:
    rc = main(["call", "--workspace", workspace, "--request-b64", _b64({"action": "capabilities"})])
    out = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert rc == 1 and out["error_code"] == "invalid_request"


def test_runner_rejects_non_base64(capsys: pytest.CaptureFixture[str]) -> None:
    rc = main(["call", "--workspace", "/workspace/eng", "--request-b64", "%%%"])
    out = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert rc == 1 and out["error_code"] == "invalid_request"


def test_runner_reads_large_stdin_request_with_existing_contract(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(registry, "entry_points", _entry_points_with_echo)
    template = {"action": "navigate", "args": {"url": "https://a.example/", "padding": ""}}
    padding = "x" * (MAX_REQUEST_BYTES - len(json.dumps(template).encode()))
    request = json.dumps(
        {"action": "navigate", "args": {"url": "https://a.example/", "padding": padding}}
    ).encode()
    assert len(request) == MAX_REQUEST_BYTES
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(request)))
    rc = main(["call", "--workspace", "/workspace/eng", "--provider", "echo", "--request-stdin"])
    out = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert rc == 0 and out["ok"] and out["text"] == "https://a.example/"

    too_large = b"x" * (MAX_REQUEST_BYTES + 1)
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(too_large)))
    rc = main(["call", "--workspace", "/workspace/eng", "--request-stdin"])
    out = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert rc == 1 and out["error_code"] == "invalid_request"


def test_obscura_missing_binary_is_provider_unavailable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("DECEPTICON_OBSCURA_BIN", str(tmp_path / "absent"))
    result = ObscuraProvider(tmp_path).invoke(
        BrowserRequest("navigate", {"url": "https://a.example/"})
    )
    assert not result.ok and result.error_code == "provider_unavailable"


@pytest.mark.parametrize("name", ["../x", "a/b", "x" * 65])
def test_obscura_storage_name_is_confined(tmp_path: Path, name: str) -> None:
    from decepticon_sandbox.browser.providers.obscura import ObscuraError

    with pytest.raises(ObscuraError):
        ObscuraProvider(tmp_path)._storage_path({"name": name})


def test_chrome_missing_node_is_provider_unavailable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("DECEPTICON_NODE_BIN", str(tmp_path / "absent"))
    result = ChromeProvider(tmp_path).invoke(
        BrowserRequest("navigate", {"url": "https://a.example/"})
    )
    assert not result.ok and result.error_code == "provider_unavailable"


@pytest.mark.parametrize("name", ["../x", "a/b", "x" * 65, "é", "a.b"])
def test_chrome_storage_name_is_confined(tmp_path: Path, name: str) -> None:
    from decepticon_sandbox.browser.providers.chrome import ChromeError

    with pytest.raises(ChromeError):
        ChromeProvider(tmp_path)._storage_path({"name": name})


def test_chrome_capabilities_is_available_without_starting_browser(tmp_path: Path) -> None:
    result = ChromeProvider(tmp_path).invoke(BrowserRequest("capabilities"))
    assert result.ok and result.provider == "chrome"
    assert json.loads(result.text) == sorted(ACTIONS)
    assert not (tmp_path / ".browser" / "chrome").exists()


def test_chrome_headful_default_and_env_override(monkeypatch: pytest.MonkeyPatch) -> None:
    from decepticon_sandbox.browser.providers.chrome import _headless

    monkeypatch.delenv("DECEPTICON_CHROME_HEADLESS", raising=False)
    monkeypatch.delenv("INSANE_HEADLESS", raising=False)
    assert _headless() is False
    monkeypatch.setenv("INSANE_HEADLESS", "1")
    assert _headless() is False
    monkeypatch.setenv("DECEPTICON_CHROME_HEADLESS", "1")
    assert _headless() is True
    monkeypatch.setenv("DECEPTICON_CHROME_HEADLESS", "0")
    assert _headless() is False


def test_xvfb_compat_preload_is_added_only_when_built(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from decepticon_sandbox.browser.providers import chrome as chrome_provider

    shim = tmp_path / "libxvfb-seccomp-compat.so"
    shim.write_bytes(b"")
    monkeypatch.setattr(chrome_provider, "XVFB_COMPAT_LIB", shim)
    env = chrome_provider._xvfb_compat_env({"LD_PRELOAD": "/existing.so", "PATH": "/bin"})
    assert env["LD_PRELOAD"] == f"{shim}{os.pathsep}/existing.so"
    assert env["PATH"] == "/bin"
    assert chrome_provider._xvfb_compat_env({"PATH": "/bin"})["LD_PRELOAD"] == str(shim)

    monkeypatch.setattr(chrome_provider, "XVFB_COMPAT_LIB", tmp_path / "missing.so")
    assert chrome_provider._xvfb_compat_env({"PATH": "/bin"}) == {"PATH": "/bin"}


_TEST_CA_PEM = """-----BEGIN CERTIFICATE-----
MIIDCzCCAfOgAwIBAgIUMFi1ZmXtdAbGt2/Zp+3cJFYytyUwDQYJKoZIhvcNAQEL
BQAwFTETMBEGA1UEAwwKRGVjZXB0aWNvbjAeFw0yNjEyMjgwMzI4MjlaFw0zNjEy
MjUwMzI4MjlaMBUxEzARBgNVBAMMCkRlY2VwdGljb24wggEiMA0GCSqGSIb3DQEB
AQUAA4IBDwAwggEKAoIBAQCVk4Ts2s7680jrYaeI58VAmn+kX9lCZQl8Q4GqQVlI
HmXHNNFj/qfxZDm33vM81PExWfn4HE0Y3idO9FwFcJXV6PNkE14FrJF1eVBoC6YD
GynuLDhXGeu1pBXKVBhCn/3QuDtuDlyA2Z3Noml5wYDcAQl4iahIQylShSaJqsAB
RyhxUPDiXrH1XlpO4XNgmzax0QqUh69TrHWHtxPq6IjHp/WrlTNQKQu+OCJXQSm4
gN1bKXXauHPKfBmHcZDh7IdK61sjI2GpMkiqz4xDL/1Su5SVks8v73oTAMymLE7G
SOjpMeynL3ZBcIsUfwcnJAghbkpdgIKf9eQiOyv27tyrAgMBAAGjUzBRMB0GA1Ud
DgQWBBT9mDIsjgV3h1jFsO8I40lwkAU3vzAfBgNVHSMEGDAWgBT9mDIsjgV3h1jF
sO8I40lwkAU3vzAPBgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBCwUAA4IBAQAu
q+jcbmsfg4mzuQHPNdv3XFoqg1SZbCWEafJQ6kfj7/vUnN56grcrTul1aUWh8ukw
4mVgBbci4bMToggRy+eLO0SDwNldk2DFJl5je+ZLy5AVpP5L33Ar8pkakSau5QRN
n67fLg1mnQO4qPidketmt+HzpVLcPa5jsW/+CjGvCGS8AFzMtIVeRuxO4nx/PG7g
P/PMZhZFRYSPR13t+m7TGs64IPuFgMu2VpaP22LXpwyflXrp2EiSKGzKZq8XtcDH
8PqMITsSCIXiFeafwTIXyzoZR/9I+b934YUCV2g3UTwTMAY1SQj0McbIcOUrdLo4
8dY9PRIIK5c/+JOHn6PY
-----END CERTIFICATE-----
"""
_TEST_CA_SPKI_PIN = "ic/Oc5nsbCYeUo+J0JqcRnSVHVIptj4Qts+9Oc0A3mI="


def _chromium_options_with_env(env_overrides: dict[str, str]) -> dict:
    node = shutil.which("node")
    if not node:
        pytest.skip("node runtime not installed")
    script = Path(__file__).resolve().parents[3] / (
        "decepticon_sandbox/web/templates/chromium_options.js"
    )
    env = dict(os.environ)
    for name in (
        "DECEPTICON_CHROME_CA_FILE",
        "DECEPTICON_CHROME_SPKI_LIST",
        "NODE_EXTRA_CA_CERTS",
    ):
        env.pop(name, None)
    env.update(env_overrides)
    probe = subprocess.run(
        [
            node,
            "-e",
            "const { chromiumOptions } = require(process.argv[1]);"
            "console.log(JSON.stringify(chromiumOptions()));",
            str(script),
        ],
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
        check=True,
    )
    return json.loads(probe.stdout)


@pytest.mark.parametrize("env_name", ["DECEPTICON_CHROME_CA_FILE", "NODE_EXTRA_CA_CERTS"])
def test_chromium_options_pins_openshell_ca_spki_without_disabling_all_errors(
    tmp_path: Path, env_name: str
) -> None:
    ca_file = tmp_path / "ca.crt"
    ca_file.write_text(_TEST_CA_PEM)
    options = _chromium_options_with_env({env_name: str(ca_file)})
    assert f"--ignore-certificate-errors-spki-list={_TEST_CA_SPKI_PIN}" in options["args"]
    assert "--ignore-certificate-errors" not in options["args"]
    assert not any(
        arg == "--ignore-certificate-errors" or arg.startswith("--ignore-certificate-errors=")
        for arg in options["args"]
    )


def test_chromium_options_accepts_explicit_spki_pin_list() -> None:
    options = _chromium_options_with_env({"DECEPTICON_CHROME_SPKI_LIST": _TEST_CA_SPKI_PIN})
    assert f"--ignore-certificate-errors-spki-list={_TEST_CA_SPKI_PIN}" in options["args"]
