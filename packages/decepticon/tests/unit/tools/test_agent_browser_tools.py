"""Typed agent browser tools: sandbox dispatch, gating and surface ownership."""

from __future__ import annotations

import base64
import json
import shlex
import subprocess
import sys
from dataclasses import dataclass

import pytest

from decepticon.agents import build
from decepticon.middleware.untrusted_output import UNTRUSTED_TOOL_NAMES
from decepticon.tools.browser import agent_tools
from decepticon.tools.browser.names import AGENT_BROWSER_TOOL_NAMES


@dataclass
class _ExecResp:
    output: str
    exit_code: int = 0


class _ShellSandbox:
    """Executes the runner command for real (local subprocess)."""

    def __init__(self) -> None:
        self.commands: list[str] = []

    def execute(self, command: str, *, timeout: int | None = None) -> _ExecResp:
        self.commands.append(command)
        argv = shlex.split(command)
        assert argv[:4] == ["python3", "-I", "-m", agent_tools.RUNNER_MODULE]
        proc = subprocess.run(
            [sys.executable, "-I", "-m", agent_tools.RUNNER_MODULE, *argv[4:]],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return _ExecResp(output=proc.stdout + proc.stderr, exit_code=proc.returncode)


def _install(monkeypatch: pytest.MonkeyPatch) -> _ShellSandbox:
    sandbox = _ShellSandbox()
    monkeypatch.setattr(agent_tools, "get_sandbox", lambda _config=None: sandbox)
    monkeypatch.setattr(agent_tools, "_workspace_path_from_config", lambda _c: "/workspace/eng1")
    return sandbox


def _decoded_request(command: str) -> dict:
    argv = shlex.split(command)
    return json.loads(base64.urlsafe_b64decode(argv[argv.index("--request-b64") + 1]))


def _tool(name: str):
    return next(t for t in agent_tools.AGENT_BROWSER_TOOLS if t.name == name)


async def test_capabilities_round_trip_through_runner(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(agent_tools.PROVIDER_ENV, raising=False)
    sandbox = _install(monkeypatch)
    out = await _tool("browser_capabilities").ainvoke({})
    assert out.startswith("[browser capabilities via chrome] OK")
    assert "navigate" in out
    assert "captcha_detect" in out and "captcha_inject" in out
    assert "solve_captcha" not in out
    argv = shlex.split(sandbox.commands[0])
    assert argv[argv.index("--workspace") + 1] == "/workspace/eng1"
    assert argv[argv.index("--provider") + 1] == "chrome"


async def test_admitted_openshell_browser_runs_at_sandbox_root(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import decepticon.backends.factory as factory

    monkeypatch.delenv(agent_tools.PROVIDER_ENV, raising=False)
    sandbox = _install(monkeypatch)
    monkeypatch.setattr(factory, "is_openshell_sandbox", lambda _candidate: True)
    out = await _tool("browser_capabilities").ainvoke({})
    assert out.startswith("[browser capabilities via chrome] OK")
    argv = shlex.split(sandbox.commands[0])
    assert argv[argv.index("--workspace") + 1] == "/workspace"


async def test_typed_args_become_contract_request(monkeypatch: pytest.MonkeyPatch) -> None:
    sandbox = _install(monkeypatch)
    monkeypatch.setenv(agent_tools.PROVIDER_ENV, "no-such-browser")
    out = await _tool("browser_fill_form").ainvoke(
        {"fields": [{"selector": "#u", "value": "alice"}], "submit_ref": "e3"}
    )
    assert "ERROR provider_unavailable" in out
    assert _decoded_request(sandbox.commands[0]) == {
        "action": "fill_form",
        "args": {"fields": [{"selector": "#u", "value": "alice"}], "submit_ref": "e3"},
    }


async def test_runner_without_json_is_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    class _Broken:
        def execute(self, command: str, *, timeout: int | None = None) -> _ExecResp:
            return _ExecResp(output="Traceback: boom", exit_code=1)

    monkeypatch.setattr(agent_tools, "get_sandbox", lambda _config=None: _Broken())
    monkeypatch.setattr(agent_tools, "_workspace_path_from_config", lambda _c: "/workspace/eng1")
    out = await _tool("browser_back").ainvoke({})
    assert "ERROR runner" in out and "boom" in out


def test_schemas_forbid_unknown_arguments() -> None:
    schema = _tool("browser_navigate").args_schema
    assert isinstance(schema, type)
    with pytest.raises(Exception):
        schema(url="https://a.example", headers={"x": "y"})


def test_names_registry_matches_tools() -> None:
    assert {t.name for t in agent_tools.AGENT_BROWSER_TOOLS} == AGENT_BROWSER_TOOL_NAMES


def test_provider_none_removes_tools(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(agent_tools.PROVIDER_ENV, "none")
    assert agent_tools.agent_browser_tools() == []
    monkeypatch.setenv(agent_tools.PROVIDER_ENV, "obscura")
    assert len(agent_tools.agent_browser_tools()) == len(AGENT_BROWSER_TOOL_NAMES)


def test_browser_output_is_quarantined() -> None:
    assert AGENT_BROWSER_TOOL_NAMES <= UNTRUSTED_TOOL_NAMES


class _Named:
    def __init__(self, name: str) -> None:
        self.name = name


def test_plugin_browser_tools_take_over_the_surface() -> None:
    base = {t.name: t for t in agent_tools.AGENT_BROWSER_TOOLS}
    base["bash"] = _Named("bash")
    kept = build._yield_browser_surface(base, [_Named("browser_navigate"), _Named("browser_hover")])
    assert set(kept) == {"bash"}
    untouched = build._yield_browser_surface(base, [_Named("mitre_lookup")])
    assert untouched is base


@pytest.mark.parametrize(
    "role_module",
    [
        "decepticon.agents.standard.recon",
        "decepticon.agents.standard.osint_operator",
        "decepticon.agents.standard.exploit",
        "decepticon.agents.plugins.verifier",
    ],
)
def test_browser_capable_roles_bind_the_tools(role_module: str) -> None:
    module = __import__(role_module, fromlist=["_STANDARD_TOOLS"])
    assert AGENT_BROWSER_TOOL_NAMES <= set(module._STANDARD_TOOLS)

class _SequenceSandbox:
    def __init__(self, responses: list[dict]) -> None:
        self.commands: list[str] = []
        self.responses = list(responses)

    def execute(self, command: str, *, timeout: int | None = None) -> _ExecResp:
        self.commands.append(command)
        if not self.responses:
            return _ExecResp(output="unexpected extra sandbox call", exit_code=1)
        return _ExecResp(output=json.dumps(self.responses.pop(0)), exit_code=0)


def _install_sequence(
    monkeypatch: pytest.MonkeyPatch, responses: list[dict]
) -> _SequenceSandbox:
    sandbox = _SequenceSandbox(responses)
    monkeypatch.setattr(agent_tools, "get_sandbox", lambda _config=None: sandbox)
    monkeypatch.setattr(agent_tools, "_workspace_path_from_config", lambda _c: "/workspace/eng1")
    return sandbox


async def test_solve_captcha_is_opt_in_and_disabled_without_2captcha_env(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sandbox = _install_sequence(monkeypatch, [])
    monkeypatch.delenv(agent_tools.PROVIDER_ENV, raising=False)
    for name in (
        agent_tools.twocaptcha.ENABLED_ENV,
        agent_tools.twocaptcha.API_KEY_ENV,
        agent_tools.twocaptcha.API_BASE_ENV,
        agent_tools.twocaptcha.TIMEOUT_ENV,
        agent_tools.twocaptcha.POLL_INTERVAL_ENV,
    ):
        monkeypatch.delenv(name, raising=False)
    out = await _tool("browser_solve_captcha").ainvoke({})
    assert out.startswith("[browser solve_captcha via chrome] ERROR captcha_disabled:")
    assert sandbox.commands == []


async def test_solve_captcha_detects_solves_and_injects_locally(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    detected = {
        "found": True,
        "page_url": "https://target.example/login",
        "captchas": [
            {
                "type": "recaptcha_v3",
                "sitekey": "sk-1",
                "page_url": "https://target.example/login",
                "action": "login",
                "callback": "onLogin",
            }
        ],
    }
    injected = {
        "injected": True,
        "fields": ["g-recaptcha-response"],
        "callbacks_called": ["onLogin"],
        "callback_errors": [],
    }
    sandbox = _install_sequence(
        monkeypatch,
        [
            {
                "action": "captcha_detect",
                "provider": "chrome",
                "ok": True,
                "text": json.dumps(detected),
            },
            {
                "action": "captcha_inject",
                "provider": "chrome",
                "ok": True,
                "text": json.dumps(injected),
            },
        ],
    )
    monkeypatch.setenv(agent_tools.twocaptcha.ENABLED_ENV, "1")
    monkeypatch.setenv(agent_tools.twocaptcha.API_KEY_ENV, "super-secret-key")
    solver_calls: list[tuple] = []

    async def fake_solve(
        config, captcha, *, action=None, min_score=None, timeout_s=None
    ) -> str:
        solver_calls.append((config, captcha, action, min_score, timeout_s))
        return "secret-token-123"

    monkeypatch.setattr(agent_tools.twocaptcha, "solve_captcha_task", fake_solve)
    out = await _tool("browser_solve_captcha").ainvoke(
        {"type": "recaptcha_v3", "min_score": 0.7, "timeout_s": 12}
    )
    assert out.startswith("[browser solve_captcha via chrome] OK")
    assert "\"solved\": true" in out
    assert "g-recaptcha-response" in out and "onLogin" in out
    assert "secret-token-123" not in out
    assert "super-secret-key" not in out
    assert len(solver_calls) == 1
    config, captcha, action, min_score, timeout_s = solver_calls[0]
    assert config.api_key == "super-secret-key"
    assert captcha["sitekey"] == "sk-1"
    assert action is None and min_score == 0.7 and timeout_s == 12

    requests = [_decoded_request(command) for command in sandbox.commands]
    assert requests == [
        {"action": "captcha_detect", "args": {"type": "recaptcha_v3"}},
        {
            "action": "captcha_inject",
            "args": {
                "type": "recaptcha_v3",
                "sitekey": "sk-1",
                "token": "secret-token-123",
            },
        },
    ]
    argv = shlex.split(sandbox.commands[0])
    assert argv[argv.index("--provider") + 1] == "chrome"


async def test_solve_captcha_reports_solver_failure_without_inject(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    detected = {
        "found": True,
        "page_url": "https://target.example/login",
        "captchas": [
            {
                "type": "hcaptcha",
                "sitekey": "sk-h",
                "page_url": "https://target.example/login",
            }
        ],
    }
    sandbox = _install_sequence(
        monkeypatch,
        [
            {
                "action": "captcha_detect",
                "provider": "chrome",
                "ok": True,
                "text": json.dumps(detected),
            }
        ],
    )
    monkeypatch.setenv(agent_tools.twocaptcha.ENABLED_ENV, "1")
    monkeypatch.setenv(agent_tools.twocaptcha.API_KEY_ENV, "super-secret-key")

    async def failing_solve(config, captcha, **kwargs) -> str:
        raise agent_tools.twocaptcha.CaptchaError("captcha_timeout", "timed out")

    monkeypatch.setattr(agent_tools.twocaptcha, "solve_captcha_task", failing_solve)
    out = await _tool("browser_solve_captcha").ainvoke({"sitekey": "sk-h"})
    assert out.startswith("[browser solve_captcha via chrome] ERROR captcha_timeout: timed out")
    assert len(sandbox.commands) == 1
    assert "super-secret-key" not in out


async def test_solve_captcha_reports_missing_detected_widget(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    detected = {"found": False, "page_url": "https://target.example/", "captchas": []}
    sandbox = _install_sequence(
        monkeypatch,
        [
            {
                "action": "captcha_detect",
                "provider": "chrome",
                "ok": True,
                "text": json.dumps(detected),
            }
        ],
    )
    monkeypatch.setenv(agent_tools.twocaptcha.ENABLED_ENV, "1")
    monkeypatch.setenv(agent_tools.twocaptcha.API_KEY_ENV, "super-secret-key")
    out = await _tool("browser_solve_captcha").ainvoke({})
    assert out.startswith("[browser solve_captcha via chrome] ERROR captcha_not_found:")
    assert len(sandbox.commands) == 1
