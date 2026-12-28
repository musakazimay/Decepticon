"""Optional 2Captcha Solver API client tests (no network, no real API key)."""

from __future__ import annotations

import json

import httpx
import pytest

from decepticon.tools.browser import twocaptcha

_CAPTCHA = {
    "type": "recaptcha_v3",
    "sitekey": "site-key-1",
    "page_url": "https://target.example/login",
    "action": "login",
}


def _config(**overrides) -> twocaptcha.TwoCaptchaConfig:
    values = {
        "api_key": "super-secret-key",
        "api_base": "https://api.2captcha.test",
        "timeout_s": 5.0,
        "poll_interval_s": 0.01,
    }
    values.update(overrides)
    return twocaptcha.TwoCaptchaConfig(**values)


def _clear_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (
        twocaptcha.ENABLED_ENV,
        twocaptcha.API_KEY_ENV,
        twocaptcha.API_BASE_ENV,
        twocaptcha.TIMEOUT_ENV,
        twocaptcha.POLL_INTERVAL_ENV,
    ):
        monkeypatch.delenv(name, raising=False)


def test_disabled_by_default_and_requires_explicit_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _clear_env(monkeypatch)
    with pytest.raises(twocaptcha.CaptchaError) as exc:
        twocaptcha.load_config()
    assert exc.value.code == "captcha_disabled"
    assert "DECEPTICON_2CAPTCHA_ENABLED" in exc.value.message

    monkeypatch.setenv(twocaptcha.ENABLED_ENV, "0")
    with pytest.raises(twocaptcha.CaptchaError) as exc:
        twocaptcha.load_config()
    assert exc.value.code == "captcha_disabled"

    monkeypatch.setenv(twocaptcha.ENABLED_ENV, "1")
    with pytest.raises(twocaptcha.CaptchaError) as exc:
        twocaptcha.load_config()
    assert exc.value.code == "captcha_config_error"
    assert twocaptcha.API_KEY_ENV in exc.value.message

    monkeypatch.setenv(twocaptcha.API_KEY_ENV, "secret-key")
    monkeypatch.setenv(twocaptcha.API_BASE_ENV, "https://api.example.test/")
    monkeypatch.setenv(twocaptcha.TIMEOUT_ENV, "45")
    monkeypatch.setenv(twocaptcha.POLL_INTERVAL_ENV, "0.5")
    config = twocaptcha.load_config()
    assert config.api_key == "secret-key"
    assert config.api_base == "https://api.example.test"
    assert config.timeout_s == 45.0
    assert config.poll_interval_s == 0.5
    assert "secret-key" not in repr(config)


@pytest.mark.parametrize(
    ("name", "value"),
    [
        (twocaptcha.TIMEOUT_ENV, "0"),
        (twocaptcha.TIMEOUT_ENV, "601"),
        (twocaptcha.TIMEOUT_ENV, "NaN"),
        (twocaptcha.TIMEOUT_ENV, "inf"),
        (twocaptcha.TIMEOUT_ENV, "soon"),
        (twocaptcha.POLL_INTERVAL_ENV, "0"),
        (twocaptcha.POLL_INTERVAL_ENV, "61"),
        (twocaptcha.POLL_INTERVAL_ENV, "NaN"),
    ],
)
def test_config_rejects_invalid_timing_values(
    monkeypatch: pytest.MonkeyPatch, name: str, value: str
) -> None:
    _clear_env(monkeypatch)
    monkeypatch.setenv(twocaptcha.ENABLED_ENV, "yes")
    monkeypatch.setenv(twocaptcha.API_KEY_ENV, "secret-key")
    monkeypatch.setenv(name, value)
    with pytest.raises(twocaptcha.CaptchaError) as exc:
        twocaptcha.load_config()
    assert exc.value.code == "captcha_config_error"


def test_config_rejects_non_http_api_base(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_env(monkeypatch)
    monkeypatch.setenv(twocaptcha.ENABLED_ENV, "true")
    monkeypatch.setenv(twocaptcha.API_KEY_ENV, "secret-key")
    monkeypatch.setenv(twocaptcha.API_BASE_ENV, "ftp://api.example.test")
    with pytest.raises(twocaptcha.CaptchaError) as exc:
        twocaptcha.load_config()
    assert exc.value.code == "captcha_config_error"


def test_build_task_for_supported_types() -> None:
    task = twocaptcha.build_task(
        {
            "type": "turnstile",
            "sitekey": "0x4AAA",
            "page_url": "https://target.example/cf",
            "cdata": "c-data",
            "pagedata": "page-data",
        },
        action="managed",
    )
    assert task == {
        "type": "TurnstileTaskProxyless",
        "websiteURL": "https://target.example/cf",
        "websiteKey": "0x4AAA",
        "action": "managed",
        "data": "c-data",
        "pagedata": "page-data",
    }

    assert twocaptcha.build_task(
        {
            "type": "recaptcha_v2",
            "sitekey": "sk-v2",
            "page_url": "https://target.example/login",
            "is_invisible": True,
        }
    ) == {
        "type": "RecaptchaV2TaskProxyless",
        "websiteURL": "https://target.example/login",
        "websiteKey": "sk-v2",
        "isInvisible": True,
    }

    assert twocaptcha.build_task(_CAPTCHA, min_score=0.7) == {
        "type": "RecaptchaV3TaskProxyless",
        "websiteURL": "https://target.example/login",
        "websiteKey": "site-key-1",
        "minScore": 0.7,
        "pageAction": "login",
    }
    assert twocaptcha.build_task(_CAPTCHA)["minScore"] == 0.9
    enterprise = twocaptcha.build_task(
        {**_CAPTCHA, "is_enterprise": True}, action="submit"
    )
    assert enterprise["pageAction"] == "submit"
    assert enterprise["isEnterprise"] is True

    assert twocaptcha.build_task(
        {
            "type": "hcaptcha",
            "sitekey": "sk-h",
            "page_url": "https://target.example/login",
        }
    ) == {
        "type": "HCaptchaTaskProxyless",
        "websiteURL": "https://target.example/login",
        "websiteKey": "sk-h",
    }


@pytest.mark.parametrize(
    ("captcha", "kwargs", "code"),
    [
        ({"type": "geetest", "sitekey": "k", "page_url": "https://a.test"}, {}, "captcha_unsupported_type"),
        ({"type": "turnstile", "sitekey": "", "page_url": "https://a.test"}, {}, "captcha_not_found"),
        ({"type": "turnstile", "sitekey": "k", "page_url": "file:///etc/passwd"}, {}, "captcha_not_found"),
        ({"type": "turnstile", "sitekey": "k" * 1025, "page_url": "https://a.test"}, {}, "captcha_not_found"),
        (_CAPTCHA, {"min_score": 0.5}, "invalid_request"),
        (_CAPTCHA, {"action": "x" * 257}, "invalid_request"),
        (_CAPTCHA, {"action": ""}, "invalid_request"),
        ({"type": "turnstile", "sitekey": "k", "page_url": "https://a.test", "cdata": "x" * 16_385}, {}, "invalid_request"),
        ([], {}, "invalid_request"),
    ],
)
def test_build_task_rejects_invalid_inputs(captcha, kwargs, code: str) -> None:
    with pytest.raises(twocaptcha.CaptchaError) as exc:
        twocaptcha.build_task(captcha, **kwargs)
    assert exc.value.code == code


async def test_solve_polls_until_ready_and_never_leaks_key() -> None:
    seen: list[dict] = []
    polls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal polls
        body = json.loads(request.content)
        seen.append(body)
        assert body["clientKey"] == "super-secret-key"
        if request.url.path == "/createTask":
            return httpx.Response(200, json={"errorId": 0, "taskId": 98765})
        assert request.url.path == "/getTaskResult"
        polls += 1
        if polls == 1:
            return httpx.Response(200, json={"errorId": 0, "status": "processing"})
        return httpx.Response(
            200,
            json={"errorId": 0, "status": "ready", "solution": {"token": "tok-123"}},
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        token = await twocaptcha.solve_captcha_task(
            _config(), _CAPTCHA, min_score=0.7, client=client
        )
    assert token == "tok-123"
    assert len(seen) == 3
    assert seen[0]["task"]["type"] == "RecaptchaV3TaskProxyless"
    assert seen[0]["task"]["pageAction"] == "login"
    assert seen[0]["task"]["minScore"] == 0.7
    assert seen[1]["taskId"] == 98765
    assert seen[2]["taskId"] == 98765


async def test_solve_accepts_g_recaptcha_response_solution() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/createTask":
            return httpx.Response(200, json={"errorId": 0, "taskId": "task-1"})
        return httpx.Response(
            200,
            json={
                "errorId": 0,
                "status": "ready",
                "solution": {"gRecaptchaResponse": "legacy-token"},
            },
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        token = await twocaptcha.solve_captcha_task(
            _config(), {"type": "recaptcha_v2", "sitekey": "k", "page_url": "https://a.test"}, client=client
        )
    assert token == "legacy-token"


async def test_service_errors_are_typed_and_redact_the_api_key() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200, json={"errorId": 1, "errorCode": "ERROR_KEY_DOES_NOT_EXIST"}
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(twocaptcha.CaptchaError) as exc:
            await twocaptcha.solve_captcha_task(_config(), _CAPTCHA, client=client)
    assert exc.value.code == "captcha_service_error"
    assert "ERROR_KEY_DOES_NOT_EXIST" in exc.value.message
    assert "super-secret-key" not in exc.value.message


@pytest.mark.parametrize(
    ("response", "code"),
    [
        (httpx.Response(500, text="upstream boom"), "captcha_service_error"),
        (httpx.Response(200, text="not-json"), "captcha_service_error"),
        (httpx.Response(200, json=[]), "captcha_service_error"),
        (httpx.Response(200, json={"taskId": 1}), "captcha_service_error"),
        (httpx.Response(200, json={"errorId": "abc"}), "captcha_service_error"),
    ],
)
async def test_malformed_or_failed_create_task_responses(
    response: httpx.Response, code: str
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return response

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(twocaptcha.CaptchaError) as exc:
            await twocaptcha.solve_captcha_task(_config(), _CAPTCHA, client=client)
    assert exc.value.code == code


async def test_transport_error_is_typed() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("offline", request=request)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(twocaptcha.CaptchaError) as exc:
            await twocaptcha.solve_captcha_task(_config(), _CAPTCHA, client=client)
    assert exc.value.code == "captcha_transport_error"
    assert "super-secret-key" not in exc.value.message


@pytest.mark.parametrize(
    "solution",
    [{}, {"token": ""}, {"token": "x" * 32_769}, []],
)
async def test_ready_without_valid_token_is_reported(solution) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/createTask":
            return httpx.Response(200, json={"errorId": 0, "taskId": 1})
        return httpx.Response(
            200, json={"errorId": 0, "status": "ready", "solution": solution}
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(twocaptcha.CaptchaError) as exc:
            await twocaptcha.solve_captcha_task(_config(), _CAPTCHA, client=client)
    assert exc.value.code == "captcha_service_error"


async def test_polling_timeout_is_reported() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/createTask":
            return httpx.Response(200, json={"errorId": 0, "taskId": 1})
        return httpx.Response(200, json={"errorId": 0, "status": "processing"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(twocaptcha.CaptchaError) as exc:
            await twocaptcha.solve_captcha_task(
                _config(timeout_s=0.02, poll_interval_s=0.005), _CAPTCHA, client=client
            )
    assert exc.value.code == "captcha_timeout"
    assert "RecaptchaV3TaskProxyless" in exc.value.message


@pytest.mark.parametrize("timeout_s", [0, -1, 601, float("nan"), float("inf")])
async def test_invalid_timeout_is_rejected_before_http(timeout_s: float) -> None:
    def handler(request: httpx.Request) -> httpx.Response:  # pragma: no cover
        raise AssertionError("must not call 2Captcha with invalid timeout")

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(twocaptcha.CaptchaError) as exc:
            await twocaptcha.solve_captcha_task(
                _config(), _CAPTCHA, timeout_s=timeout_s, client=client
            )
    assert exc.value.code == "invalid_request"


def test_short_timeout_override_is_clamped_to_safe_floor() -> None:
    assert twocaptcha._effective_timeout(60.0, 180.0) == 120.0
    assert twocaptcha._effective_timeout(30.0, 180.0) == 120.0
    assert twocaptcha._effective_timeout(240.0, 180.0) == 240.0
    assert twocaptcha._effective_timeout(None, 5.0) == 5.0
