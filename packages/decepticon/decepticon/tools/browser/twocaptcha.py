"""Optional 2Captcha Solver API client (management side).

The 2Captcha Solver API is an explicit, operator-enabled fallback: it receives
only captcha metadata (type, sitekey, page URL, optional action/data) and
returns a token. The token is injected into the engagement-local Chrome page
inside the sandbox by ``captcha_inject``; the target page itself is never
opened by a third party here. Remote browser APIs (including the 2Captcha
Browser API) are intentionally not implemented.

Configuration (read from the langgraph/Quantum service environment, never the
sandbox):

* ``DECEPTICON_2CAPTCHA_ENABLED`` — explicit opt-in (truthy ``1``/``true``/
  ``yes``/``on``); default off.
* ``DECEPTICON_2CAPTCHA_API_KEY`` — 2Captcha API key (never logged).
* ``DECEPTICON_2CAPTCHA_API_BASE`` — optional Solver API base URL
  (default ``https://api.2captcha.com``).
* ``DECEPTICON_2CAPTCHA_TIMEOUT_S`` — default overall poll timeout (180 s).
* ``DECEPTICON_2CAPTCHA_POLL_INTERVAL_S`` — poll interval (5 s).
"""

from __future__ import annotations

import asyncio
import math
import os
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

import httpx
from decepticon_sandbox.browser.contract import CAPTCHA_TYPES

ENABLED_ENV = "DECEPTICON_2CAPTCHA_ENABLED"
API_KEY_ENV = "DECEPTICON_2CAPTCHA_API_KEY"
API_BASE_ENV = "DECEPTICON_2CAPTCHA_API_BASE"
TIMEOUT_ENV = "DECEPTICON_2CAPTCHA_TIMEOUT_S"
POLL_INTERVAL_ENV = "DECEPTICON_2CAPTCHA_POLL_INTERVAL_S"

DEFAULT_API_BASE = "https://api.2captcha.com"
DEFAULT_TIMEOUT_S = 180.0
DEFAULT_POLL_INTERVAL_S = 5.0
MIN_TIMEOUT_OVERRIDE_S = 120.0
MAX_TIMEOUT_S = 600.0
ALLOWED_MIN_SCORES = (0.3, 0.7, 0.9)
TRUTHY = frozenset({"1", "true", "yes", "on"})


class CaptchaError(RuntimeError):
    """Typed failure safe to show to the agent (never contains the API key)."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class TwoCaptchaConfig:
    api_key: str = field(repr=False)
    api_base: str = DEFAULT_API_BASE
    timeout_s: float = DEFAULT_TIMEOUT_S
    poll_interval_s: float = DEFAULT_POLL_INTERVAL_S


def env_enabled() -> bool:
    return (os.environ.get(ENABLED_ENV) or "").strip().lower() in TRUTHY


def _positive_float(name: str, default: float, *, maximum: float | None = None) -> float:
    raw = (os.environ.get(name) or "").strip()
    if not raw:
        return default
    try:
        value = float(raw)
    except ValueError as exc:
        raise CaptchaError("captcha_config_error", f"{name} must be a number") from exc
    if not math.isfinite(value) or value <= 0 or (maximum is not None and value > maximum):
        limit = f" and <= {maximum:g}" if maximum is not None else ""
        raise CaptchaError("captcha_config_error", f"{name} must be > 0{limit}")
    return value


def load_config() -> TwoCaptchaConfig:
    """Return the operator-enabled config or raise a typed :class:`CaptchaError`."""
    if not env_enabled():
        raise CaptchaError(
            "captcha_disabled",
            "optional 2Captcha solving is disabled by default; operator must set "
            f"{ENABLED_ENV}=1 and {API_KEY_ENV} on the langgraph/Quantum service",
        )
    api_key = (os.environ.get(API_KEY_ENV) or "").strip()
    if not api_key:
        raise CaptchaError(
            "captcha_config_error",
            f"{API_KEY_ENV} is required when {ENABLED_ENV} is enabled",
        )
    api_base = (os.environ.get(API_BASE_ENV) or DEFAULT_API_BASE).strip().rstrip("/")
    parsed = urlparse(api_base)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise CaptchaError(
            "captcha_config_error",
            f"{API_BASE_ENV} must be an absolute http(s) URL",
        )
    return TwoCaptchaConfig(
        api_key=api_key,
        api_base=api_base,
        timeout_s=_positive_float(TIMEOUT_ENV, DEFAULT_TIMEOUT_S, maximum=MAX_TIMEOUT_S),
        poll_interval_s=_positive_float(POLL_INTERVAL_ENV, DEFAULT_POLL_INTERVAL_S, maximum=60.0),
    )


def _allowed_min_score(value: float | None) -> float:
    if value is None:
        return 0.9
    try:
        numeric = float(value)
    except (TypeError, ValueError) as exc:
        raise CaptchaError(
            "invalid_request",
            "2Captcha reCAPTCHA v3 min_score must be one of 0.3, 0.7, or 0.9",
        ) from exc
    if math.isfinite(numeric):
        for allowed in ALLOWED_MIN_SCORES:
            if abs(numeric - allowed) < 1e-9:
                return allowed
    raise CaptchaError(
        "invalid_request",
        "2Captcha reCAPTCHA v3 min_score must be one of 0.3, 0.7, or 0.9",
    )


def build_task(
    captcha: dict[str, Any],
    *,
    action: str | None = None,
    min_score: float | None = None,
) -> dict[str, Any]:
    """Translate detected captcha metadata into a 2Captcha ``createTask`` task."""
    if not isinstance(captcha, dict):
        raise CaptchaError("invalid_request", "captcha metadata must be an object")
    kind = captcha.get("type")
    if kind not in CAPTCHA_TYPES:
        raise CaptchaError("captcha_unsupported_type", f"unsupported captcha type: {kind!r}")
    sitekey = captcha.get("sitekey")
    if not isinstance(sitekey, str) or not sitekey or len(sitekey) > 1024:
        raise CaptchaError("captcha_not_found", "detected captcha has no sitekey")
    page_url = captcha.get("page_url")
    if (
        not isinstance(page_url, str)
        or len(page_url) > 8192
        or not page_url.lower().startswith(("http://", "https://"))
    ):
        raise CaptchaError("captcha_not_found", "detected captcha has no http(s) page URL")

    detected_action = (
        captcha.get("action")
        if isinstance(captcha.get("action"), str)
        and 0 < len(captcha.get("action", "")) <= 256
        else None
    )
    if action is not None and (not isinstance(action, str) or not action or len(action) > 256):
        raise CaptchaError("invalid_request", "captcha action must be a non-empty bounded string")
    effective_action = action if isinstance(action, str) and action else detected_action

    if kind == "turnstile":
        task: dict[str, Any] = {
            "type": "TurnstileTaskProxyless",
            "websiteURL": page_url,
            "websiteKey": sitekey,
        }
        if effective_action:
            task["action"] = effective_action
        for source, target in (("cdata", "data"), ("pagedata", "pagedata")):
            value = captcha.get(source)
            if isinstance(value, str) and value:
                if len(value) > 16_384:
                    raise CaptchaError("invalid_request", f"captcha {source} is too long")
                task[target] = value
        return task

    if kind == "recaptcha_v2":
        task = {
            "type": "RecaptchaV2TaskProxyless",
            "websiteURL": page_url,
            "websiteKey": sitekey,
        }
        if captcha.get("is_invisible"):
            task["isInvisible"] = True
        return task

    if kind == "recaptcha_v3":
        task = {
            "type": "RecaptchaV3TaskProxyless",
            "websiteURL": page_url,
            "websiteKey": sitekey,
            "minScore": _allowed_min_score(min_score),
        }
        if effective_action:
            task["pageAction"] = effective_action
        if captcha.get("is_enterprise"):
            task["isEnterprise"] = True
        return task

    task = {
        "type": "HCaptchaTaskProxyless",
        "websiteURL": page_url,
        "websiteKey": sitekey,
    }
    return task


def _service_error(payload: dict[str, Any], method: str) -> CaptchaError | None:
    if "errorId" not in payload:
        return CaptchaError(
            "captcha_service_error", f"2Captcha {method} returned a malformed errorId"
        )
    raw_error_id = payload.get("errorId")
    if isinstance(raw_error_id, bool) or not isinstance(raw_error_id, (int, str)):
        return CaptchaError(
            "captcha_service_error", f"2Captcha {method} returned a malformed errorId"
        )
    try:
        error_id = int(raw_error_id)
    except (TypeError, ValueError):
        return CaptchaError(
            "captcha_service_error", f"2Captcha {method} returned a malformed errorId"
        )
    if error_id == 0:
        return None
    code = payload.get("errorCode") or payload.get("error_code") or "UNKNOWN"
    code = str(code)[:120]
    return CaptchaError("captcha_service_error", f"2Captcha {method} error {code}")


def _extract_token(payload: dict[str, Any]) -> str | None:
    solution = payload.get("solution")
    if not isinstance(solution, dict):
        return None
    for name in ("token", "gRecaptchaResponse"):
        value = solution.get(name)
        if isinstance(value, str) and value:
            if len(value) > 32_768:
                raise CaptchaError("captcha_service_error", "2Captcha returned an oversized token")
            return value
    return None


async def _post_json(
    client: httpx.AsyncClient,
    url: str,
    payload: dict[str, Any],
    method: str,
) -> dict[str, Any]:
    try:
        response = await client.post(url, json=payload)
    except httpx.HTTPError as exc:
        raise CaptchaError(
            "captcha_transport_error",
            f"2Captcha {method} request failed: {type(exc).__name__}",
        ) from exc
    if response.status_code != 200:
        raise CaptchaError(
            "captcha_service_error",
            f"2Captcha {method} returned HTTP {response.status_code}",
        )
    try:
        data = response.json()
    except ValueError as exc:
        raise CaptchaError(
            "captcha_service_error",
            f"2Captcha {method} returned invalid JSON",
        ) from exc
    if not isinstance(data, dict):
        raise CaptchaError(
            "captcha_service_error",
            f"2Captcha {method} returned a non-object JSON response",
        )
    return data


def _effective_timeout(timeout_s: float | None, default: float) -> float:
    if timeout_s is None:
        effective = default
    else:
        try:
            effective = float(timeout_s)
        except (TypeError, ValueError) as exc:
            raise CaptchaError("invalid_request", "timeout_s must be a positive number") from exc
    if (
        not math.isfinite(effective)
        or effective <= 0
        or effective > MAX_TIMEOUT_S
    ):
        raise CaptchaError(
            "invalid_request",
            f"timeout_s must be > 0 and <= {MAX_TIMEOUT_S:g}",
        )
    # reCAPTCHA/Turnstile solving commonly needs a minute or more. An explicit
    # short override (for example 60 s) would abort a solve that is still about
    # to succeed, so clamp caller overrides to a safe floor while leaving an
    # operator-configured default untouched.
    if timeout_s is not None:
        effective = max(effective, MIN_TIMEOUT_OVERRIDE_S)
    return effective


async def solve_captcha_task(
    config: TwoCaptchaConfig,
    captcha: dict[str, Any],
    *,
    action: str | None = None,
    min_score: float | None = None,
    timeout_s: float | None = None,
    client: httpx.AsyncClient | None = None,
) -> str:
    """Solve one captcha through 2Captcha's Solver API and return its token."""
    task = build_task(captcha, action=action, min_score=min_score)
    effective_timeout = _effective_timeout(timeout_s, config.timeout_s)

    owned = client is None
    if client is None:
        client = httpx.AsyncClient(
            timeout=httpx.Timeout(connect=10.0, read=30.0, write=30.0, pool=10.0)
        )
    try:
        base = config.api_base.rstrip("/")
        created = await _post_json(
            client,
            f"{base}/createTask",
            {"clientKey": config.api_key, "task": task},
            "createTask",
        )
        error = _service_error(created, "createTask")
        if error is not None:
            raise error
        task_id = created.get("taskId")
        if not isinstance(task_id, (int, str)) or isinstance(task_id, bool) or not str(task_id):
            raise CaptchaError("captcha_service_error", "2Captcha createTask returned no taskId")

        deadline = time.monotonic() + effective_timeout
        while True:
            result = await _post_json(
                client,
                f"{base}/getTaskResult",
                {"clientKey": config.api_key, "taskId": task_id},
                "getTaskResult",
            )
            error = _service_error(result, "getTaskResult")
            if error is not None:
                raise error
            status = result.get("status")
            if status == "ready":
                token = _extract_token(result)
                if token is None:
                    raise CaptchaError(
                        "captcha_service_error",
                        "2Captcha returned ready without a token",
                    )
                return token
            if status != "processing":
                raise CaptchaError(
                    "captcha_service_error",
                    f"2Captcha returned unexpected status {status!r}",
                )
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise CaptchaError(
                    "captcha_timeout",
                    f"2Captcha did not solve the {task['type']} within {effective_timeout:g}s",
                )
            await asyncio.sleep(min(config.poll_interval_s, remaining))
    finally:
        if owned:
            await client.aclose()
