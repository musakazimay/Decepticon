//! Optional 2Captcha Solver API client (management side).
//!
//! The Solver API is an explicit, operator-enabled fallback. Only captcha
//! metadata (type, sitekey, page URL and optional action/data) leaves the
//! management service; the returned token is injected into the
//! engagement-local browser inside the sandbox by ``captcha_inject``. Remote
//! browser APIs (including the 2Captcha Browser API) are never used here.

use std::time::{Duration, Instant};

use serde_json::{Map, Value, json};
use url::Url;

pub(crate) const ENABLED_ENV: &str = "DECEPTICON_2CAPTCHA_ENABLED";
pub(crate) const API_KEY_ENV: &str = "DECEPTICON_2CAPTCHA_API_KEY";
pub(crate) const API_BASE_ENV: &str = "DECEPTICON_2CAPTCHA_API_BASE";
pub(crate) const TIMEOUT_ENV: &str = "DECEPTICON_2CAPTCHA_TIMEOUT_S";
pub(crate) const POLL_INTERVAL_ENV: &str = "DECEPTICON_2CAPTCHA_POLL_INTERVAL_S";

const DEFAULT_API_BASE: &str = "https://api.2captcha.com";
const DEFAULT_TIMEOUT_S: f64 = 180.0;
const MIN_TIMEOUT_OVERRIDE_S: f64 = 120.0;
const DEFAULT_POLL_INTERVAL_S: f64 = 5.0;
const MAX_TIMEOUT_S: f64 = 600.0;
const MAX_POLL_INTERVAL_S: f64 = 60.0;
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
const MAX_TOKEN_CHARS: usize = 32_768;
const MAX_SITEKEY_CHARS: usize = 1024;
const MAX_URL_CHARS: usize = 8192;
const MAX_ACTION_CHARS: usize = 256;
const MAX_EXTRA_CHARS: usize = 16_384;
const ALLOWED_MIN_SCORES: [f64; 3] = [0.3, 0.7, 0.9];

pub(crate) const CAPTCHA_TYPES: [&str; 4] =
    ["turnstile", "recaptcha_v2", "recaptcha_v3", "hcaptcha"];

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct CaptchaError {
    pub(crate) code: &'static str,
    pub(crate) message: String,
}

impl CaptchaError {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

pub(crate) struct TwoCaptchaConfig {
    pub(crate) api_key: String,
    pub(crate) api_base: String,
    pub(crate) timeout_s: f64,
    pub(crate) poll_interval_s: f64,
}

impl std::fmt::Debug for TwoCaptchaConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TwoCaptchaConfig")
            .field("api_key", &"<redacted>")
            .field("api_base", &self.api_base)
            .field("timeout_s", &self.timeout_s)
            .field("poll_interval_s", &self.poll_interval_s)
            .finish()
    }
}

pub(crate) fn is_captcha_type(value: &str) -> bool {
    CAPTCHA_TYPES.contains(&value)
}

fn enabled(value: Option<&str>) -> bool {
    value
        .map(str::trim)
        .map(str::to_ascii_lowercase)
        .is_some_and(|value| matches!(value.as_str(), "1" | "true" | "yes" | "on"))
}

fn positive_float(
    name: &str,
    value: Option<&str>,
    default: f64,
    maximum: f64,
) -> Result<f64, CaptchaError> {
    let Some(raw) = value.map(str::trim).filter(|raw| !raw.is_empty()) else {
        return Ok(default);
    };
    let parsed = raw.parse::<f64>().map_err(|_| {
        CaptchaError::new("captcha_config_error", format!("{name} must be a number"))
    })?;
    if !parsed.is_finite() || parsed <= 0.0 || parsed > maximum {
        return Err(CaptchaError::new(
            "captcha_config_error",
            format!("{name} must be > 0 and <= {maximum}"),
        ));
    }
    Ok(parsed)
}

pub(crate) fn parse_config(
    enabled_value: Option<&str>,
    api_key: Option<&str>,
    api_base: Option<&str>,
    timeout_s: Option<&str>,
    poll_interval_s: Option<&str>,
) -> Result<TwoCaptchaConfig, CaptchaError> {
    if !enabled(enabled_value) {
        return Err(CaptchaError::new(
            "captcha_disabled",
            "optional 2Captcha solving is disabled by default; operator must set \
             DECEPTICON_2CAPTCHA_ENABLED=1 and DECEPTICON_2CAPTCHA_API_KEY on the \
             langgraph/Quantum service",
        ));
    }
    let api_key = api_key
        .map(str::trim)
        .filter(|key| !key.is_empty())
        .ok_or_else(|| {
            CaptchaError::new(
                "captcha_config_error",
                format!("{API_KEY_ENV} is required when {ENABLED_ENV} is enabled"),
            )
        })?;
    let raw_base = api_base
        .map(str::trim)
        .filter(|base| !base.is_empty())
        .unwrap_or(DEFAULT_API_BASE);
    let api_base = raw_base.trim_end_matches('/').to_owned();
    let parsed = Url::parse(&api_base).map_err(|_| {
        CaptchaError::new(
            "captcha_config_error",
            format!("{API_BASE_ENV} must be an absolute http(s) URL"),
        )
    })?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
        return Err(CaptchaError::new(
            "captcha_config_error",
            format!("{API_BASE_ENV} must be an absolute http(s) URL"),
        ));
    }
    Ok(TwoCaptchaConfig {
        api_key: api_key.to_owned(),
        api_base,
        timeout_s: positive_float(TIMEOUT_ENV, timeout_s, DEFAULT_TIMEOUT_S, MAX_TIMEOUT_S)?,
        poll_interval_s: positive_float(
            POLL_INTERVAL_ENV,
            poll_interval_s,
            DEFAULT_POLL_INTERVAL_S,
            MAX_POLL_INTERVAL_S,
        )?,
    })
}

pub(crate) fn load_config() -> Result<TwoCaptchaConfig, CaptchaError> {
    let values = [
        ENABLED_ENV,
        API_KEY_ENV,
        API_BASE_ENV,
        TIMEOUT_ENV,
        POLL_INTERVAL_ENV,
    ]
    .map(|name| std::env::var(name).ok());
    parse_config(
        values[0].as_deref(),
        values[1].as_deref(),
        values[2].as_deref(),
        values[3].as_deref(),
        values[4].as_deref(),
    )
}

fn allowed_min_score(value: Option<f64>) -> Result<f64, CaptchaError> {
    let Some(value) = value else {
        return Ok(0.9);
    };
    if !value.is_finite()
        || !ALLOWED_MIN_SCORES
            .iter()
            .any(|allowed| (value - allowed).abs() < 1e-9)
    {
        return Err(CaptchaError::new(
            "invalid_request",
            "2Captcha reCAPTCHA v3 min_score must be one of 0.3, 0.7, or 0.9",
        ));
    }
    Ok(value)
}

pub(crate) fn build_task(
    captcha: &Value,
    action: Option<&str>,
    min_score: Option<f64>,
) -> Result<Value, CaptchaError> {
    let object = captcha.as_object().ok_or_else(|| {
        CaptchaError::new("invalid_request", "captcha metadata must be an object")
    })?;
    let kind = object
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if !is_captcha_type(kind) {
        return Err(CaptchaError::new(
            "captcha_unsupported_type",
            format!("unsupported captcha type: {kind:?}"),
        ));
    }
    let sitekey = match object.get("sitekey") {
        Some(Value::String(value))
            if !value.is_empty() && value.chars().count() <= MAX_SITEKEY_CHARS =>
        {
            value.clone()
        }
        _ => {
            return Err(CaptchaError::new(
                "captcha_not_found",
                "detected captcha has no sitekey",
            ));
        }
    };
    let page_url = match object.get("page_url") {
        Some(Value::String(value))
            if !value.is_empty()
                && value.chars().count() <= MAX_URL_CHARS
                && (value.to_ascii_lowercase().starts_with("http://")
                    || value.to_ascii_lowercase().starts_with("https://")) =>
        {
            value.clone()
        }
        _ => {
            return Err(CaptchaError::new(
                "captcha_not_found",
                "detected captcha has no http(s) page URL",
            ));
        }
    };
    let detected_action = match object.get("action") {
        Some(Value::String(value))
            if !value.is_empty() && value.chars().count() <= MAX_ACTION_CHARS =>
        {
            Some(value.clone())
        }
        _ => None,
    };
    let requested_action = match action {
        Some(value) if value.is_empty() || value.chars().count() > MAX_ACTION_CHARS => {
            return Err(CaptchaError::new(
                "invalid_request",
                "captcha action must be a non-empty bounded string",
            ));
        }
        Some(value) => Some(value.to_owned()),
        None => None,
    };
    let effective_action = requested_action.or(detected_action);

    let mut task = Map::new();
    match kind {
        "turnstile" => {
            task.insert("type".into(), json!("TurnstileTaskProxyless"));
            task.insert("websiteURL".into(), json!(page_url));
            task.insert("websiteKey".into(), json!(sitekey));
            if let Some(action) = effective_action {
                task.insert("action".into(), json!(action));
            }
            for (source, target) in [("cdata", "data"), ("pagedata", "pagedata")] {
                if let Some(Value::String(value)) = object.get(source)
                    && !value.is_empty()
                {
                    if value.chars().count() > MAX_EXTRA_CHARS {
                        return Err(CaptchaError::new(
                            "invalid_request",
                            format!("captcha {source} is too long"),
                        ));
                    }
                    task.insert(target.into(), json!(value));
                }
            }
        }
        "recaptcha_v2" => {
            task.insert("type".into(), json!("RecaptchaV2TaskProxyless"));
            task.insert("websiteURL".into(), json!(page_url));
            task.insert("websiteKey".into(), json!(sitekey));
            if object
                .get("is_invisible")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                task.insert("isInvisible".into(), json!(true));
            }
        }
        "recaptcha_v3" => {
            task.insert("type".into(), json!("RecaptchaV3TaskProxyless"));
            task.insert("websiteURL".into(), json!(page_url));
            task.insert("websiteKey".into(), json!(sitekey));
            task.insert("minScore".into(), json!(allowed_min_score(min_score)?));
            if let Some(action) = effective_action {
                task.insert("pageAction".into(), json!(action));
            }
            if object
                .get("is_enterprise")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                task.insert("isEnterprise".into(), json!(true));
            }
        }
        _ => {
            task.insert("type".into(), json!("HCaptchaTaskProxyless"));
            task.insert("websiteURL".into(), json!(page_url));
            task.insert("websiteKey".into(), json!(sitekey));
        }
    }
    Ok(Value::Object(task))
}

fn service_error(payload: &Value, method: &str) -> Result<(), CaptchaError> {
    let Some(raw) = payload.get("errorId") else {
        return Err(CaptchaError::new(
            "captcha_service_error",
            format!("2Captcha {method} returned a malformed errorId"),
        ));
    };
    let error_id = match raw {
        Value::Number(number) => number.as_i64(),
        Value::String(text) => text.parse::<i64>().ok(),
        _ => None,
    }
    .ok_or_else(|| {
        CaptchaError::new(
            "captcha_service_error",
            format!("2Captcha {method} returned a malformed errorId"),
        )
    })?;
    if error_id == 0 {
        return Ok(());
    }
    let code = payload
        .get("errorCode")
        .or_else(|| payload.get("error_code"))
        .and_then(Value::as_str)
        .unwrap_or("UNKNOWN");
    let code: String = code.chars().take(120).collect();
    Err(CaptchaError::new(
        "captcha_service_error",
        format!("2Captcha {method} error {code}"),
    ))
}

fn extract_token(payload: &Value) -> Result<Option<String>, CaptchaError> {
    let Some(solution) = payload.get("solution") else {
        return Ok(None);
    };
    let Some(solution) = solution.as_object() else {
        return Ok(None);
    };
    for name in ["token", "gRecaptchaResponse"] {
        let Some(value) = solution.get(name).and_then(Value::as_str) else {
            continue;
        };
        if value.is_empty() {
            continue;
        }
        if value.chars().count() > MAX_TOKEN_CHARS {
            return Err(CaptchaError::new(
                "captcha_service_error",
                "2Captcha returned an oversized token",
            ));
        }
        return Ok(Some(value.to_owned()));
    }
    Ok(None)
}

fn transport_message(error: &reqwest::Error) -> &'static str {
    if error.is_timeout() {
        "timed out"
    } else if error.is_connect() {
        "could not connect"
    } else if error.is_decode() {
        "invalid response"
    } else {
        "request failed"
    }
}

async fn post_json(
    client: &reqwest::Client,
    url: &str,
    payload: &Value,
    method: &str,
) -> Result<Value, CaptchaError> {
    let response = client
        .post(url)
        .json(payload)
        .send()
        .await
        .map_err(|error| {
            CaptchaError::new(
                "captcha_transport_error",
                format!(
                    "2Captcha {method} request failed: {}",
                    transport_message(&error)
                ),
            )
        })?;
    let status = response.status();
    if status != reqwest::StatusCode::OK {
        return Err(CaptchaError::new(
            "captcha_service_error",
            format!("2Captcha {method} returned HTTP {}", status.as_u16()),
        ));
    }
    let bytes = response.bytes().await.map_err(|error| {
        CaptchaError::new(
            "captcha_transport_error",
            format!(
                "2Captcha {method} response failed: {}",
                transport_message(&error)
            ),
        )
    })?;
    if bytes.len() > MAX_RESPONSE_BYTES {
        return Err(CaptchaError::new(
            "captcha_service_error",
            format!("2Captcha {method} returned an oversized response"),
        ));
    }
    let data: Value = serde_json::from_slice(&bytes).map_err(|_| {
        CaptchaError::new(
            "captcha_service_error",
            format!("2Captcha {method} returned invalid JSON"),
        )
    })?;
    if !data.is_object() {
        return Err(CaptchaError::new(
            "captcha_service_error",
            format!("2Captcha {method} returned a non-object JSON response"),
        ));
    }
    Ok(data)
}

fn effective_timeout(config_timeout: f64, timeout_s: Option<f64>) -> Result<f64, CaptchaError> {
    let effective = timeout_s.unwrap_or(config_timeout);
    if !effective.is_finite() || effective <= 0.0 || effective > MAX_TIMEOUT_S {
        return Err(CaptchaError::new(
            "invalid_request",
            format!("timeout_s must be > 0 and <= {MAX_TIMEOUT_S}"),
        ));
    }
    // Solving commonly needs a minute or more; keep a safe floor for caller
    // overrides while preserving an operator-configured short default.
    Ok(if timeout_s.is_some() {
        effective.max(MIN_TIMEOUT_OVERRIDE_S)
    } else {
        effective
    })
}

pub(crate) async fn solve_task(
    config: &TwoCaptchaConfig,
    captcha: &Value,
    action: Option<&str>,
    min_score: Option<f64>,
    timeout_s: Option<f64>,
) -> Result<String, CaptchaError> {
    let task = build_task(captcha, action, min_score)?;
    let effective_timeout = effective_timeout(config.timeout_s, timeout_s)?;
    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|_| {
            CaptchaError::new(
                "captcha_transport_error",
                "2Captcha HTTP client could not be initialized",
            )
        })?;
    let base = config.api_base.trim_end_matches('/');
    let created = post_json(
        &client,
        &format!("{base}/createTask"),
        &json!({"clientKey": config.api_key, "task": task}),
        "createTask",
    )
    .await?;
    service_error(&created, "createTask")?;
    let task_id = match created.get("taskId") {
        Some(Value::Number(number)) if number.is_i64() || number.is_u64() => {
            Value::Number(number.clone())
        }
        Some(Value::String(text)) if !text.is_empty() => Value::String(text.clone()),
        _ => {
            return Err(CaptchaError::new(
                "captcha_service_error",
                "2Captcha createTask returned no taskId",
            ));
        }
    };

    let deadline = Instant::now() + Duration::from_secs_f64(effective_timeout);
    loop {
        let result = post_json(
            &client,
            &format!("{base}/getTaskResult"),
            &json!({"clientKey": config.api_key, "taskId": task_id}),
            "getTaskResult",
        )
        .await?;
        service_error(&result, "getTaskResult")?;
        match result.get("status").and_then(Value::as_str) {
            Some("ready") => {
                return extract_token(&result)?.ok_or_else(|| {
                    CaptchaError::new(
                        "captcha_service_error",
                        "2Captcha returned ready without a token",
                    )
                });
            }
            Some("processing") => {}
            other => {
                return Err(CaptchaError::new(
                    "captcha_service_error",
                    format!("2Captcha returned unexpected status {other:?}"),
                ));
            }
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(CaptchaError::new(
                "captcha_timeout",
                format!(
                    "2Captcha did not solve the {} within {effective_timeout}s",
                    task.get("type")
                        .and_then(Value::as_str)
                        .unwrap_or("captcha")
                ),
            ));
        }
        let remaining = deadline.saturating_duration_since(now).as_secs_f64();
        tokio::time::sleep(Duration::from_secs_f64(
            config.poll_interval_s.min(remaining),
        ))
        .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    use axum::{Json, Router, extract::State, routing::post};

    fn captcha(kind: &str) -> Value {
        json!({
            "type": kind,
            "sitekey": "site-key-1",
            "page_url": "https://target.example/login",
        })
    }

    #[test]
    fn disabled_by_default_and_requires_explicit_key() {
        let disabled = parse_config(None, Some("secret"), None, None, None).unwrap_err();
        assert_eq!(disabled.code, "captcha_disabled");
        let disabled = parse_config(Some("0"), Some("secret"), None, None, None).unwrap_err();
        assert_eq!(disabled.code, "captcha_disabled");
        let missing = parse_config(Some("1"), None, None, None, None).unwrap_err();
        assert_eq!(missing.code, "captcha_config_error");
        assert!(!missing.message.contains("secret"));
    }

    #[test]
    fn parses_enabled_configuration_and_bounds_numbers() {
        let config = parse_config(
            Some(" yes "),
            Some("secret-key"),
            Some("https://api.example.test/"),
            Some("30"),
            Some("0.5"),
        )
        .unwrap();
        assert_eq!(config.api_key, "secret-key");
        assert_eq!(config.api_base, "https://api.example.test");
        assert_eq!(config.timeout_s, 30.0);
        assert_eq!(config.poll_interval_s, 0.5);
        assert!(!format!("{config:?}").contains("secret-key"));
        for (timeout, poll) in [
            (Some("0"), None),
            (Some("601"), None),
            (Some("NaN"), None),
            (None, Some("0")),
            (None, Some("61")),
            (None, Some("inf")),
        ] {
            assert_eq!(
                parse_config(Some("1"), Some("k"), None, timeout, poll)
                    .err()
                    .unwrap()
                    .code,
                "captcha_config_error"
            );
        }
        assert_eq!(
            parse_config(Some("1"), Some("k"), Some("ftp://api"), None, None)
                .err()
                .unwrap()
                .code,
            "captcha_config_error"
        );
    }

    #[test]
    fn builds_each_task_type_with_documented_fields() {
        let turnstile = build_task(
            &json!({
                "type": "turnstile",
                "sitekey": "0x4AAA",
                "page_url": "https://target.example/cf",
                "cdata": "c-data",
                "pagedata": "page-data",
            }),
            Some("managed"),
            None,
        )
        .unwrap();
        assert_eq!(
            turnstile,
            json!({
                "type": "TurnstileTaskProxyless",
                "websiteURL": "https://target.example/cf",
                "websiteKey": "0x4AAA",
                "action": "managed",
                "data": "c-data",
                "pagedata": "page-data",
            })
        );

        let mut v2 = captcha("recaptcha_v2");
        v2["is_invisible"] = json!(true);
        assert_eq!(
            build_task(&v2, None, None).unwrap(),
            json!({
                "type": "RecaptchaV2TaskProxyless",
                "websiteURL": "https://target.example/login",
                "websiteKey": "site-key-1",
                "isInvisible": true,
            })
        );

        let mut v3 = captcha("recaptcha_v3");
        v3["action"] = json!("login");
        v3["is_enterprise"] = json!(true);
        assert_eq!(
            build_task(&v3, None, Some(0.7)).unwrap(),
            json!({
                "type": "RecaptchaV3TaskProxyless",
                "websiteURL": "https://target.example/login",
                "websiteKey": "site-key-1",
                "minScore": 0.7,
                "pageAction": "login",
                "isEnterprise": true,
            })
        );
        assert_eq!(
            build_task(&captcha("recaptcha_v3"), None, None).unwrap()["minScore"],
            json!(0.9)
        );
        assert_eq!(
            build_task(&captcha("hcaptcha"), None, None).unwrap(),
            json!({
                "type": "HCaptchaTaskProxyless",
                "websiteURL": "https://target.example/login",
                "websiteKey": "site-key-1",
            })
        );
    }

    #[test]
    fn rejects_malformed_captcha_metadata_and_inputs() {
        assert_eq!(
            build_task(&captcha("geetest"), None, None)
                .err()
                .unwrap()
                .code,
            "captcha_unsupported_type"
        );
        let mut missing = captcha("turnstile");
        missing["sitekey"] = json!("");
        assert_eq!(
            build_task(&missing, None, None).err().unwrap().code,
            "captcha_not_found"
        );
        let mut bad_url = captcha("turnstile");
        bad_url["page_url"] = json!("file:///etc/passwd");
        assert_eq!(
            build_task(&bad_url, None, None).err().unwrap().code,
            "captcha_not_found"
        );
        assert_eq!(
            build_task(&captcha("recaptcha_v3"), None, Some(0.5))
                .err()
                .unwrap()
                .code,
            "invalid_request"
        );
        assert_eq!(
            build_task(&json!([]), None, None).err().unwrap().code,
            "invalid_request"
        );
    }

    #[derive(Clone)]
    struct TestState {
        seen: Arc<Mutex<Vec<Value>>>,
        polls: Arc<Mutex<usize>>,
        fail: bool,
        ready: bool,
    }

    async fn create_task(State(state): State<TestState>, Json(body): Json<Value>) -> Json<Value> {
        state.seen.lock().unwrap().push(body);
        if state.fail {
            Json(json!({"errorId": 1, "errorCode": "ERROR_KEY_DOES_NOT_EXIST"}))
        } else {
            Json(json!({"errorId": 0, "taskId": 98765}))
        }
    }

    async fn task_result(State(state): State<TestState>, Json(body): Json<Value>) -> Json<Value> {
        state.seen.lock().unwrap().push(body);
        if !state.ready {
            return Json(json!({"errorId": 0, "status": "processing"}));
        }
        let mut polls = state.polls.lock().unwrap();
        let poll = *polls;
        *polls += 1;
        if poll == 0 {
            Json(json!({"errorId": 0, "status": "processing"}))
        } else {
            Json(json!({"errorId": 0, "status": "ready", "solution": {"token": "tok-123"}}))
        }
    }

    async fn test_server(
        fail: bool,
        ready: bool,
    ) -> (String, Arc<Mutex<Vec<Value>>>, tokio::task::JoinHandle<()>) {
        let state = TestState {
            seen: Arc::new(Mutex::new(Vec::new())),
            polls: Arc::new(Mutex::new(0)),
            fail,
            ready,
        };
        let router = Router::new()
            .route("/createTask", post(create_task))
            .route("/getTaskResult", post(task_result))
            .with_state(state.clone());
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        (format!("http://{address}"), state.seen, server)
    }

    #[tokio::test]
    async fn solves_task_with_polling_and_never_logs_the_key() {
        let (base, seen, server) = test_server(false, true).await;
        let config = TwoCaptchaConfig {
            api_key: "super-secret-key".into(),
            api_base: base,
            timeout_s: 5.0,
            poll_interval_s: 0.01,
        };
        let token = solve_task(
            &config,
            &json!({
                "type": "recaptcha_v3",
                "sitekey": "site-key-1",
                "page_url": "https://target.example/login",
                "action": "login",
            }),
            None,
            Some(0.7),
            None,
        )
        .await
        .unwrap();
        assert_eq!(token, "tok-123");
        let requests = seen.lock().unwrap();
        assert_eq!(requests.len(), 3);
        assert_eq!(requests[0]["clientKey"], "super-secret-key");
        assert_eq!(requests[0]["task"]["type"], "RecaptchaV3TaskProxyless");
        assert_eq!(requests[0]["task"]["pageAction"], "login");
        assert_eq!(requests[0]["task"]["minScore"], 0.7);
        assert_eq!(requests[1]["taskId"], 98765);
        assert_eq!(requests[2]["taskId"], 98765);
        server.abort();
    }

    #[tokio::test]
    async fn service_errors_are_typed_and_redact_the_key() {
        let (base, _seen, server) = test_server(true, true).await;
        let config = TwoCaptchaConfig {
            api_key: "super-secret-key".into(),
            api_base: base,
            timeout_s: 5.0,
            poll_interval_s: 0.01,
        };
        let error = solve_task(&config, &captcha("hcaptcha"), None, None, None)
            .await
            .unwrap_err();
        assert_eq!(error.code, "captcha_service_error");
        assert!(error.message.contains("ERROR_KEY_DOES_NOT_EXIST"));
        assert!(!error.message.contains("super-secret-key"));
        server.abort();
    }

    #[test]
    fn short_timeout_override_is_clamped_to_safe_floor() {
        assert_eq!(effective_timeout(180.0, Some(60.0)).unwrap(), 120.0);
        assert_eq!(effective_timeout(180.0, Some(30.0)).unwrap(), 120.0);
        assert_eq!(effective_timeout(180.0, Some(240.0)).unwrap(), 240.0);
        assert_eq!(effective_timeout(5.0, None).unwrap(), 5.0);
        for invalid in [
            Some(0.0),
            Some(-1.0),
            Some(601.0),
            Some(f64::NAN),
            Some(f64::INFINITY),
        ] {
            assert_eq!(
                effective_timeout(180.0, invalid).unwrap_err().code,
                "invalid_request"
            );
        }
    }

    #[tokio::test]
    async fn polling_timeout_is_reported() {
        let (base, _seen, server) = test_server(false, false).await;
        // Force processing forever by swapping the poll counter state through a
        // very short timeout before the second getTaskResult can return ready.
        let config = TwoCaptchaConfig {
            api_key: "secret".into(),
            api_base: base,
            timeout_s: 0.001,
            poll_interval_s: 0.001,
        };
        let error = solve_task(&config, &captcha("turnstile"), None, None, None)
            .await
            .unwrap_err();
        assert_eq!(error.code, "captcha_timeout");
        server.abort();
    }
}
