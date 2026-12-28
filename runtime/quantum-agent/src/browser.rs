//! Quantum tools for the browser runner inside an admitted engagement sandbox.

use std::sync::{Arc, OnceLock};

use quantum_agent_harness::backends::Fut;
use quantum_agent_harness::prelude::{Fail, ToolRef, tool_fn};
use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::sandbox::client::{SandboxDaemonClient, normalize_workspace};
use crate::sandbox::local::LocalBindingResolver;
use crate::sandbox::shell::shell_quote;
use crate::sandbox::work_graph::WorkGraphScope;
use crate::twocaptcha;

const RUNNER: &str = "python3 -I -m decepticon_sandbox.browser call";
const SANDBOX_WORKSPACE: &str = "/workspace";
const DEFAULT_PROVIDER: &str = "chrome";
const BASE_TIMEOUT_S: i64 = 90;
const MAX_REQUEST_BYTES: usize = 256 * 1024;

type ClientResolver =
    Arc<dyn Fn(String) -> Fut<'static, Result<Arc<SandboxDaemonClient>, String>> + Send + Sync>;

#[derive(Clone, Deserialize)]
struct BrowserSpec {
    name: String,
    action: String,
    schema: Value,
    description: String,
}

fn specs() -> &'static [BrowserSpec] {
    static SPECS: OnceLock<Vec<BrowserSpec>> = OnceLock::new();
    SPECS.get_or_init(|| {
        serde_json::from_str(include_str!("../assets/browser_tool_specs.json"))
            .expect("checked-in Python browser tool contract")
    })
}

fn strip_nulls(value: &mut Value) {
    match value {
        Value::Object(fields) => {
            fields.retain(|_, value| !value.is_null());
            for value in fields.values_mut() {
                strip_nulls(value);
            }
        }
        Value::Array(items) => {
            for item in items {
                strip_nulls(item);
            }
        }
        _ => {}
    }
}

struct BrowserCall {
    action: String,
    provider: String,
    workspace: String,
    request: Vec<u8>,
    timeout: i64,
}

fn parse_workspace(state: &Value, exact_work_root: bool) -> Result<String, String> {
    let raw_workspace = state
        .get("workspace_path")
        .and_then(Value::as_str)
        .ok_or("browser tools require an explicit workspace_path")?;
    if exact_work_root {
        WorkGraphScope::require_workspace(Some(raw_workspace))?;
    }
    let workspace = normalize_workspace(Some(raw_workspace));
    if workspace != raw_workspace || workspace.split('/').any(|part| part == "." || part == "..") {
        return Err("browser tools require a canonical engagement workspace".into());
    }
    Ok(workspace)
}

fn build_call(
    action: &str,
    provider: &str,
    workspace: &str,
    mut args: Map<String, Value>,
) -> Result<BrowserCall, String> {
    let timeout_s = args.get("timeout_s").and_then(Value::as_f64).unwrap_or(0.0);
    let timeout_ms = args
        .get("timeout_ms")
        .and_then(Value::as_f64)
        .unwrap_or(0.0);
    let timeout = BASE_TIMEOUT_S + (timeout_s + timeout_ms / 1000.0) as i64;
    let mut args_value = Value::Object(std::mem::take(&mut args));
    strip_nulls(&mut args_value);
    let args = args_value.as_object().expect("object remains an object");
    if matches!(action, "navigate" | "tab_new")
        && let Some(url) = args.get("url")
    {
        let valid = url.as_str().is_some_and(|url| {
            url.to_ascii_lowercase().starts_with("http://")
                || url.to_ascii_lowercase().starts_with("https://")
        });
        if !valid {
            return Err("url must be an absolute http(s) URL".into());
        }
    }
    let request = serde_json::to_vec(&json!({"action": action, "args": args}))
        .map_err(|error| format!("invalid browser request: {error}"))?;
    if request.len() > MAX_REQUEST_BYTES {
        return Err(format!(
            "browser request exceeds the {MAX_REQUEST_BYTES}-byte runner limit"
        ));
    }
    Ok(BrowserCall {
        action: action.into(),
        provider: provider.into(),
        workspace: workspace.into(),
        request,
        timeout,
    })
}

impl BrowserCall {
    fn parse(
        action: &str,
        provider: &str,
        args: Map<String, Value>,
        state: &Value,
        exact_work_root: bool,
    ) -> Result<Self, String> {
        let workspace = parse_workspace(state, exact_work_root)?;
        build_call(action, provider, &workspace, args)
    }

    fn command(&self) -> String {
        format!(
            "{RUNNER} --workspace {} --provider {} --request-stdin",
            shell_quote(SANDBOX_WORKSPACE),
            shell_quote(&self.provider)
        )
    }

    async fn execute_result(&self, resolver: &ClientResolver) -> Result<Value, String> {
        let client = resolver(self.workspace.clone())
            .await
            .map_err(|error| format!("no_sandbox: {error}"))?;
        let result = client
            .execute_with_stdin(&self.command(), Some(self.timeout), &self.request)
            .await
            .map_err(|error| format!("transport: {error}"))?;
        if result.truncated {
            return Err("runner: sandbox output was truncated".into());
        }
        last_json(&result.output).ok_or_else(|| {
            format!(
                "runner: no result from sandbox runner\n{}",
                result
                    .output
                    .chars()
                    .rev()
                    .take(2000)
                    .collect::<String>()
                    .chars()
                    .rev()
                    .collect::<String>()
            )
        })
    }

    async fn execute(&self, resolver: &ClientResolver) -> String {
        match self.execute_result(resolver).await {
            Ok(data) => format_result(&data),
            Err(error) => format!("[browser {}] ERROR {error}", self.action),
        }
    }
}

fn solve_failure(provider: &str, code: &str, message: &str) -> String {
    format_result(&json!({
        "action": "solve_captcha",
        "provider": provider,
        "ok": false,
        "error_code": code,
        "error": message,
    }))
}

fn data_error_code(data: &Value) -> String {
    data.get("error_code")
        .map(|value| match value {
            Value::String(text) => text.clone(),
            other => other.to_string(),
        })
        .unwrap_or_else(|| "error".into())
}

fn data_error_message(data: &Value) -> String {
    data.get("error")
        .map(|value| match value {
            Value::String(text) => text.clone(),
            other => other.to_string(),
        })
        .unwrap_or_default()
}

fn captcha_json(data: &Value) -> Option<Value> {
    let mut parsed: Value = serde_json::from_str(data.get("text")?.as_str()?).ok()?;
    if let Some(inner) = parsed.as_str() {
        parsed = serde_json::from_str(inner).ok()?;
    }
    parsed.is_object().then_some(parsed)
}

async fn solve_captcha(
    args: Map<String, Value>,
    provider: String,
    workspace: String,
    resolver: ClientResolver,
) -> Result<String, String> {
    let config = match twocaptcha::load_config() {
        Ok(config) => config,
        Err(error) => return Ok(solve_failure(&provider, error.code, &error.message)),
    };
    solve_captcha_with_config(config, args, provider, workspace, resolver).await
}

async fn solve_captcha_with_config(
    config: twocaptcha::TwoCaptchaConfig,
    args: Map<String, Value>,
    provider: String,
    workspace: String,
    resolver: ClientResolver,
) -> Result<String, String> {
    let wanted_type = args.get("type").and_then(Value::as_str).map(str::to_owned);
    let wanted_sitekey = args.get("sitekey").and_then(Value::as_str);
    let mut detect_args = Map::new();
    if let Some(kind) = &wanted_type {
        detect_args.insert("type".into(), Value::String(kind.clone()));
    }
    let detect = build_call("captcha_detect", &provider, &workspace, detect_args)?;
    let detect_data = match detect.execute_result(&resolver).await {
        Ok(data) => data,
        Err(error) => return Ok(format!("[browser captcha_detect] ERROR {error}")),
    };
    let provider = detect_data
        .get("provider")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .unwrap_or(provider);
    if detect_data.get("ok").and_then(Value::as_bool) != Some(true) {
        return Ok(solve_failure(
            &provider,
            &data_error_code(&detect_data),
            &data_error_message(&detect_data),
        ));
    }
    let Some(detected) = captcha_json(&detect_data) else {
        return Ok(solve_failure(
            &provider,
            "captcha_protocol_error",
            "captcha_detect returned invalid JSON",
        ));
    };
    let mut selected = None;
    if let Some(items) = detected.get("captchas").and_then(Value::as_array) {
        for item in items {
            if !item.is_object() {
                continue;
            }
            if let Some(kind) = &wanted_type
                && item.get("type").and_then(Value::as_str) != Some(kind.as_str())
            {
                continue;
            }
            if let Some(sitekey) = wanted_sitekey
                && item.get("sitekey").and_then(Value::as_str) != Some(sitekey)
            {
                continue;
            }
            selected = Some(item.clone());
            break;
        }
    }
    let Some(selected) = selected else {
        return Ok(solve_failure(
            &provider,
            "captcha_not_found",
            "no matching captcha widget found on the current page",
        ));
    };
    let action = args.get("action").and_then(Value::as_str);
    let min_score = args.get("min_score").and_then(Value::as_f64);
    let timeout_s = args.get("timeout_s").and_then(Value::as_f64);
    let token = match twocaptcha::solve_task(&config, &selected, action, min_score, timeout_s).await
    {
        Ok(token) => token,
        Err(error) => return Ok(solve_failure(&provider, error.code, &error.message)),
    };
    let mut inject_args = Map::new();
    if let Some(kind) = selected.get("type") {
        inject_args.insert("type".into(), kind.clone());
    }
    if let Some(sitekey) = selected.get("sitekey") {
        inject_args.insert("sitekey".into(), sitekey.clone());
    }
    inject_args.insert("token".into(), Value::String(token));
    let inject = build_call("captcha_inject", &provider, &workspace, inject_args)?;
    let inject_data = match inject.execute_result(&resolver).await {
        Ok(data) => data,
        Err(error) => return Ok(format!("[browser captcha_inject] ERROR {error}")),
    };
    if inject_data.get("ok").and_then(Value::as_bool) != Some(true) {
        return Ok(solve_failure(
            &provider,
            &data_error_code(&inject_data),
            &data_error_message(&inject_data),
        ));
    }
    let injected = captcha_json(&inject_data).unwrap_or_else(|| json!({}));
    let summary = json!({
        "solved": true,
        "type": selected.get("type").cloned().unwrap_or(Value::Null),
        "sitekey": selected.get("sitekey").cloned().unwrap_or(Value::Null),
        "page_url": selected.get("page_url").cloned().unwrap_or(Value::Null),
        "fields": injected.get("fields").cloned().unwrap_or_else(|| json!([])),
        "callbacks_called": injected.get("callbacks_called").cloned().unwrap_or_else(|| json!([])),
        "callback_errors": injected.get("callback_errors").cloned().unwrap_or_else(|| json!([])),
    });
    Ok(format_result(&json!({
        "action": "solve_captcha",
        "provider": provider,
        "ok": true,
        "text": serde_json::to_string(&summary).unwrap_or_else(|_| "{}".into()),
    })))
}

fn last_json(output: &str) -> Option<Value> {
    output.lines().rev().find_map(|line| {
        let line = line.trim();
        if line.starts_with('{') && line.ends_with('}') {
            serde_json::from_str::<Value>(line)
                .ok()
                .filter(Value::is_object)
        } else {
            None
        }
    })
}

fn field(data: &Value, name: &str) -> String {
    match data.get(name) {
        Some(Value::String(value)) => value.clone(),
        Some(value) => value.to_string(),
        None => "None".into(),
    }
}

fn format_result(data: &Value) -> String {
    let head = format!(
        "[browser {} via {}]",
        field(data, "action"),
        field(data, "provider")
    );
    if data.get("ok").and_then(Value::as_bool) != Some(true) {
        let code = data.get("error_code").map_or_else(
            || "error".into(),
            |v| match v {
                Value::String(s) => s.clone(),
                _ => v.to_string(),
            },
        );
        return format!(
            "{head} ERROR {code}: {}",
            data.get("error").map_or_else(String::new, |v| match v {
                Value::String(s) => s.clone(),
                _ => v.to_string(),
            })
        );
    }
    let mut parts = vec![format!("{head} OK")];
    if let Some(text) = data
        .get("text")
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
    {
        parts.push(text.into());
    }
    if let Some(artifacts) = data.get("artifacts").and_then(Value::as_array) {
        for artifact in artifacts {
            parts.push(format!(
                "artifact: {} ({}, {} bytes, sha256={})",
                field(artifact, "path"),
                field(artifact, "mime_type"),
                field(artifact, "bytes"),
                field(artifact, "sha256")
            ));
        }
    }
    parts.join("\n")
}

fn selected_provider(provider: &str) -> Option<String> {
    let provider = if provider.trim().is_empty() {
        DEFAULT_PROVIDER.to_owned()
    } else {
        provider.trim().to_ascii_lowercase()
    };
    if provider == "none" {
        None
    } else {
        Some(provider)
    }
}

fn tools_with_resolver(
    resolver: ClientResolver,
    provider: &str,
    exact_work_root: bool,
) -> Vec<ToolRef> {
    let Some(provider) = selected_provider(provider) else {
        return Vec::new();
    };
    specs()
        .iter()
        .map(|spec| {
            let resolver = resolver.clone();
            let action = spec.action.clone();
            let provider = provider.clone();
            tool_fn(
                &spec.name,
                &spec.description,
                spec.schema.clone(),
                move |args, runtime| {
                    let resolver = resolver.clone();
                    let action = action.clone();
                    let provider = provider.clone();
                    async move {
                        if action == "solve_captcha" {
                            let call = BrowserCall::parse(
                                &action,
                                &provider,
                                args.clone(),
                                &runtime.state,
                                exact_work_root,
                            )
                            .map_err(|error| Fail::Py("ValueError", error))?;
                            let result = solve_captcha(args, provider, call.workspace, resolver)
                                .await
                                .map_err(|error| Fail::Py("ValueError", error))?;
                            return Ok(Value::String(result));
                        }
                        let call = BrowserCall::parse(
                            &action,
                            &provider,
                            args,
                            &runtime.state,
                            exact_work_root,
                        )
                        .map_err(|error| Fail::Py("ValueError", error))?;
                        Ok(Value::String(call.execute(&resolver).await))
                    }
                },
            )
            .into_ref()
        })
        .collect()
}

/// Construct the Python-compatible browser tool surface for an admitted local host.
/// Provider `none` disables every browser tool.
pub fn admitted_browser_tools(resolver: Arc<LocalBindingResolver>, provider: &str) -> Vec<ToolRef> {
    let resolve: ClientResolver = Arc::new(move |workspace| {
        let resolver = resolver.clone();
        Box::pin(async move { Ok(resolver.resolve(&workspace).await?.daemon.clone()) })
    });
    tools_with_resolver(resolve, provider, false)
}

pub(crate) fn work_browser_tools(scope: WorkGraphScope, provider: &str) -> Vec<ToolRef> {
    let resolve: ClientResolver = Arc::new(move |workspace| {
        let scope = scope.clone();
        Box::pin(async move { scope.daemon_for_workspace(&workspace) })
    });
    tools_with_resolver(resolve, provider, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox::client::SessionRequest;
    use crate::sandbox::roe::{PolicyOptions, read_workspace_policy, sandbox_name};
    use crate::{AgentBuild, build_agent};
    use base64::{Engine, engine::general_purpose::STANDARD};
    use quantum_agent_harness::prelude::{
        BackendRef, GenericFakeChatModel, ModelInfo, StateBackend, messages,
    };
    use std::sync::Mutex;

    #[tokio::test]
    #[ignore = "requires an OpenShell gateway and current-source Decepticon sandbox image"]
    async fn live_openshell_starts_browser_provider_through_stdin_bridge() {
        use std::{collections::HashMap, time::Duration};

        use openshell_sdk::{ClientConfig, DeleteOptions, OpenShellClient};

        let endpoint = std::env::var("DECEPTICON_OPENSHELL_ENDPOINT")
            .expect("set DECEPTICON_OPENSHELL_ENDPOINT");
        let image =
            std::env::var("DECEPTICON_OPENSHELL_IMAGE").expect("set DECEPTICON_OPENSHELL_IMAGE");
        let client = OpenShellClient::connect(ClientConfig::new(endpoint))
            .await
            .expect("connect to isolated OpenShell gateway");
        let fixture = tempfile::tempdir().expect("unique host workspace");
        std::fs::create_dir(fixture.path().join("plan")).expect("plan directory");
        std::fs::write(
            fixture.path().join("plan/roe.json"),
            br#"{"machine_enforcement":{"in_scope":["example.com"]}}"#,
        )
        .expect("explicitly scoped benign browser target");
        let path = fixture.path().to_str().expect("UTF-8 workspace path");
        let fixture_id = fixture
            .path()
            .file_name()
            .and_then(|name| name.to_str())
            .expect("UTF-8 fixture name");
        let logical_workspace = format!("/workspace/{fixture_id}");
        let options = PolicyOptions::from_values(&HashMap::from([(
            "DECEPTICON_OSINT_EGRESS_HOSTS".into(),
            String::new(),
        )]))
        .expect("local policy options");
        let policy = read_workspace_policy(path, &options).expect("approved fixture policy");
        let name = sandbox_name(path, &policy.compiled.canonical_hash, &policy.approval_hash)
            .expect("sandbox name");
        let scoped = client.workspace("default");

        let result: Result<(), String> = async {
            let resolver = Arc::new(LocalBindingResolver::new(
                client.clone(),
                "default".into(),
                Some(image),
                options,
            )?);
            let host_path = path.to_owned();
            let expected_workspace = logical_workspace.clone();
            let resolved: ClientResolver = Arc::new(move |workspace| {
                let resolver = resolver.clone();
                let host_path = host_path.clone();
                let expected_workspace = expected_workspace.clone();
                Box::pin(async move {
                    if workspace != expected_workspace {
                        return Err(format!("unexpected logical workspace: {workspace}"));
                    }
                    Ok(resolver.resolve(&host_path).await?.daemon.clone())
                })
            });
            for (action, args) in [
                ("capabilities", json!({})),
                ("tab_list", json!({})),
                ("navigate", json!({"url":"https://example.com/"})),
                ("snapshot", json!({})),
            ] {
                let call = BrowserCall::parse(
                    action,
                    "obscura",
                    args.as_object().expect("browser arguments").clone(),
                    &json!({"workspace_path":logical_workspace}),
                    false,
                )?;
                let output = call.execute(&resolved).await;
                if !output.starts_with(&format!("[browser {action} via obscura] OK")) {
                    return Err(format!("{action} failed: {output}"));
                }
                if action == "snapshot" && !output.contains("Example Domain") {
                    return Err(format!("browser snapshot lacks target page: {output}"));
                }
            }
            Ok(())
        }
        .await;

        let deletion = scoped
            .delete_sandbox(
                &name,
                DeleteOptions {
                    allow_missing: true,
                },
            )
            .await
            .expect("delete only fixture sandbox");
        scoped
            .wait_deleted(
                &name,
                Duration::from_secs(120),
                deletion.sandbox_id.as_deref(),
            )
            .await
            .expect("wait for fixture sandbox deletion");
        result.expect("admitted browser provider through stdin bridge");
    }

    struct FakeSession {
        response: Value,
        calls: Mutex<Vec<(String, Value, f64)>>,
    }

    impl SessionRequest for FakeSession {
        fn request<'a>(
            &'a self,
            path: &'a str,
            body: Value,
            timeout: f64,
        ) -> Fut<'a, Result<Value, String>> {
            self.calls
                .lock()
                .expect("calls")
                .push((path.into(), body, timeout));
            let response = self.response.clone();
            Box::pin(async move { Ok(response) })
        }
    }

    fn resolved(fake: Arc<FakeSession>) -> ClientResolver {
        let client = Arc::new(SandboxDaemonClient::with_request_transport(fake));
        Arc::new(move |_| {
            let client = client.clone();
            Box::pin(async move { Ok(client) })
        })
    }

    fn call(action: &str, args: Value) -> BrowserCall {
        BrowserCall::parse(
            action,
            "obscura",
            args.as_object().expect("args").clone(),
            &json!({"workspace_path":"/workspace/eng"}),
            false,
        )
        .expect("valid browser call")
    }

    #[test]
    fn defaults_to_chrome_and_keeps_explicit_provider_selection() {
        assert_eq!(DEFAULT_PROVIDER, "chrome");
        assert_eq!(selected_provider(""), Some("chrome".into()));
        assert_eq!(selected_provider("  "), Some("chrome".into()));
        assert_eq!(selected_provider(" Obscura "), Some("obscura".into()));
        assert_eq!(selected_provider("chrome"), Some("chrome".into()));
        assert_eq!(selected_provider(" NONE "), None);
    }

    #[test]
    fn exposes_all_python_browser_tools_and_disables_none_provider() {
        let expected = [
            "browser_navigate",
            "browser_back",
            "browser_forward",
            "browser_reload",
            "browser_snapshot",
            "browser_markdown",
            "browser_links",
            "browser_forms",
            "browser_search_text",
            "browser_click",
            "browser_fill",
            "browser_type_text",
            "browser_press",
            "browser_select",
            "browser_fill_form",
            "browser_scroll",
            "browser_wait",
            "browser_evaluate",
            "browser_network_list",
            "browser_console_list",
            "browser_cookies_get",
            "browser_cookie_set",
            "browser_cookies_clear",
            "browser_storage_export",
            "browser_storage_import",
            "browser_tab_new",
            "browser_tab_list",
            "browser_tab_switch",
            "browser_tab_close",
            "browser_screenshot",
            "browser_pdf",
            "browser_close",
            "browser_capabilities",
            "browser_solve_captcha",
        ];
        let resolver: ClientResolver = Arc::new(|_| Box::pin(async { Err("unused".into()) }));
        let tools = tools_with_resolver(resolver.clone(), "obscura", false);
        assert_eq!(
            tools.iter().map(|tool| tool.name()).collect::<Vec<_>>(),
            expected
        );
        assert_eq!(tools.len(), 34);
        assert!(
            tools
                .iter()
                .all(|tool| tool.args_schema()["additionalProperties"] == false)
        );
        assert!(tools_with_resolver(resolver, " NONE ", false).is_empty());
    }

    #[tokio::test]
    async fn sends_browser_request_to_admitted_session_and_formats_artifact() {
        let fake = Arc::new(FakeSession {
            response: json!({
                "output":"runner log\n{\"action\":\"screenshot\",\"provider\":\"obscura\",\"ok\":true,\"text\":\"saved\",\"artifacts\":[{\"path\":\"/workspace/eng/a.png\",\"mime_type\":\"image/png\",\"bytes\":17,\"sha256\":\"abc\"}]}\n",
                "exit_code":0,"truncated":false
            }),
            calls: Mutex::new(Vec::new()),
        });
        let call = call("screenshot", json!({"width":1200,"height":null}));
        assert_eq!(
            call.execute(&resolved(fake.clone())).await,
            "[browser screenshot via obscura] OK\nsaved\nartifact: /workspace/eng/a.png (image/png, 17 bytes, sha256=abc)"
        );
        let calls = fake.calls.lock().expect("calls");
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, "/execute");
        assert_eq!(calls[0].1["timeout"], 90);
        assert_eq!(calls[0].2, 100.0);
        let command = calls[0].1["command"].as_str().expect("command");
        assert_eq!(
            command,
            "python3 -I -m decepticon_sandbox.browser call --workspace /workspace --provider obscura --request-stdin"
        );
        let request: Value = serde_json::from_slice(
            &STANDARD
                .decode(calls[0].1["stdin_b64"].as_str().expect("stdin"))
                .expect("base64"),
        )
        .expect("JSON request");
        assert_eq!(
            request,
            json!({"action":"screenshot","args":{"width":1200}})
        );
    }

    #[tokio::test]
    async fn admitted_browser_resolves_host_workspace_but_runs_runner_at_sandbox_root() {
        let fake = Arc::new(FakeSession {
            response: json!({
                "output":"{\"action\":\"back\",\"provider\":\"obscura\",\"ok\":true,\"text\":\"previous page\"}",
                "exit_code":0,"truncated":false
            }),
            calls: Mutex::new(Vec::new()),
        });
        let client = Arc::new(SandboxDaemonClient::with_request_transport(fake.clone()));
        let requested = Arc::new(Mutex::new(Vec::new()));
        let seen = requested.clone();
        let resolver: ClientResolver = Arc::new(move |workspace| {
            seen.lock().expect("requested").push(workspace);
            let client = client.clone();
            Box::pin(async move { Ok(client) })
        });
        let call = BrowserCall::parse(
            "back",
            "obscura",
            Map::new(),
            &json!({"workspace_path":"/workspace/q2-badi2"}),
            false,
        )
        .expect("browser call");
        assert_eq!(call.workspace, "/workspace/q2-badi2");
        assert!(call.execute(&resolver).await.starts_with("[browser back via obscura] OK"));
        assert_eq!(
            requested.lock().expect("requested").as_slice(),
            ["/workspace/q2-badi2"]
        );
        let calls = fake.calls.lock().expect("calls");
        let command = calls[0].1["command"].as_str().expect("command");
        assert!(
            command.contains("--workspace /workspace --provider obscura"),
            "{command}"
        );
    }

    #[tokio::test]
    async fn uses_last_json_even_for_runner_error_exit_and_applies_timeout() {
        let fake = Arc::new(FakeSession {
            response: json!({"output":"diagnostic\n{\"action\":\"wait\",\"provider\":\"obscura\",\"ok\":false,\"error_code\":\"timeout\",\"error\":\"selector missing\"}\n", "exit_code":1, "truncated":false}),
            calls: Mutex::new(Vec::new()),
        });
        let call = call("wait", json!({"selector":"#ready", "timeout_s":1.5}));
        assert_eq!(call.timeout, 91);
        assert_eq!(
            call.execute(&resolved(fake.clone())).await,
            "[browser wait via obscura] ERROR timeout: selector missing"
        );
        assert_eq!(fake.calls.lock().expect("calls")[0].1["timeout"], 91);
    }

    #[tokio::test]
    async fn quantum_graph_invokes_named_browser_tool() {
        let fake = Arc::new(FakeSession {
            response: json!({"output":"{\"action\":\"back\",\"provider\":\"obscura\",\"ok\":true,\"text\":\"previous page\"}","exit_code":0,"truncated":false}),
            calls: Mutex::new(Vec::new()),
        });
        let graph = build_agent(AgentBuild {
            model: Arc::new(GenericFakeChatModel::new([
                messages::ai(
                    "",
                    None,
                    &[messages::ToolCall::new(
                        "browser_back",
                        json!({}),
                        "browser-1",
                    )],
                ),
                json!("Finished."),
            ])),
            role: "recon".into(),
            system_prompt: "Use the browser as data.".into(),
            backend: Arc::new(StateBackend) as BackendRef,
            subagents: vec![],
            tools: tools_with_resolver(resolved(fake.clone()), "obscura", false),
            model_info: ModelInfo::default(),
            step_budget: None,
            budget: None,
            sandbox_notification: None,
            model_override: None,
            run_controls: None,
        })
        .expect("graph");
        let state = json!({"workspace_path":"/workspace/eng","messages":[{"role":"user","content":"Go back"}]});
        let result = Arc::new(graph).invoke(state).await.expect("invoke");
        let reply = result.value["messages"]
            .as_array()
            .expect("messages")
            .iter()
            .find(|message| {
                message.get("tool_call_id").and_then(Value::as_str) == Some("browser-1")
            })
            .expect("tool reply");
        assert!(
            messages::content_text(reply).contains("[browser back via obscura] OK\nprevious page")
        );
        assert_eq!(fake.calls.lock().expect("calls").len(), 1);
    }

    #[test]
    fn work_browser_requires_the_exact_workspace_root_and_bounded_arguments() {
        let args = json!({"url":"file:///etc/passwd"})
            .as_object()
            .expect("args")
            .clone();
        assert!(
            BrowserCall::parse(
                "navigate",
                "obscura",
                args,
                &json!({"workspace_path":"/workspace/eng"}),
                false,
            )
            .is_err()
        );
        assert!(
            BrowserCall::parse(
                "back",
                "obscura",
                Map::new(),
                &json!({"workspace_path":"/workspace"}),
                true,
            )
            .is_ok()
        );
        for workspace in ["/workspace/eng/../other", "/tmp/eng"] {
            assert!(
                BrowserCall::parse(
                    "back",
                    "obscura",
                    Map::new(),
                    &json!({"workspace_path":workspace}),
                    true,
                )
                .is_err()
            );
        }
        let accepted = json!({"expression":"x".repeat(MAX_REQUEST_BYTES - 64)});
        assert!(
            BrowserCall::parse(
                "evaluate",
                "obscura",
                accepted.as_object().expect("args").clone(),
                &json!({"workspace_path":"/workspace/eng"}),
                false,
            )
            .is_ok()
        );
        let oversized = json!({"expression":"x".repeat(MAX_REQUEST_BYTES)});
        assert!(
            BrowserCall::parse(
                "evaluate",
                "obscura",
                oversized.as_object().expect("args").clone(),
                &json!({"workspace_path":"/workspace/eng"}),
                false,
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn browser_solve_captcha_runs_detect_solve_inject_without_leaking_token() {
        use std::collections::VecDeque;

        use axum::{Json, Router, extract::State, routing::post};

        #[derive(Clone)]
        struct SolverState {
            seen: Arc<Mutex<Vec<Value>>>,
            polls: Arc<Mutex<usize>>,
        }

        async fn create(State(state): State<SolverState>, Json(body): Json<Value>) -> Json<Value> {
            state.seen.lock().unwrap().push(body);
            Json(json!({"errorId": 0, "taskId": 4242}))
        }

        async fn result(State(state): State<SolverState>, Json(body): Json<Value>) -> Json<Value> {
            state.seen.lock().unwrap().push(body);
            let mut polls = state.polls.lock().unwrap();
            let poll = *polls;
            *polls += 1;
            if poll == 0 {
                Json(json!({"errorId": 0, "status": "processing"}))
            } else {
                Json(json!({
                    "errorId": 0,
                    "status": "ready",
                    "solution": {"token": "tok-abc"}
                }))
            }
        }

        let solver_state = SolverState {
            seen: Arc::new(Mutex::new(Vec::new())),
            polls: Arc::new(Mutex::new(0)),
        };
        let router = Router::new()
            .route("/createTask", post(create))
            .route("/getTaskResult", post(result))
            .with_state(solver_state.clone());
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });

        #[derive(Clone)]
        struct SequenceSession {
            responses: Arc<Mutex<VecDeque<Value>>>,
            calls: Arc<Mutex<Vec<Value>>>,
        }

        impl SessionRequest for SequenceSession {
            fn request<'a>(
                &'a self,
                path: &'a str,
                body: Value,
                _timeout: f64,
            ) -> Fut<'a, Result<Value, String>> {
                self.calls
                    .lock()
                    .expect("calls")
                    .push(json!({"path": path, "body": body}));
                let response = self
                    .responses
                    .lock()
                    .expect("responses")
                    .pop_front()
                    .unwrap_or_else(|| {
                        json!({
                            "output": "unexpected extra sandbox call",
                            "exit_code": 1,
                            "truncated": false
                        })
                    });
                Box::pin(async move { Ok(response) })
            }
        }

        let detected = json!({
            "found": true,
            "page_url": "https://target.example/login",
            "captchas": [{
                "type": "recaptcha_v2",
                "sitekey": "sk-1",
                "page_url": "https://target.example/login"
            }]
        });
        let session = Arc::new(SequenceSession {
            responses: Arc::new(Mutex::new(VecDeque::from([
                json!({
                    "output": format!("{}\n", json!({
                        "action": "captcha_detect",
                        "provider": "chrome",
                        "ok": true,
                        "text": detected.to_string()
                    })),
                    "exit_code": 0,
                    "truncated": false
                }),
                json!({
                    "output": format!("{}\n", json!({
                        "action": "captcha_inject",
                        "provider": "chrome",
                        "ok": true,
                        "text": json!({
                            "injected": true,
                            "fields": ["g-recaptcha-response"],
                            "callbacks_called": ["onSolved"],
                            "callback_errors": []
                        }).to_string()
                    })),
                    "exit_code": 0,
                    "truncated": false
                }),
            ]))),
            calls: Arc::new(Mutex::new(Vec::new())),
        });
        let resolver: ClientResolver = {
            let client = Arc::new(SandboxDaemonClient::with_request_transport(session.clone()));
            Arc::new(move |_| {
                let client = client.clone();
                Box::pin(async move { Ok(client) })
            })
        };
        let config = twocaptcha::TwoCaptchaConfig {
            api_key: "secret-key".into(),
            api_base: format!("http://{address}"),
            timeout_s: 5.0,
            poll_interval_s: 0.01,
        };
        let args = json!({"type": "recaptcha_v2"});
        let output = solve_captcha_with_config(
            config,
            args.as_object().expect("args").clone(),
            "chrome".into(),
            "/workspace/eng".into(),
            resolver,
        )
        .await
        .unwrap();
        server.abort();
        assert!(output.starts_with("[browser solve_captcha via chrome] OK\n"));
        assert!(output.contains("\"solved\":true"));
        assert!(output.contains("g-recaptcha-response"));
        assert!(!output.contains("tok-abc"));
        assert!(!output.contains("secret-key"));
        let solver_seen = solver_state.seen.lock().unwrap();
        assert_eq!(solver_seen[0]["clientKey"], "secret-key");
        assert_eq!(solver_seen[0]["task"]["type"], "RecaptchaV2TaskProxyless");
        drop(solver_seen);
        let calls = session.calls.lock().expect("calls");
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0]["path"], "/execute");
        assert_eq!(calls[1]["path"], "/execute");
        let detect_request: Value = serde_json::from_slice(
            &STANDARD
                .decode(calls[0]["body"]["stdin_b64"].as_str().expect("stdin"))
                .expect("base64"),
        )
        .expect("JSON request");
        assert_eq!(
            detect_request,
            json!({"action": "captcha_detect", "args": {"type": "recaptcha_v2"}})
        );
        let inject_request: Value = serde_json::from_slice(
            &STANDARD
                .decode(calls[1]["body"]["stdin_b64"].as_str().expect("stdin"))
                .expect("base64"),
        )
        .expect("JSON request");
        assert_eq!(
            inject_request,
            json!({
                "action": "captcha_inject",
                "args": {
                    "type": "recaptcha_v2",
                    "sitekey": "sk-1",
                    "token": "tok-abc"
                }
            })
        );
    }

    #[tokio::test]
    async fn browser_solve_captcha_reports_missing_captcha_before_calling_solver() {
        use std::collections::VecDeque;

        #[derive(Clone)]
        struct OneSession {
            responses: Arc<Mutex<VecDeque<Value>>>,
            calls: Arc<Mutex<usize>>,
        }

        impl SessionRequest for OneSession {
            fn request<'a>(
                &'a self,
                _path: &'a str,
                _body: Value,
                _timeout: f64,
            ) -> Fut<'a, Result<Value, String>> {
                *self.calls.lock().expect("calls") += 1;
                let response = self
                    .responses
                    .lock()
                    .expect("responses")
                    .pop_front()
                    .unwrap_or_else(|| {
                        json!({
                            "output": "unexpected extra sandbox call",
                            "exit_code": 1,
                            "truncated": false
                        })
                    });
                Box::pin(async move { Ok(response) })
            }
        }

        let detected =
            json!({"found": false, "page_url": "https://target.example/", "captchas": []});
        let session = Arc::new(OneSession {
            responses: Arc::new(Mutex::new(VecDeque::from([json!({
                "output": format!("{}\n", json!({
                    "action": "captcha_detect",
                    "provider": "obscura",
                    "ok": true,
                    "text": detected.to_string()
                })),
                "exit_code": 0,
                "truncated": false
            })]))),
            calls: Arc::new(Mutex::new(0)),
        });
        let resolver: ClientResolver = {
            let client = Arc::new(SandboxDaemonClient::with_request_transport(session.clone()));
            Arc::new(move |_| {
                let client = client.clone();
                Box::pin(async move { Ok(client) })
            })
        };
        let config = twocaptcha::TwoCaptchaConfig {
            api_key: "secret-key".into(),
            api_base: "http://127.0.0.1:1".into(),
            timeout_s: 5.0,
            poll_interval_s: 0.01,
        };
        let output = solve_captcha_with_config(
            config,
            Map::new(),
            "obscura".into(),
            "/workspace/eng".into(),
            resolver,
        )
        .await
        .unwrap();
        assert_eq!(
            output,
            "[browser solve_captcha via obscura] ERROR captcha_not_found: no matching captcha widget found on the current page"
        );
        assert_eq!(*session.calls.lock().expect("calls"), 1);
    }

    #[test]
    fn removes_nested_nulls_in_form_fields_like_python_model_dump() {
        let call = call(
            "fill_form",
            json!({"fields":[{"ref":null,"selector":"#email","value":"a@example.com"}],"submit_ref":null}),
        );
        let request: Value = serde_json::from_slice(&call.request).expect("JSON request");
        assert!(request["args"]["fields"][0].get("ref").is_none());
        assert!(request["args"].get("submit_ref").is_none());
    }
}
