# Design: replaceable engagement browser providers

Status: implemented (providers: Chrome/Patchright default, Obscura alternative) · Baseline: `main` @ `bdb1016`

## Problem

Before this change the agent had no working browser. `browser_action`
(`tools/browser/tools.py`) was not bound to any agent, ran Playwright inside
the langgraph process where Playwright is not installed, shared one
process-wide session across engagements, and had no network-level scope
enforcement. `web_fetch` launches a one-shot headless Chromium only as its
last WAF escalation rung. Browser backends could not be exchanged without
rewriting the tool.

## Decision

Split the browser into a provider-neutral agent surface and replaceable
provider adapters that run **inside the engagement sandbox**.

```
langgraph (provider-neutral)                    engagement sandbox (OpenShell policy)
 browser_* typed tools -> sandbox.execute -> python3 -I -m decepticon_sandbox.browser call
 untrusted-output quarantine                   └ provider adapter (chrome | obscura | <entry point>)
                                                    ├ Chrome + Patchright (headful under Xvfb)
                                                    └ obscura mcp --http 127.0.0.1:<port> (optional)
```

* **Contract** — `decepticon_sandbox/browser/contract.py` defines the action
  set (navigate, snapshot with element refs, click/fill/type by ref or
  selector, forms, wait, evaluate, network/console lists, cookies, storage
  export/import, tabs, screenshot/PDF, close, capabilities, captcha detect/inject)
  and the result
  shape. It is standard-library only and shared by both sides.
* **Provider interface** — `decepticon_sandbox/browser/provider.py`:
  `capabilities() -> frozenset[str]`, `invoke(request) -> BrowserResult`,
  `shutdown()`. Actions a provider does not declare fail with
  `unsupported_action`; nothing is emulated.
* **Selection** — `DECEPTICON_BROWSER_PROVIDER` on the langgraph/Quantum
  service (default `chrome`). `none` removes the tools. Built-ins live in
  `provider._BUILTIN` (`chrome`, `obscura`); external providers register a
  factory `(workspace: Path) -> BrowserProvider` under the
  `decepticon.browser_providers` entry-point group and must be importable in
  the sandbox image.
* **Agent surface** — `tools/browser/agent_tools.py` exposes 34 typed
  `browser_*` tools (names in `tools/browser/names.py`, including the opt-in
  `browser_solve_captcha` orchestration), bound to `recon`,
  `osint_operator`, `exploit` and `verifier`. The orchestrator keeps
  `tools=[]`. Screenshots/PDFs are written to
  `<workspace>/evidence/browser/` and returned as path + sha256, not base64.
  Session storage exports go to `<workspace>/.browser/storage/<name>.json`
  (0600) and the tool returns only the path and counts.
* **Host/plugin ownership** — if a host policy or a plugin supplies any tool
  named like an OSS browser tool, `build_tools` removes the whole OSS browser
  group for that role (`agents/build.py::_yield_browser_surface`), so two
  browser backends are never mixed and tool names never collide.

## Network scope

The browser runs in the sandbox, so the OpenShell network policy compiled
from `plan/roe.json` (`middleware/policy_compiler.py`) applies to every
connection it opens — top-level navigation, redirects, subresources, `fetch`
and form posts — exactly like `curl` or `nmap` in the same sandbox. The
default rule binaries glob `**` covers the provider binaries; operators who
narrow `DECEPTICON_OPENSHELL_ROE_BINARIES` must include them:

* `chrome`: `/usr/bin/node` (loopback daemon) and `/usr/bin/chromium` (or the
  configured `DECEPTICON_CHROME_BIN`). Xvfb needs no network capability.
* `obscura`: `/usr/local/bin/obscura`.

There is no separate application-layer scope check for browser URLs; all
browser output is quarantined (`UNTRUSTED_TOOL_NAMES`). Providers must not
route traffic to a browser hosted outside the sandbox: that traffic would
leave the policy boundary. For that reason remote browser APIs — including
the 2Captcha Browser API — are not built-in providers and are never the
default. Only local Chrome/Patchright and the local Obscura server run inside
the engagement policy. An operator may still choose the external 2Captcha
Solver API explicitly as a last-resort fallback; it never opens target pages
or drives a remote browser. The management service sends only captcha
metadata (type, sitekey, page URL, optional action/data) to
`api.2captcha.com` and injects the returned token into the local sandbox
browser through `captcha_inject`. Because that outbound call runs on the
management host, it is outside the sandbox OpenShell policy; it is disabled
by default and never an automatic escalation path.

## Chrome provider (default)

The `chrome` provider drives a workspace-local real Chrome/Chromium browser
through [Patchright](https://github.com/Kaliiiiiiiiii-Vinyzu/patchright),
falling back to plain Playwright only when Patchright is absent. A Node
daemon (`decepticon_sandbox/browser/chrome_server.js`) owns one persistent
context per engagement workspace with:

* `launchPersistentContext` using a per-workspace profile under
  `<workspace>/.browser/chrome/profile` (owner-only);
* headful by default (`headless: false`, `viewport: null` / `no_viewport`) so
  the sandbox runs a real window under Xvfb (or an existing `DISPLAY`/VNC).
  `DECEPTICON_CHROME_HEADLESS=1` is the explicit headless opt-in;
* no custom user-agent, extra HTTP headers, fingerprint or stealth plugin
  injection; system Chromium is selected with `DECEPTICON_CHROME_BIN`,
  `INSANE_CHROMIUM_PATH`, or `/usr/bin/chromium` (real Chrome channel
  fallback outside the image);
* OpenShell-compatible `--no-sandbox --disable-dev-shm-usage --no-zygote`
  flags from `web/templates/chromium_options.js`; the daemon listens only on
  `127.0.0.1` with a random bearer token and stores its state in
  `<workspace>/.browser/chrome/server.json` (0600). The token is removed from
  the browser process environment before launch;
* TLS through the OpenShell supervisor CA: Chromium does not honor
  `NODE_EXTRA_CA_CERTS`, so `chromium_options.js` derives the CA's SPKI
  SHA-256 pin from `DECEPTICON_CHROME_CA_FILE` or `NODE_EXTRA_CA_CERTS`
  (or accepts `DECEPTICON_CHROME_SPKI_LIST`) and passes
  `--ignore-certificate-errors-spki-list=<pin>`; it never passes
  `--ignore-certificate-errors`;
* Xvfb startup under OpenShell's native seccomp policy: Xorg's `Popen()`
  calls same-UID `setgid(getgid())`/`setuid(getuid())` before invoking
  `xkbcomp`, which the runtime rejects. The image builds
  `containers/xvfb-seccomp-compat.c` into
  `decepticon_sandbox/browser/libxvfb-seccomp-compat.so`; the provider loads it
  via `LD_PRELOAD` only for the Xvfb process, so the no-op privilege drops
  succeed while real ID changes still go through libc. The browser tier also
  installs `xauth` for the `xvfb-run` fallback;
* a single fresh `about:blank` startup page is reused; restored/navigated
  profile pages are closed on daemon start so no hidden target request runs
  before the agent navigates.

The daemon implements all provider contract actions (including `captcha_detect`
and `captcha_inject`), writes screenshot/PDF
artifacts under `<workspace>/evidence/browser/`, exports/imports cookies and
localStorage to `<workspace>/.browser/storage/`, and tears down its browser and
Xvfb process tree on `shutdown` or `SIGTERM`. It adds no URL allow/deny list:
every browser connection remains subject to the OpenShell RoE policy.
`browser_capabilities` lists only these sandbox provider actions;
`browser_solve_captcha` is a separate management-side orchestration tool and is
not advertised as a provider action.

Patchright's stealth patches disable the Chrome Console API (its documented
tradeoff to avoid a CDP leak), so `console_list` returns an empty list while
Patchright is active; the plain Playwright fallback captures console entries.
`network_list` works under both. Do not re-enable Runtime console instrumentation
on top of Patchright: that would reintroduce the detection leak it avoids.

## Optional 2Captcha Solver API

`browser_solve_captcha` is an explicit, operator-enabled fallback for target
pages protected by a captcha widget. It is orchestrated on the management
side (Python agent tools and the Rust Quantum runtime) and uses only the
2Captcha Solver API JSON endpoints `createTask` and `getTaskResult`:

1. The sandbox runs `captcha_detect` in the engagement-local browser. It
   reports the widget type, sitekey, page URL and optional Turnstile/reCAPTCHA
   attributes; no page content leaves the sandbox.
2. When `DECEPTICON_2CAPTCHA_ENABLED` is truthy and
   `DECEPTICON_2CAPTCHA_API_KEY` is set on the langgraph/Quantum service, the
   management process submits the matching proxyless task
   (`TurnstileTaskProxyless`, `RecaptchaV2TaskProxyless`,
   `RecaptchaV3TaskProxyless` with `minScore`, or `HCaptchaTaskProxyless`) and
   polls until ready or the bounded timeout expires.
3. The token is passed back to the sandbox as `captcha_inject`, which fills
   the provider's response field(s) and calls the widget callback(s) in the
   local page. The agent output reports only fields/callbacks metadata, never
   the token or API key.

For Turnstile widgets rendered through `turnstile.render()` (Svelte/React/Vue
components, no `data-sitekey` in the DOM), the Chrome provider installs a
main-world bridge at document start. The bridge wraps or stubs
`window.turnstile.render`, records sitekey/action/cdata/pagedata and captures
the render callback, so `captcha_detect` can report the explicit action (for
example `turnstile-spin-v1`) even when the third-party Turnstile script is out
of OpenShell policy. Because Patchright evaluates page scripts in an isolated
world and target CSP commonly blocks inline `<script>` elements,
`captcha_inject` invokes the captured callback through a synchronous DOM event
handled by the same main-world bridge and reports `callbacks_called` /
`callback_errors` without leaking the token.

reCAPTCHA pages normally load `https://www.google.com/recaptcha/api.js`,
which an engagement-scoped OpenShell policy also blocks. The same document-start
bridge therefore provides a compatible `window.grecaptcha` stub
(`render`/`execute`/`getResponse`/`reset`/`ready` and `enterprise`) and wraps a
real API if one ever loads. It captures explicit `grecaptcha.render()` options
and lazily discovers DOM-declared `.g-recaptcha[data-sitekey]` widgets, so
`grecaptcha.getResponse()` reflects the injected token, `grecaptcha.reset()`
does not throw, and both render callbacks and `data-callback` globals receive
the token without the Google script.

`DECEPTICON_2CAPTCHA_ENABLED` defaults to off; without it the tool fails
closed with `captcha_disabled` before contacting the sandbox or 2Captcha.
Other bounds are `DECEPTICON_2CAPTCHA_API_BASE`
(default `https://api.2captcha.com`), `DECEPTICON_2CAPTCHA_TIMEOUT_S`
(default 180, max 600) and `DECEPTICON_2CAPTCHA_POLL_INTERVAL_S`
(default 5). An agent-supplied `timeout_s` override is validated (`> 0`,
max 600) and raised to at least 120 seconds, because real reCAPTCHA/Turnstile
solves can take about a minute; an operator-configured short
`DECEPTICON_2CAPTCHA_TIMEOUT_S` default is left unchanged. The API key stays
in the management service environment and is never written to the sandbox,
workspace, logs or tool output. The 2Captcha
Browser API is intentionally not implemented: the target page is only ever
opened by the sandbox-local browser under the compiled RoE policy.

## Obscura provider (optional alternative)

[Obscura](https://github.com/h4ckf0r0day/obscura) (Apache-2.0) is a Rust
headless browser with V8. The sandbox image builds it from an exact commit
(`OBSCURA_COMMIT`, `cargo build --locked --features render`) because upstream
release archives carry no checksums or signatures. The adapter starts one
`obscura mcp --http` server per workspace on an ephemeral loopback port with a
random bearer token, keeps its state in `<workspace>/.browser/obscura/`
(owner-only), and reuses it across calls; an unhealthy server is replaced.
Obscura's own private-network guard is disabled
(`OBSCURA_ALLOW_PRIVATE_NETWORK=1`) so in-scope internal targets are
reachable; the OpenShell policy remains the network authority. OpenShell
0.1.6 enforces Obscura's connections through policy DNS and transparent TCP,
so no proxy configuration is needed (measured, see Verification); if a
runtime injects proxy variables, the adapter passes them to `--proxy`. The
loopback control channel never uses a proxy.

The runner is executed as an isolated module
(`python3 -I -m decepticon_sandbox.browser`): managed OpenShell sessions do
not inherit the image `PYTHONPATH` or `DECEPTICON_SKIP_BOOT`, and `-I` keeps
workspace files from shadowing imports. The sandbox image registers the
immutable runtime bundle under `/usr/local/lib/decepticon-sandbox` with a
`.pth` file.

Known engine limits relevant to findings (verify with another method before
reporting): `alert`/`confirm`/`prompt` are no-ops and raise no dialog events;
CSP is not enforced; `javascript:` URLs are not executed; WebSocket,
EventSource and Workers are stubs; rendering differs from Chromium; there is
no file upload, hover or request interception.

## Adding a provider

1. Implement `BrowserProvider` in a module importable inside the sandbox.
2. Run the browser inside the sandbox; declare only the actions you
   implement.
3. Register it (built-in table or the entry-point group) and install its
   binary in `containers/sandbox.Dockerfile` with a pinned, verified source.
4. Set `DECEPTICON_BROWSER_PROVIDER=<name>`.

Candidates evaluated for later slices: agent-browser (Rust CLI + Chrome),
Ego Lite, Aside. A dedicated browser sandbox carrying the same compiled RoE
policy is the planned second slice; the runner's workspace/endpoint model is
kept transport-neutral for that move.

## Not changed

`web_fetch`'s Playwright escalation and the legacy `browser_action` /
owned-browser-v1 path are unchanged in this slice.

## Verification

* `tests/unit/sandbox_browser/`, `tests/unit/tools/test_agent_browser_tools.py`,
  `tests/unit/tools/test_twocaptcha.py`
* `tests/integration/test_sandbox_browser_chrome.py` — real Chrome/Patchright
  round trip against a loopback fixture (skips without Node/Chrome/modules).
* `tests/integration/test_sandbox_browser_obscura.py` — real Obscura round
  trip against a loopback fixture (skips without the binary).
* [Native OpenShell measurement](../verification/agent-browser-obscura-openshell-20261112.md)
  — in-scope navigation allowed, page-script and direct out-of-scope egress
  denied by the supervisor for `/usr/local/bin/obscura`.
