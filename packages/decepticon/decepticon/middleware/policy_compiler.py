"""Compile a machine RoE block into an OpenShell sandbox policy.

This is the OpenShell half of the Layer-2 egress guardrail. It turns the
**same** ``roe.json:machine_enforcement`` block
(:mod:`decepticon.middleware._roe_rules`) into a kernel-enforced OpenShell
``network_policies`` mapping, so the sandbox refuses out-of-scope network
contact even when the command parser never sees the target. See
``docs/design/2026-11-03-roe-openshell-boundary.md`` for the boundary map.

The compilation is deterministic: the same machine RoE always renders the
same policy mapping and the same :attr:`CompiledRoePolicy.canonical_hash`,
which is how a provisioned sandbox proves that its installed policy
matches the engagement's RoE. The translation has no inference in it.

Fail-closed rules — compilation refuses (returns non-empty ``errors``)
whenever the kernel policy would be *wider* than the parser:

* an in-scope host rule (domain apex plus every subdomain), CIDR, or
  glob's match set covers a forbidden destination, a sensitive-TLD host,
  or an out-of-scope entry (the parser denies those hosts; a kernel allow
  rule must not admit them);
* an in-scope glob is not a leading single-label ``*.base`` or recursive
  ``**.base`` wildcard — the OpenShell host matcher's proven forms
  (``matches_domain_glob`` preserves the same label semantics);
* the RoE lists no in-scope entries (a deny-all network is legal but
  must be an explicit operator decision, mirroring
  ``build_engagement_roe``).

Ports and binaries are narrowed contracts, not approximations: the
legacy nftables path enforced hosts for *any* port and *any* process,
while an OpenShell endpoint pins ports and a rule pins binaries. Defaults
keep parity (``binaries: [{path: "**"}]`` permits any process) and operators narrow
them with ``DECEPTICON_OPENSHELL_ROE_PORTS`` /
``DECEPTICON_OPENSHELL_ROE_BINARIES``.

Kernel invariants carry part of the RoE by themselves: loopback,
link-local (``169.254.0.0/16``) and cloud-metadata destinations are
always refused upstream regardless of rules, which is why
``forbidden_destinations`` never renders as allow entries.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import logging
import os
import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from decepticon_core.types.roe import (
    MachineEnforcement,
    ScopeRule,
    matches_domain_glob,
    network_scope_pattern,
)

# Common web ports for pinned endpoint contracts. The parser is
# port-agnostic on hosts; the kernel endpoint pins ports, so this list is
# the documented residual narrowing. Extend via
# DECEPTICON_OPENSHELL_ROE_PORTS (comma-separated ints).
_DEFAULT_ROE_PORTS = ("80", "443", "8000", "8080", "8443")

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class CompiledRoePolicy:
    """A deterministic OpenShell policy compiled from a machine RoE.

    ``policy`` uses the OpenShell policy YAML key vocabulary
    (``filesystem_policy``/``network_policies``) so it can be handed to
    the gateway CLI or converted to the ``SandboxPolicy`` proto by the
    trusted resolver. ``canonical_hash`` is the sha256 over canonical
    JSON bytes of ``policy`` — the value admission binds to
    ``effective_policy_hash``. ``errors`` non-empty means refuse: the
    policy must not be installed.
    """

    policy: dict
    canonical_hash: str
    errors: tuple[str, ...]
    warnings: tuple[str, ...] = ()


def roe_ports() -> tuple[int, ...]:
    """Ports pinned on every compiled host/CIDR endpoint (sorted, deduped)."""
    raw = os.environ.get("DECEPTICON_OPENSHELL_ROE_PORTS")
    tokens = raw.split(",") if raw is not None else _DEFAULT_ROE_PORTS
    ports: set[int] = set()
    for token in tokens:
        token = token.strip()
        if not token:
            continue
        try:
            port = int(token)
        except ValueError as exc:
            raise ValueError(f"DECEPTICON_OPENSHELL_ROE_PORTS: invalid port {token!r}") from exc
        if not 1 <= port <= 65535:
            raise ValueError(f"DECEPTICON_OPENSHELL_ROE_PORTS: port {port} out of range")
        ports.add(port)
    return tuple(sorted(ports))


ANY_BINARY_GLOB = "**"


def roe_binaries() -> tuple[str, ...]:
    """Binary paths scoped on compiled rules.

    Defaults to the ``**`` glob (every process), matching the retired
    nftables path where every process was subject to the host allowlist.
    Verified live: an omitted or empty ``binaries`` field is NOT
    "any process" on the 0.1.6 runtime — it permits nothing (every
    connection is refused with "binary not allowed"), so the parity glob
    must be explicit. Set ``DECEPTICON_OPENSHELL_ROE_BINARIES`` to a
    comma-separated list of absolute paths (globs allowed) to adopt the
    kernel's binary×host scoping.
    """
    raw = os.environ.get("DECEPTICON_OPENSHELL_ROE_BINARIES")
    if raw is None:
        return (ANY_BINARY_GLOB,)
    return tuple(sorted({p.strip() for p in raw.split(",") if p.strip()}))


def _sensitive_tlds(rules: MachineEnforcement) -> tuple[str, ...]:
    return () if rules.allow_sensitive_tlds else ("gov", "mil", "edu", "int")


def _rule_covers_host(kind: str, pattern: str, host: str) -> bool:
    """Whether one rule's match set contains ``host`` (parser/kernel view).

    CIDR membership, the public ``matches_domain_glob`` for globs, apex plus
    every subdomain for plain host rules, and case-insensitive equality for IP
    literals. Host rules use the same domain semantics as the runtime parser.
    """
    target = host.rstrip(".").lower()
    if kind == "cidr":
        try:
            return ipaddress.ip_address(target) in ipaddress.ip_network(pattern, strict=False)
        except ValueError:
            return False
    if kind == "domain-glob":
        return matches_domain_glob(pattern.rstrip("."), target)
    normalized = pattern.rstrip(".").lower()
    if not normalized:
        return False
    if kind == "host":
        return target == normalized or target.endswith("." + normalized)
    return normalized == target


def _rule_ports(rule: ScopeRule) -> set[int]:
    """Ports an in-scope URL rule explicitly authorizes beyond the defaults."""
    pattern = rule.pattern
    if not pattern.lower().startswith(("http://", "https://")):
        return set()
    try:
        parsed = urlsplit(pattern)
        port = parsed.port
    except ValueError:
        return set()
    if port is None:
        return set()
    return {port}


def _in_scope_sections(
    rules: MachineEnforcement,
    errors: list[str],
) -> tuple[list[dict], list[dict]]:
    """Render in-scope rules into (host endpoints, hostless CIDR endpoints)."""
    host_endpoints: list[dict] = []
    seen_hosts: set[str] = set()
    cidr_endpoints: list[dict] = []
    ports = list(roe_ports())
    for rule in rules.in_scope:
        ports.extend(_rule_ports(rule))
    ports = sorted(set(ports))

    def add_host_endpoint(host: str) -> None:
        if host in seen_hosts:
            return
        seen_hosts.add(host)
        host_endpoints.append(
            {
                "host": host,
                "ports": ports,
                "protocol": "rest",
                "enforcement": "enforce",
                "access": "full",
            }
        )

    for rule in rules.in_scope:
        pattern = network_scope_pattern(rule)
        if pattern is None:
            errors.append(
                f"in_scope {rule.pattern!r}: URL form cannot become a network rule "
                "(malformed URL, missing hostname, invalid port, or non-host rule type)"
            )
            continue
        kind = rule.resolved_kind() if pattern == rule.pattern else "host"
        normalized = pattern.rstrip(".").lower()
        if kind == "host":
            if "*" in normalized or "?" in normalized:
                errors.append(
                    f"in_scope host {pattern!r}: wildcard characters require a "
                    "domain-glob rule"
                )
                continue
            if "." not in normalized:
                errors.append(
                    f"in_scope host {pattern!r}: single-label hosts have no "
                    "kernel-proven subdomain wildcard; provide a fully qualified domain"
                )
                continue
            # A plain host authorizes the apex and every subdomain. OpenShell's
            # ``**.base`` consumes one or more labels and never the apex, so
            # emit both endpoints to match the parser exactly.
            add_host_endpoint(normalized)
            add_host_endpoint(f"**.{normalized}")
        elif kind == "domain-glob":
            recursive = normalized.startswith("**.")
            single_label = normalized.startswith("*.")
            base = (
                normalized[3:]
                if recursive
                else normalized[2:]
                if single_label
                else ""
            )
            if recursive and base and "." not in base:
                errors.append(
                    f"in_scope glob {pattern!r}: recursive '**.base' requires a "
                    "multi-label base domain; TLD wildcards are not kernel-proven"
                )
                continue
            if not (
                (recursive or single_label)
                and base
                and "*" not in base
                and "?" not in base
            ):
                errors.append(
                    f"in_scope glob {pattern!r}: only leading '*.base' or recursive "
                    "'**.base' wildcards are kernel-proven; enumerate hosts or use "
                    "'*.base'/'**.base'"
                )
                continue
            add_host_endpoint(normalized)
        elif kind in ("cidr", "ip"):
            # Hostless allowlist rides the forward proxy; protocol: tcp
            # requires a DNS hostname and cannot represent IP scopes. The
            # endpoint still declares enforce/full metadata: hostless rules
            # overlap the rest endpoints' ports (they match any domain),
            # and the gateway validator rejects ambiguous overlaps with
            # conflicting enforcement metadata.
            cidr_endpoints.append(
                {
                    "ports": ports,
                    "allowed_ips": [pattern],
                    "enforcement": "enforce",
                    "access": "full",
                }
            )
        else:  # pragma: no cover - resolved_kind is closed over these values
            errors.append(f"in_scope {pattern!r}: unknown rule kind {kind!r}")
    return host_endpoints, cidr_endpoints


def _rule_identity(rule: ScopeRule, *, deny: bool = False) -> tuple[str, str] | None:
    pattern = network_scope_pattern(rule, deny=deny)
    if pattern is None:
        return None
    kind = rule.resolved_kind() if pattern == rule.pattern else "host"
    return kind, pattern.rstrip(".").lower()


def _label_pattern_matches(pattern: str, label: str) -> bool:
    regex = re.escape(pattern).replace(r"\*", ".+").replace(r"\?", ".")
    return re.fullmatch(regex, label, re.IGNORECASE) is not None


def _label_patterns_intersect(left: str, right: str) -> bool:
    if not left or not right:
        return False
    left_wild = any(char in left for char in "*?")
    right_wild = any(char in right for char in "*?")
    if not left_wild:
        return _label_pattern_matches(right, left)
    if not right_wild:
        return _label_pattern_matches(left, right)
    # Two wildcard labels: unknown grammar refuses conservatively (fail-closed).
    return True


def _glob_nfa(pattern: str) -> tuple[list[list[tuple[tuple[str, str], int]]], list[list[int]], int]:
    transitions: list[list[tuple[tuple[str, str], int]]] = [[]]
    epsilon: list[list[int]] = [[]]
    current = 0
    for label in pattern.split("."):
        if label == "**":
            loop = len(transitions)
            transitions.append([])
            epsilon.append([])
            after = len(transitions)
            transitions.append([])
            epsilon.append([])
            transitions[current].append((("any", ""), loop))
            transitions[loop].append((("any", ""), loop))
            epsilon[loop].append(after)
            current = after
        else:
            nxt = len(transitions)
            transitions.append([])
            epsilon.append([])
            transitions[current].append((("pat", label), nxt))
            current = nxt
    return transitions, epsilon, current


def _host_nfa(domain: str) -> tuple[list[list[tuple[tuple[str, str], int]]], list[list[int]], int]:
    labels = domain.split(".")
    transitions: list[list[tuple[tuple[str, str], int]]] = [[] for _ in range(len(labels) + 1)]
    epsilon: list[list[int]] = [[] for _ in range(len(labels) + 1)]
    # Arbitrary subdomain labels stay on state 0; the literal suffix walks
    # forward to the accepting state.
    transitions[0].append((("any", ""), 0))
    transitions[0].append((("lit", labels[0]), 1))
    for index in range(1, len(labels)):
        transitions[index].append((("lit", labels[index]), index + 1))
    return transitions, epsilon, len(labels)


def _symbols_intersect(left: tuple[str, str], right: tuple[str, str]) -> bool:
    left_kind, left_value = left
    right_kind, right_value = right
    if left_kind == "any" and right_kind == "any":
        return True
    if left_kind == "any":
        return bool(right_value)
    if right_kind == "any":
        return bool(left_value)
    if left_kind == "lit" and right_kind == "lit":
        return left_value == right_value
    if left_kind == "lit":
        return _label_pattern_matches(right_value, left_value)
    if right_kind == "lit":
        return _label_pattern_matches(left_value, right_value)
    return _label_patterns_intersect(left_value, right_value)


def _domain_languages_intersect(
    left: tuple[list[list[tuple[tuple[str, str], int]]], list[list[int]], int],
    right: tuple[list[list[tuple[tuple[str, str], int]]], list[list[int]], int],
) -> bool:
    def closures(
        nfa: tuple[list[list[tuple[tuple[str, str], int]]], list[list[int]], int],
    ) -> list[tuple[int, ...]]:
        transitions, epsilon, _ = nfa
        result: list[tuple[int, ...]] = []
        for start in range(len(transitions)):
            seen = {start}
            stack = [start]
            while stack:
                state = stack.pop()
                for nxt in epsilon[state]:
                    if nxt not in seen:
                        seen.add(nxt)
                        stack.append(nxt)
            result.append(tuple(sorted(seen)))
        return result

    left_transitions, _, left_accept = left
    right_transitions, _, right_accept = right
    left_closures = closures(left)
    right_closures = closures(right)
    visited = {
        (left_state, right_state)
        for left_state in left_closures[0]
        for right_state in right_closures[0]
    }
    stack = list(visited)
    while stack:
        left_state, right_state = stack.pop()
        if left_state == left_accept and right_state == right_accept:
            return True
        for left_symbol, left_next in left_transitions[left_state]:
            for right_symbol, right_next in right_transitions[right_state]:
                if not _symbols_intersect(left_symbol, right_symbol):
                    continue
                for next_left in left_closures[left_next]:
                    for next_right in right_closures[right_next]:
                        pair = (next_left, next_right)
                        if pair not in visited:
                            visited.add(pair)
                            stack.append(pair)
    return False


def _intersects(allow: tuple[str, str], deny: tuple[str, str]) -> bool:
    """Prove disjointness for compiled domain/wildcard/IP scope sets.

    Domain hosts are apex-plus-subdomains matches and globs may use recursive
    ``**`` labels; matching uses the same label languages as the parser and
    the OpenShell host matcher. Unknown IP/glob intersections refuse
    conservatively rather than sampling a pattern string as a concrete host.
    """
    ak, ap = allow
    dk, dp = deny
    if ak in ("ip", "cidr"):
        network = ipaddress.ip_network(ap, strict=False)
        if dk in ("ip", "cidr"):
            other = ipaddress.ip_network(dp, strict=False)
            return network.version == other.version and network.overlaps(other)
        if dk == "domain-glob":
            alphabet = "0123456789.*?" if network.version == 4 else "0123456789abcdef:*?"
            return all(char in alphabet for char in dp)
        try:
            return ipaddress.ip_address(dp) in network
        except ValueError:
            return False
    if ak == "host":
        if dk == "host":
            return _domain_languages_intersect(_host_nfa(ap), _host_nfa(dp))
        if dk == "domain-glob":
            return _domain_languages_intersect(_host_nfa(ap), _glob_nfa(dp))
        return _rule_covers_host(dk, dp, ap)
    if ak == "domain-glob":
        if dk in ("ip", "cidr"):
            # A numeric DNS wildcard can also match IP-literal targets.
            alphabet = (
                "0123456789.*?"
                if ipaddress.ip_network(dp, strict=False).version == 4
                else "0123456789abcdef:*?"
            )
            return all(char in alphabet for char in ap)
        if dk == "host":
            return _domain_languages_intersect(_host_nfa(dp), _glob_nfa(ap))
        if dk == "domain-glob":
            return _domain_languages_intersect(_glob_nfa(ap), _glob_nfa(dp))
    return True  # unknown grammar cannot establish a safe kernel superset


def _coverage_errors(rules: MachineEnforcement, errors: list[str]) -> None:
    """Reject nonempty intersections with parser-denied destination sets."""
    denied = [
        (f"forbidden {dest}", ScopeRule(pattern=dest), False)
        for dest in rules.effective_forbidden_destinations()
    ]
    denied.extend((f"out_of_scope {rule.pattern}", rule, True) for rule in rules.out_of_scope)
    for rule in rules.in_scope:
        allow = _rule_identity(rule)
        if allow is None:
            continue
        kind, pattern = allow
        if kind in ("host", "domain-glob"):
            for tld in _sensitive_tlds(rules):
                if pattern == tld or pattern.endswith("." + tld):
                    errors.append(f"in_scope {pattern!r} kernel-covers sensitive TLD .{tld}")
        for label, denied_rule, is_deny in denied:
            deny = _rule_identity(denied_rule, deny=is_deny)
            if deny is not None and _intersects(allow, deny):
                errors.append(
                    f"in_scope {pattern!r} kernel-covers {label}; "
                    "narrow the scope so the kernel is never wider than the parser"
                )


def _unenforced_control_warnings(rules: MachineEnforcement) -> list[str]:
    """RoE controls that no runtime component enforces any more.

    Network scope is enforced only by this compiled policy and time windows by
    TimeWindowMiddleware. Command patterns and request pacing/concurrency
    have no enforcer; they are reported, not silently dropped.
    """
    unenforced = [
        ("forbidden_command_patterns", bool(rules.forbidden_command_patterns)),
        ("max_concurrent_connections", bool(rules.max_concurrent_connections)),
        ("min_inter_request_delay_ms", bool(rules.min_inter_request_delay_ms)),
    ]
    return [
        f"machine_enforcement.{name} is set but not enforced; remove it"
        for name, present in unenforced
        if present
    ]


def compile_openshell_policy(rules: MachineEnforcement) -> CompiledRoePolicy:
    """Compile a machine RoE into the OpenShell sandbox policy mapping.

    Returns a :class:`CompiledRoePolicy`; callers must treat non-empty
    ``errors`` as fail-closed and never install the policy.
    """
    errors: list[str] = []
    if not rules.configured:
        errors.append(
            "machine RoE is not configured: a compiled kernel policy requires "
            "a materialized plan/roe.json machine_enforcement block"
        )
    if not rules.in_scope:
        errors.append(
            "in_scope is empty: a compiled kernel policy would deny all network "
            "egress; scope entries are required (explicit operator decision)"
        )
    _coverage_errors(rules, errors)
    host_endpoints, cidr_endpoints = _in_scope_sections(rules, errors)
    if errors:
        return CompiledRoePolicy(policy={}, canonical_hash="", errors=tuple(errors))

    binaries = [{"path": path} for path in roe_binaries()]
    rule: dict = {
        "name": "roe-in-scope",
        "endpoints": sorted(
            host_endpoints + cidr_endpoints,
            key=lambda ep: (ep.get("host") or ",".join(ep.get("allowed_ips", ())),),
        ),
    }
    rule["binaries"] = binaries
    policy: dict = {
        "version": 1,
        "filesystem_policy": {
            "include_workdir": True,
            # Sandbox runtime invariant: the tmux-based exec substrate needs
            # PTY allocation, which the default-deny filesystem policy blocks
            # at the seccomp-notify layer (verified live: /dev/ptmx and
            # /dev/tty EPERM without these; "create window failed: fork
            # failed: Permission denied" with them absent).
            "read_write": ["/dev/ptmx", "/dev/tty", "/dev/pts"],
        },
        "network_policies": {"roe_in_scope": rule},
    }
    canonical = json.dumps(policy, sort_keys=True, separators=(",", ":")).encode()
    digest = hashlib.sha256(canonical).hexdigest()
    warnings = tuple(_unenforced_control_warnings(rules))
    for message in warnings:
        log.warning("roe policy: %s", message)
    return CompiledRoePolicy(policy=policy, canonical_hash=digest, errors=(), warnings=warnings)


def sandbox_binding_digest(workspace_path: str, roe_hash: str, *, approval_hash: str) -> str:
    """Full SHA256 binding in label-safe base32; never truncate owner identity."""
    for digest in (roe_hash, approval_hash):
        if (
            not isinstance(digest, str)
            or len(digest) != 64
            or any(char not in "0123456789abcdef" for char in digest)
        ):
            raise ValueError("Full canonical policy and approval SHA256 required")
    identity = {
        "version": 1,
        "workspace": str(Path(workspace_path).resolve()),
        "policy": roe_hash,
        "approval": approval_hash,
    }
    canonical = json.dumps(identity, sort_keys=True, separators=(",", ":")).encode()
    return base64.b32encode(hashlib.sha256(canonical).digest()).decode().rstrip("=").lower()


def sandbox_name(workspace_path: str, roe_hash: str, *, approval_hash: str | None = None) -> str:
    """19-character locator, hashing the complete workspace/policy pair.

    The 70-bit locator is not authority. Admission must also verify the full
    256-bit binding label before and after reading policy/ACK. A locator
    collision fails closed; legacy names and unlabeled runtimes are retained,
    never adopted, renamed or deleted by this function.
    """
    return (
        "dcpt-"
        + sandbox_binding_digest(
            workspace_path,
            roe_hash,
            approval_hash=approval_hash if approval_hash is not None else roe_hash,
        )[:14]
    )
