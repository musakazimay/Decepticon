import pytest

from decepticon_core.types.roe import MachineEnforcement, evaluate_target, matches_domain_glob


def test_bug_bounty_wildcard_allows_only_direct_subdomains() -> None:
    rules = MachineEnforcement.from_dict(
        {"in_scope": [{"target": "*.anduril.dev", "type": "domain-glob"}]}
    )

    assert evaluate_target("sentry.anduril.dev", rules).allow
    assert not evaluate_target("internal.sentry.anduril.dev", rules).allow


def test_bug_bounty_wildcard_does_not_expand_to_apex_or_lookalike() -> None:
    rules = MachineEnforcement.from_dict(
        {"in_scope": [{"target": "*.anduril.dev", "type": "domain-glob"}]}
    )

    assert not evaluate_target("anduril.dev", rules).allow
    assert not evaluate_target("internal.sentry.anduril.dev.evil.test", rules).allow
    assert not evaluate_target("evil-anduril.dev", rules).allow


def test_explicit_exclusion_overrides_direct_subdomain_wildcard() -> None:
    rules = MachineEnforcement.from_dict(
        {
            "in_scope": [
                {"target": "*.anduril.dev", "type": "domain-glob"},
            ],
            "out_of_scope": [
                {"target": "sentry.anduril.dev", "type": "host"},
            ],
        }
    )

    decision = evaluate_target("sentry.anduril.dev", rules)

    assert not decision.allow
    assert decision.reason_code == "OUT_OF_SCOPE"


def test_host_url_rule_matches_apex_and_all_subdomains_without_lookalikes() -> None:
    rules = MachineEnforcement.from_dict(
        {"mode": "enforce", "in_scope": [{"target": "https://decepticon.red/", "type": "auto"}]}
    )

    assert evaluate_target("decepticon.red", rules).allow
    assert evaluate_target("other.decepticon.red", rules).allow
    assert evaluate_target("deep.api.decepticon.red", rules).allow
    assert not evaluate_target("decepticon.red.evil.test", rules).allow
    assert not evaluate_target("notdecepticon.red", rules).allow


@pytest.mark.parametrize(
    "target",
    [
        "https://decepticon.red/admin",
        "https://decepticon.red/admin?next=1#frag",
        "https://user:pass@decepticon.red:8443/admin",
    ],
)
def test_path_port_credentials_url_authorizes_whole_host(target: str) -> None:
    rules = MachineEnforcement.from_dict(
        {"mode": "enforce", "in_scope": [{"target": target, "type": "auto"}]}
    )

    assert evaluate_target("decepticon.red", rules).allow
    assert evaluate_target("api.decepticon.red", rules).allow
    assert not evaluate_target("decepticon.red.evil.test", rules).allow


def test_malformed_url_or_invalid_port_is_not_in_scope() -> None:
    for target in ("http:///path", "http://decepticon.red:notaport/admin"):
        rules = MachineEnforcement.from_dict({"in_scope": [target]})
        assert not evaluate_target("decepticon.red", rules).allow


def test_plain_host_authorizes_apex_and_every_subdomain() -> None:
    rules = MachineEnforcement.from_dict({"in_scope": ["example.com"]})
    for host in ("example.com", "EXAMPLE.COM.", "api.example.com", "deep.api.example.com"):
        assert evaluate_target(host, rules).allow, host
    for host in ("notexample.com", "example.com.evil.test", "example.org"):
        assert not evaluate_target(host, rules).allow, host


def test_root_url_exclusion_overrides_host_allow_rule() -> None:
    rules = MachineEnforcement.from_dict(
        {
            "in_scope": [{"target": "decepticon.red", "type": "host"}],
            "out_of_scope": [{"target": "https://decepticon.red/", "type": "auto"}],
        }
    )

    assert evaluate_target("decepticon.red", rules).reason_code == "OUT_OF_SCOPE"
    assert evaluate_target("api.decepticon.red", rules).reason_code == "OUT_OF_SCOPE"


def test_path_url_exclusion_denies_whole_host() -> None:
    rules = MachineEnforcement.from_dict(
        {
            "in_scope": ["decepticon.red"],
            "out_of_scope": [{"target": "https://decepticon.red/admin", "type": "auto"}],
        }
    )

    assert evaluate_target("decepticon.red", rules).reason_code == "OUT_OF_SCOPE"
    assert evaluate_target("api.decepticon.red", rules).reason_code == "OUT_OF_SCOPE"


@pytest.mark.parametrize(
    ("pattern", "host", "allowed"),
    [
        ("*.example.com", "api.example.com", True),
        ("*.example.com", "API.EXAMPLE.COM", True),
        ("*.example.com", "example.com", False),
        ("*.example.com", "a.b.example.com", False),
        ("*.example.com", ".example.com", False),
        ("*.example.com", "api.example.com.evil.test", False),
        ("**.example.com", "api.example.com", True),
        ("**.example.com", "a.b.example.com", True),
        ("**.example.com", "example.com", False),
        ("**.example.com", "notexample.com", False),
        ("**.example.com", "api.example.com.evil.test", False),
        ("?.example.com", "a.example.com", True),
        ("?.example.com", "ab.example.com", False),
        ("?.example.com", "..example.com", False),
    ],
)
def test_domain_globs_respect_label_boundaries(pattern: str, host: str, allowed: bool) -> None:
    assert matches_domain_glob(pattern, host) is allowed


def test_deeper_host_requires_explicit_scope() -> None:
    rules = MachineEnforcement.from_dict({"in_scope": ["*.example.com", "a.b.example.com"]})
    assert evaluate_target("a.b.example.com", rules).allow
    assert evaluate_target("x.a.b.example.com", rules).allow
    assert not evaluate_target("c.b.example.com", rules).allow


def test_exclusion_wildcard_has_the_same_depth_limit() -> None:
    rules = MachineEnforcement.from_dict(
        {
            "in_scope": ["a.example.com", "a.b.example.com"],
            "out_of_scope": ["*.example.com"],
        }
    )
    assert evaluate_target("a.example.com", rules).reason_code == "OUT_OF_SCOPE"
    assert evaluate_target("a.b.example.com", rules).allow
    assert evaluate_target("x.a.b.example.com", rules).allow
