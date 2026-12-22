import pytest

from patchlint.engine import AuditEngine


@pytest.mark.parametrize(
    "target",
    [
        "",
        "ftp://example.test",
        "https://user:password@example.test",
        "https://example.test/#fragment",
        "https://example.test:70000",
    ],
)
def test_target_policy_rejects_unsafe_or_invalid_targets(target):
    with pytest.raises(ValueError):
        AuditEngine._normalize_target(target)


def test_target_policy_normalizes_host_only_input():
    assert AuditEngine._normalize_target(" example.test ") == "http://example.test"


@pytest.mark.parametrize(
    "kwargs",
    [
        {"timeout": 0},
        {"timeout": float("inf")},
        {"concurrency": 0},
        {"concurrency": 257},
    ],
)
def test_engine_rejects_out_of_policy_limits(kwargs):
    with pytest.raises(ValueError):
        AuditEngine(**kwargs)
