from types import SimpleNamespace

from backend.app.services.verification_engine import evaluate_verification_batch


def policy(uid="p1", enabled=True, policy_type="role_access", config=None):
    return SimpleNamespace(
        policy_uid=uid,
        name="Test policy",
        policy_type=policy_type,
        enabled=enabled,
        config=config or {},
    )


def test_missing_context_is_unverified():
    result = evaluate_verification_batch([policy()], {})
    assert result["status"] == "UNVERIFIED"
    assert result["unverified"] == 1


def test_disabled_policy_is_unverified():
    result = evaluate_verification_batch([policy(enabled=False)], {"p1": {}})
    assert result["results"][0]["status"] == "UNVERIFIED"


def test_empty_policy_batch():
    result = evaluate_verification_batch([], {})
    assert result["total"] == 0
    assert result["status"] == "PASS"


def test_context_simulation_never_claims_live_test():
    result = evaluate_verification_batch([policy()], {"p1": {}})
    assert result["live_api_test_performed"] is False
    assert result["execution_type"] == "context_simulation"
