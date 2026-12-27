from backend.app.services.policy_regression import analyze_policy_regression


def endpoint(method="GET", path="/items", security=None):
    return {
        "method": method,
        "path": path,
        "security": security or [],
        "security_defined": security is not None,
        "parameters": [],
    }


def test_valid_role_policy_is_not_runtime_verified():
    result = analyze_policy_regression(
        {"endpoints": [endpoint()]},
        {"endpoints": [endpoint()]},
        [{
            "id": "p1",
            "name": "Admin access",
            "policy_type": "role_access",
            "enabled": True,
            "config": {"allowed_roles": ["admin"]},
        }],
    )
    assert result["policy_inventory"][0]["configuration_valid"]
    assert result["policy_inventory"][0]["status"] == "UNVERIFIED"
    assert result["policy_summary"]["runtime_verified"] == 0


def test_invalid_policy_configuration():
    result = analyze_policy_regression(
        {"endpoints": []},
        {"endpoints": []},
        [{
            "id": "p1",
            "name": "Tenant",
            "policy_type": "tenant_isolation",
            "enabled": True,
            "config": {},
        }],
    )
    assert not result["policy_inventory"][0]["configuration_valid"]


def test_disabled_policy_is_unverified():
    result = analyze_policy_regression(
        {"endpoints": []},
        {"endpoints": []},
        [{
            "id": "p1",
            "name": "Ownership",
            "policy_type": "resource_ownership",
            "enabled": False,
            "config": {"owner_field": "owner_id"},
        }],
    )
    assert result["policy_inventory"][0]["status"] == "UNVERIFIED"


def test_new_endpoint_without_security_is_flagged():
    result = analyze_policy_regression(
        {"endpoints": []},
        {"endpoints": [endpoint("POST", "/payments")]},
        [],
    )
    assert result["regression_findings"][0]["change"] == (
        "new_endpoint_without_documented_security"
    )


def test_new_protected_endpoint_is_not_flagged():
    result = analyze_policy_regression(
        {"endpoints": []},
        {"endpoints": [endpoint("POST", "/payments", [{"BearerAuth": []}])]},
        [],
    )
    assert result["regression_findings"] == []


def test_security_change_is_reported():
    result = analyze_policy_regression(
        {"endpoints": [endpoint(security=[{"BearerAuth": []}])]},
        {"endpoints": [endpoint()]},
        [],
    )
    assert result["comparison"]["summary"]["security_changed"] == 1
    assert result["verification"]["live_api_test_performed"] is False


def test_all_policy_types_are_recognized():
    policies = [
        {"id": "1", "name": "Roles", "policy_type": "role_access",
         "enabled": True, "config": {"allowed_roles": ["admin"]}},
        {"id": "2", "name": "Tenant", "policy_type": "tenant_isolation",
         "enabled": True, "config": {"tenant_field": "tenant_id"}},
        {"id": "3", "name": "Owner", "policy_type": "resource_ownership",
         "enabled": True, "config": {"owner_field": "user_id"}},
    ]
    result = analyze_policy_regression(
        {"endpoints": []}, {"endpoints": []}, policies
    )
    assert result["policy_summary"]["configuration_valid"] == 3
    assert result["policy_summary"]["runtime_verified"] == 0
