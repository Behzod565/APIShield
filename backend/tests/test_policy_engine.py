import pytest

from backend.app.services.policy_engine import (
    PolicyValidationError,
    evaluate_policy,
    evaluate_policies,
    validate_policy,
)


def test_role_access_passes():
    policy = {
        "id": "role-1",
        "name": "Admin access",
        "type": "role_access",
        "enabled": True,
        "allowed_roles": ["admin", "owner"],
    }

    result = evaluate_policy(policy, {"user_role": "admin"})

    assert result["status"] == "PASS"


def test_role_access_fails():
    policy = {
        "id": "role-2",
        "name": "Admin only",
        "type": "role_access",
        "enabled": True,
        "allowed_roles": ["admin"],
    }

    result = evaluate_policy(policy, {"user_role": "member"})

    assert result["status"] == "FAIL"


def test_missing_role_is_unverified():
    policy = {
        "id": "role-3",
        "name": "Admin only",
        "type": "role_access",
        "enabled": True,
        "allowed_roles": ["admin"],
    }

    result = evaluate_policy(policy, {})

    assert result["status"] == "UNVERIFIED"


def test_tenant_isolation_passes():
    policy = {
        "id": "tenant-1",
        "name": "Tenant boundary",
        "type": "tenant_isolation",
        "enabled": True,
        "tenant_field": "organization_id",
    }

    result = evaluate_policy(
        policy,
        {
            "user_tenant_id": "org-1",
            "organization_id": "org-1",
        },
    )

    assert result["status"] == "PASS"


def test_cross_tenant_access_fails():
    policy = {
        "id": "tenant-2",
        "name": "Tenant boundary",
        "type": "tenant_isolation",
        "enabled": True,
        "tenant_field": "organization_id",
    }

    result = evaluate_policy(
        policy,
        {
            "user_tenant_id": "org-1",
            "organization_id": "org-2",
        },
    )

    assert result["status"] == "FAIL"


def test_resource_ownership_passes():
    policy = {
        "id": "owner-1",
        "name": "Resource ownership",
        "type": "resource_ownership",
        "enabled": True,
        "owner_field": "owner_id",
    }

    result = evaluate_policy(
        policy,
        {"user_id": "user-1", "owner_id": "user-1"},
    )

    assert result["status"] == "PASS"


def test_resource_ownership_fails():
    policy = {
        "id": "owner-2",
        "name": "Resource ownership",
        "type": "resource_ownership",
        "enabled": True,
        "owner_field": "owner_id",
    }

    result = evaluate_policy(
        policy,
        {"user_id": "user-1", "owner_id": "user-2"},
    )

    assert result["status"] == "FAIL"


def test_disabled_policy_is_unverified():
    policy = {
        "id": "disabled-1",
        "name": "Disabled policy",
        "type": "role_access",
        "enabled": False,
        "allowed_roles": ["admin"],
    }

    result = evaluate_policy(policy, {"user_role": "admin"})

    assert result["status"] == "UNVERIFIED"


def test_invalid_policy_is_rejected():
    with pytest.raises(PolicyValidationError):
        validate_policy({
            "id": "invalid",
            "name": "Invalid",
            "type": "unknown",
            "enabled": True,
        })


def test_multiple_policies_are_evaluated():
    policies = [
        {
            "id": "role-1",
            "name": "Role",
            "type": "role_access",
            "enabled": True,
            "allowed_roles": ["admin"],
        },
        {
            "id": "tenant-1",
            "name": "Tenant",
            "type": "tenant_isolation",
            "enabled": True,
            "tenant_field": "organization_id",
        },
    ]

    result = evaluate_policies(
        policies,
        {
            "user_role": "admin",
            "user_tenant_id": "org-1",
            "organization_id": "org-2",
        },
    )

    assert result["total"] == 2
    assert result["passed"] == 1
    assert result["failed"] == 1
    assert result["overall_status"] == "FAIL"
