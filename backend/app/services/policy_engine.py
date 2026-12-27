from typing import Any


VALID_POLICY_TYPES = {
    "role_access",
    "tenant_isolation",
    "resource_ownership",
}

VALID_OPERATORS = {
    "equals",
    "not_equals",
    "in",
    "not_in",
}


class PolicyValidationError(ValueError):
    pass


def validate_policy(policy: dict[str, Any]) -> None:
    if not isinstance(policy, dict):
        raise PolicyValidationError("Policy must be an object")

    required = {"id", "name", "type", "enabled"}

    if not required.issubset(policy):
        raise PolicyValidationError("Missing required policy fields")

    if not isinstance(policy["id"], str) or not policy["id"].strip():
        raise PolicyValidationError("Policy ID must be a non-empty string")

    if not isinstance(policy["name"], str) or not policy["name"].strip():
        raise PolicyValidationError("Policy name must be a non-empty string")

    if policy["type"] not in VALID_POLICY_TYPES:
        raise PolicyValidationError("Unsupported policy type")

    if not isinstance(policy["enabled"], bool):
        raise PolicyValidationError("Policy enabled must be a boolean")

    if policy["type"] == "role_access":
        if not isinstance(policy.get("allowed_roles"), list):
            raise PolicyValidationError("allowed_roles must be a list")

    if policy["type"] == "tenant_isolation":
        if not isinstance(policy.get("tenant_field"), str):
            raise PolicyValidationError("tenant_field must be a string")

    if policy["type"] == "resource_ownership":
        if not isinstance(policy.get("owner_field"), str):
            raise PolicyValidationError("owner_field must be a string")


def evaluate_policy(
    policy: dict[str, Any],
    context: dict[str, Any],
) -> dict[str, Any]:
    validate_policy(policy)

    if not isinstance(context, dict):
        raise PolicyValidationError("Evaluation context must be an object")

    result = {
        "policy_id": policy["id"],
        "policy_name": policy["name"],
        "policy_type": policy["type"],
        "status": "UNVERIFIED",
        "reason": "",
        "evidence": {},
    }

    if not policy["enabled"]:
        result["reason"] = "Policy is disabled"
        return result

    if policy["type"] == "role_access":
        role = context.get("user_role")
        allowed_roles = policy["allowed_roles"]

        if role is None:
            result["reason"] = "User role is missing"
            return result

        passed = role in allowed_roles

        result["status"] = "PASS" if passed else "FAIL"
        result["reason"] = (
            "User role is permitted"
            if passed
            else "User role is not permitted"
        )
        result["evidence"] = {
            "actual_role": role,
            "allowed_roles": allowed_roles,
        }

    elif policy["type"] == "tenant_isolation":
        tenant_field = policy["tenant_field"]
        user_tenant = context.get("user_tenant_id")
        resource_tenant = context.get(tenant_field)

        if user_tenant is None or resource_tenant is None:
            result["reason"] = "Tenant context is incomplete"
            return result

        passed = user_tenant == resource_tenant

        result["status"] = "PASS" if passed else "FAIL"
        result["reason"] = (
            "Resource belongs to the user's tenant"
            if passed
            else "Cross-tenant access detected"
        )
        result["evidence"] = {
            "user_tenant_id": user_tenant,
            "resource_tenant_id": resource_tenant,
        }

    elif policy["type"] == "resource_ownership":
        owner_field = policy["owner_field"]
        user_id = context.get("user_id")
        resource_owner = context.get(owner_field)

        if user_id is None or resource_owner is None:
            result["reason"] = "Ownership context is incomplete"
            return result

        passed = user_id == resource_owner

        result["status"] = "PASS" if passed else "FAIL"
        result["reason"] = (
            "User owns the resource"
            if passed
            else "Resource ownership mismatch"
        )
        result["evidence"] = {
            "user_id": user_id,
            "resource_owner_id": resource_owner,
        }

    return result


def evaluate_policies(
    policies: list[dict[str, Any]],
    context: dict[str, Any],
) -> dict[str, Any]:
    results = []

    for policy in policies:
        results.append(evaluate_policy(policy, context))

    counts = {
        status: sum(
            result["status"] == status for result in results
        )
        for status in ("PASS", "FAIL", "UNVERIFIED")
    }

    return {
        "total": len(results),
        "passed": counts["PASS"],
        "failed": counts["FAIL"],
        "unverified": counts["UNVERIFIED"],
        "results": results,
        "overall_status": (
            "FAIL" if counts["FAIL"]
            else "UNVERIFIED" if counts["UNVERIFIED"]
            else "PASS"
        ),
    }
