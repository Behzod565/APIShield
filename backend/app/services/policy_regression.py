from backend.app.services.contract_comparator import compare_contracts

SUPPORTED_POLICY_TYPES = {
    "role_access",
    "tenant_isolation",
    "resource_ownership",
}


def _policy_summary(policy):
    policy_type = policy.get("policy_type") or policy.get("type")
    config = policy.get("config") or {}

    requirements = {
        "role_access": ("allowed_roles", list),
        "tenant_isolation": ("tenant_field", str),
        "resource_ownership": ("owner_field", str),
    }

    requirement = requirements.get(policy_type)
    valid = False

    if requirement:
        field, expected_type = requirement
        value = config.get(field)
        valid = isinstance(value, expected_type) and bool(value)

    enabled = policy.get("enabled", True)

    if policy_type not in SUPPORTED_POLICY_TYPES:
        reason = "Unsupported policy type."
    elif not valid:
        reason = "Missing or invalid policy configuration."
    elif not enabled:
        reason = "Policy is disabled."
    else:
        reason = "Runtime identity and resource context are unavailable."

    return {
        "policy_id": policy.get("id"),
        "name": policy.get("name"),
        "policy_type": policy_type,
        "enabled": enabled,
        "configuration_valid": valid,
        "status": "UNVERIFIED",
        "reason": reason,
        "runtime_evaluation_performed": False,
    }


def analyze_policy_regression(previous, current, policies):
    comparison = compare_contracts(previous, current)
    inventory = [_policy_summary(policy) for policy in policies]

    available_types = sorted({
        item["policy_type"]
        for item in inventory
        if item["policy_type"] in SUPPORTED_POLICY_TYPES
    })

    findings = []

    for change in comparison["review_items"]:
        findings.append({
            "method": change["method"],
            "path": change["path"],
            "change": change["change"],
            "severity": change["severity"],
            "requires_review": True,
            "available_policy_types": available_types,
            "policy_verification": "UNVERIFIED",
        })

    previous_keys = {
        (str(e.get("method", "")).upper(), e.get("path"))
        for e in previous.get("endpoints", [])
    }

    for endpoint in current.get("endpoints", []):
        key = (
            str(endpoint.get("method", "")).upper(),
            endpoint.get("path"),
        )

        if key not in previous_keys and not endpoint.get("security"):
            findings.append({
                "method": key[0],
                "path": key[1],
                "change": "new_endpoint_without_documented_security",
                "severity": "high",
                "requires_review": True,
                "available_policy_types": available_types,
                "policy_verification": "UNVERIFIED",
            })

    return {
        "comparison": comparison,
        "policy_inventory": inventory,
        "policy_summary": {
            "total": len(inventory),
            "enabled": sum(p["enabled"] for p in inventory),
            "configuration_valid": sum(
                p["configuration_valid"] for p in inventory
            ),
            "runtime_verified": 0,
            "unverified": len(inventory),
        },
        "regression_findings": findings,
        "regression_summary": {
            "findings": len(findings),
            "high": sum(f["severity"] == "high" for f in findings),
            "medium": sum(f["severity"] == "medium" for f in findings),
            "info": sum(f["severity"] == "info" for f in findings),
            "requires_review": len(findings),
        },
        "verification": {
            "contract_comparison_performed": True,
            "saved_policies_loaded": True,
            "runtime_policy_evaluation_performed": False,
            "live_api_test_performed": False,
        },
    }
