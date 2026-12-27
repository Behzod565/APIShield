import hashlib
import json


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


def _endpoint_map(contract):
    result = {}
    for endpoint in contract.get("endpoints", []):
        method = str(endpoint.get("method", "")).upper()
        path = endpoint.get("path", "")
        if method and path:
            result[(method, path)] = endpoint
    return result


def _security_signature(endpoint):
    # Preserve OpenAPI semantics: each requirement object is an AND group;
    # separate objects are OR alternatives.
    security = endpoint.get("security") or []
    return _canonical(security)


def _parameter_signature(endpoint):
    parameters = endpoint.get("parameters") or []
    normalized = []
    for parameter in parameters:
        if isinstance(parameter, dict):
            normalized.append({
                "name": parameter.get("name"),
                "in": parameter.get("in"),
                "required": bool(parameter.get("required", False)),
                "schema": parameter.get("schema"),
            })
    return _canonical(sorted(normalized, key=lambda p: (
        str(p.get("in")), str(p.get("name"))
    )))


def compare_contracts(previous, current):
    old = _endpoint_map(previous)
    new = _endpoint_map(current)

    old_keys = set(old)
    new_keys = set(new)

    added = []
    removed = []
    security_changes = []
    parameter_changes = []

    for method, path in sorted(new_keys - old_keys):
        added.append({"method": method, "path": path})

    for method, path in sorted(old_keys - new_keys):
        removed.append({"method": method, "path": path})

    for key in sorted(old_keys & new_keys):
        before = old[key]
        after = new[key]
        method, path = key

        if _security_signature(before) != _security_signature(after):
            security_changes.append({
                "method": method,
                "path": path,
                "before": before.get("security") or [],
                "after": after.get("security") or [],
                "before_security_defined": before.get("security_defined", False),
                "after_security_defined": after.get("security_defined", False),
            })

        if _parameter_signature(before) != _parameter_signature(after):
            parameter_changes.append({
                "method": method,
                "path": path,
                "before": before.get("parameters") or [],
                "after": after.get("parameters") or [],
            })

    # These are review signals, not automatic vulnerability verdicts.
    review_items = []
    for item in removed:
        review_items.append({
            **item,
            "change": "endpoint_removed",
            "severity": "info",
            "requires_review": True,
        })
    for item in security_changes:
        review_items.append({
            "method": item["method"],
            "path": item["path"],
            "change": "security_requirement_changed",
            "severity": "high",
            "requires_review": True,
        })
    for item in parameter_changes:
        review_items.append({
            "method": item["method"],
            "path": item["path"],
            "change": "parameters_changed",
            "severity": "medium",
            "requires_review": True,
        })

    return {
        "previous_endpoint_count": len(old),
        "current_endpoint_count": len(new),
        "added_endpoints": added,
        "removed_endpoints": removed,
        "security_changes": security_changes,
        "parameter_changes": parameter_changes,
        "review_items": review_items,
        "summary": {
            "added": len(added),
            "removed": len(removed),
            "security_changed": len(security_changes),
            "parameters_changed": len(parameter_changes),
            "review_required": len(review_items),
        },
        "comparison_type": "openapi_contract_diff",
        "live_api_test_performed": False,
    }


def hash_contract(content):
    return hashlib.sha256(content.encode("utf-8")).hexdigest()
