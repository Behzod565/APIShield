import hashlib
import json
from typing import Any


def _stable_id(method: str, path: str, security: Any) -> str:
    canonical = json.dumps(
        security,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    raw = f"{method.upper()}:{path}:{canonical}"
    return "openapi-" + hashlib.sha256(raw.encode()).hexdigest()[:16]


def _normalize_requirements(security: Any) -> list[dict]:
    """
    OpenAPI semantics:
    - Separate requirement objects are alternatives (OR).
    - Multiple schemes inside one object are required together (AND).
    """
    if not isinstance(security, list):
        return []

    alternatives = []

    for requirement in security:
        if not isinstance(requirement, dict):
            continue

        schemes = {}
        for name, scopes in sorted(requirement.items()):
            if not isinstance(name, str):
                continue

            schemes[name] = sorted(
                scope for scope in scopes
                if isinstance(scope, str)
            ) if isinstance(scopes, list) else []

        alternatives.append({"schemes": schemes})

    return alternatives


def map_openapi_to_policy_suggestions(
    contract: dict[str, Any],
    analysis: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """
    Generate reviewable recommendations from OpenAPI documentation.

    Suggestions are intentionally not executable policies. An OpenAPI
    contract documents intended security behavior; it does not prove
    runtime enforcement.
    """
    if not isinstance(contract, dict):
        raise ValueError("Contract must be an object")

    endpoints = contract.get("endpoints", [])
    if not isinstance(endpoints, list):
        raise ValueError("Contract endpoints must be a list")

    analysis_endpoints = {}
    issues_by_endpoint = {}

    if isinstance(analysis, dict):
        for item in analysis.get("endpoints", []):
            if isinstance(item, dict):
                key = (
                    str(item.get("method", "")).upper(),
                    str(item.get("path", "")),
                )
                analysis_endpoints[key] = item

        for issue in analysis.get("issues", []):
            if isinstance(issue, dict):
                key = (
                    str(issue.get("method", "")).upper(),
                    str(issue.get("path", "")),
                )
                issues_by_endpoint.setdefault(key, []).append(issue)

    suggestions = []

    for endpoint in endpoints:
        if not isinstance(endpoint, dict):
            continue

        method = str(endpoint.get("method", "")).upper()
        path = str(endpoint.get("path", ""))

        if not method or not path:
            continue

        security = endpoint.get("security", [])
        if not isinstance(security, list):
            security = []

        analysis_endpoint = analysis_endpoints.get((method, path), {})
        security_status = analysis_endpoint.get("security_status")

        if security_status not in {
            "protected",
            "explicitly_public",
            "undocumented",
        }:
            security_status = (
                "protected" if security
                else "explicitly_public"
                if endpoint.get("security_defined") is True
                else "undocumented"
            )

        alternatives = _normalize_requirements(security)

        if security_status == "protected":
            suggestion_type = "authentication_requirement"
            severity = "review"
            title = f"Review authentication for {method} {path}"
            recommendation = (
                "Verify that the documented authentication alternatives "
                "are enforced by the implementation."
            )
        elif security_status == "explicitly_public":
            suggestion_type = "public_access_review"
            severity = "info"
            title = f"Confirm public access for {method} {path}"
            recommendation = (
                "Confirm that this endpoint is intentionally public and "
                "does not expose organization-specific resources."
            )
        else:
            suggestion_type = "missing_security_documentation"
            severity = "warning"
            title = f"Document security for {method} {path}"
            recommendation = (
                "Specify the intended security requirements in the "
                "OpenAPI operation or at the document level."
            )

        suggestions.append({
            "suggestion_id": _stable_id(method, path, security),
            "method": method,
            "path": path,
            "operation_id": endpoint.get("operation_id"),
            "title": title,
            "suggestion_type": suggestion_type,
            "security_status": security_status,
            "severity": severity,
            "security_alternatives": alternatives,
            "referenced_schemes": sorted({
                name
                for alternative in alternatives
                for name in alternative["schemes"]
            }),
            "issues": issues_by_endpoint.get((method, path), []),
            "recommendation": recommendation,
            "requires_human_review": True,
            "executable": False,
        })

    counts = {
        "authentication_requirement": 0,
        "public_access_review": 0,
        "missing_security_documentation": 0,
    }

    for suggestion in suggestions:
        counts[suggestion["suggestion_type"]] += 1

    return {
        "total": len(suggestions),
        "counts": counts,
        "suggestions": suggestions,
        "execution_supported": False,
        "disclaimer": (
            "Suggestions are derived from API documentation. "
            "They do not verify runtime security or prove that "
            "the API enforces these requirements."
        ),
    }
