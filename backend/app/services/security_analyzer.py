from typing import Any


SEVERITY_WEIGHTS = {
    "critical": 40,
    "high": 25,
    "medium": 15,
    "low": 7,
    "info": 0,
}

SENSITIVE_NAMES = {
    "password", "passwd", "secret", "token", "access_token",
    "refresh_token", "api_key", "apikey", "authorization",
    "client_secret", "private_key", "session_id",
}

METHODS_WITH_REQUEST_BODY = {"POST", "PUT", "PATCH"}


def _risk_level(score: int) -> str:
    if score >= 75:
        return "critical"
    if score >= 50:
        return "high"
    if score >= 25:
        return "medium"
    if score > 0:
        return "low"
    return "informational"


def _add_issue(
    issues: list,
    *,
    path: str,
    method: str,
    issue_type: str,
    severity: str,
    title: str,
    message: str,
    evidence: Any,
    recommendation: str,
    legacy_severity: str | None = None,
    scheme: str | None = None,
) -> None:
    issues.append({
        "path": path,
        "method": method,
        "type": issue_type,
        "severity": legacy_severity or severity,
        "risk_level": severity,
        "title": title,
        "message": message,
        "evidence": evidence,
        "recommendation": recommendation,
        "source": "openapi_contract_analysis",
        "runtime_verified": False,
        **({"scheme": scheme} if scheme is not None else {}),
    })


def _is_sensitive_name(value: Any) -> bool:
    if not isinstance(value, str):
        return False

    normalized = value.lower().replace("-", "_").replace(".", "_")
    parts = set(normalized.split("_"))

    return (
        normalized in SENSITIVE_NAMES
        or bool(parts.intersection(SENSITIVE_NAMES))
        or any(name in normalized for name in (
            "access_token",
            "refresh_token",
            "client_secret",
            "api_key",
        ))
    )


def _analyze_scheme(name: str, definition: dict, issues: list) -> dict:
    scheme_type = definition.get("type")
    scheme = definition.get("scheme")
    location = definition.get("in")

    summary = {
        "name": name,
        "type": scheme_type,
        "scheme": scheme,
        "location": location,
    }

    if scheme_type == "http" and str(scheme).lower() == "basic":
        _add_issue(
            issues,
            path="",
            method="",
            issue_type="http_basic_authentication",
            severity="high",
            title="HTTP Basic authentication configured",
            message=(
                "HTTP Basic authentication transmits credentials in a "
                "reversible encoding and requires strict transport security."
            ),
            evidence={"scheme_name": name, "definition": definition},
            recommendation=(
                "Prefer a modern authentication mechanism and enforce HTTPS."
            ),
        )

    if scheme_type == "apiKey" and location == "query":
        _add_issue(
            issues,
            path="",
            method="",
            issue_type="api_key_in_query",
            severity="medium",
            title="API key configured in query parameters",
            message=(
                "Query parameters may be recorded in browser history, "
                "proxy logs, analytics systems, and server logs."
            ),
            evidence={"scheme_name": name, "location": location},
            recommendation=(
                "Prefer an authorization header for API keys and avoid "
                "placing credentials in URLs."
            ),
        )

    if scheme_type == "http" and str(scheme).lower() == "bearer":
        if str(definition.get("bearerFormat", "")).lower() == "jwt":
            summary["token_format"] = "JWT"

    return summary


def analyze_security(contract: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(contract, dict):
        raise ValueError("Contract must be an object")

    schemes = contract.get("security_schemes", {})
    endpoints = contract.get("endpoints", [])

    if not isinstance(schemes, dict):
        schemes = {}

    if not isinstance(endpoints, list):
        endpoints = []

    issues: list[dict] = []
    scheme_summary = []

    for name, definition in schemes.items():
        if not isinstance(name, str) or not isinstance(definition, dict):
            continue

        scheme_summary.append(_analyze_scheme(name, definition, issues))

    endpoint_results = []

    for endpoint in endpoints:
        if not isinstance(endpoint, dict):
            continue

        path = endpoint.get("path", "")
        method = str(endpoint.get("method", "")).upper()

        security = endpoint.get("security", [])
        if not isinstance(security, list):
            security = []

        security_defined = endpoint.get("security_defined", False)

        referenced_schemes = set()
        required_scopes = set()

        for requirement in security:
            if not isinstance(requirement, dict):
                continue

            for scheme_name, scopes in requirement.items():
                referenced_schemes.add(scheme_name)

                if scheme_name not in schemes:
                    _add_issue(
                        issues,
                        path=path,
                        method=method,
                        issue_type="undefined_security_scheme",
                        severity="high",
                        title="Undefined security scheme",
                        message=(
                            f"Endpoint references security scheme "
                            f"'{scheme_name}', which is not defined."
                        ),
                        evidence={"scheme": scheme_name},
                        scheme=scheme_name,
                        recommendation=(
                            "Define the referenced scheme under "
                            "components.securitySchemes or correct its name."
                        ),
                        legacy_severity="error",
                    )
                    continue

                if isinstance(scopes, list):
                    required_scopes.update(
                        scope for scope in scopes
                        if isinstance(scope, str)
                    )

        if security:
            security_status = "protected"
        elif security_defined:
            security_status = "explicitly_public"

            _add_issue(
                issues,
                path=path,
                method=method,
                issue_type="explicitly_public_endpoint",
                severity="info",
                title="Public endpoint declared",
                message=(
                    "The OpenAPI contract explicitly declares "
                    "this endpoint as public."
                ),
                evidence={"security": security},
                recommendation=(
                    "Confirm that public access is intentional and "
                    "that sensitive resources are not exposed."
                ),
                legacy_severity="info",
            )
        else:
            security_status = "undocumented"

            _add_issue(
                issues,
                path=path,
                method=method,
                issue_type="no_declared_security",
                severity="medium",
                title="Security requirements not documented",
                message=(
                    "The OpenAPI contract does not specify security "
                    "requirements for this endpoint."
                ),
                evidence={"security_defined": security_defined},
                recommendation=(
                    "Document the intended authentication requirements "
                    "at the operation or document level."
                ),
                legacy_severity="warning",
            )

        parameters = endpoint.get("parameters", [])
        if not isinstance(parameters, list):
            parameters = []

        for parameter in parameters:
            if not isinstance(parameter, dict):
                continue

            parameter_name = parameter.get("name")
            parameter_location = parameter.get("in")
            schema = parameter.get("schema", {})

            if not isinstance(schema, dict):
                schema = {}

            if (
                _is_sensitive_name(parameter_name)
                and parameter_location == "query"
            ):
                _add_issue(
                    issues,
                    path=path,
                    method=method,
                    issue_type="sensitive_query_parameter",
                    severity="medium",
                    title="Sensitive parameter appears in URL",
                    message=(
                        f"Parameter '{parameter_name}' is declared as a "
                        "query parameter and may expose sensitive data "
                        "through URL logging or history."
                    ),
                    evidence={
                        "parameter": parameter_name,
                        "location": parameter_location,
                    },
                    recommendation=(
                        "Avoid transmitting credentials or secrets in URLs. "
                        "Use an appropriate request header or secure body."
                    ),
                )

            schema_type = schema.get("type")

            if schema_type == "string" and not any(
                key in schema for key in ("maxLength", "pattern", "enum")
            ):
                _add_issue(
                    issues,
                    path=path,
                    method=method,
                    issue_type="unconstrained_string_parameter",
                    severity="low",
                    title="String parameter has no documented constraints",
                    message=(
                        f"Parameter '{parameter_name}' has no documented "
                        "maximum length, pattern, or allowed-value list."
                    ),
                    evidence={
                        "parameter": parameter_name,
                        "location": parameter_location,
                        "schema": schema,
                    },
                    recommendation=(
                        "Define suitable length limits, patterns, or "
                        "allowed values where appropriate."
                    ),
                )

        request_body = endpoint.get("request_body")

        if (
            method in METHODS_WITH_REQUEST_BODY
            and isinstance(request_body, dict)
            and request_body.get("required") is not True
        ):
            _add_issue(
                issues,
                path=path,
                method=method,
                issue_type="optional_request_body",
                severity="low",
                title="Request body is not declared as required",
                message=(
                    "The operation accepts a request body that is not "
                    "marked as required in the contract."
                ),
                evidence={"request_body_required": False},
                recommendation=(
                    "If the operation requires a body, declare "
                    "requestBody.required as true."
                ),
            )

        endpoint_results.append({
            "path": path,
            "method": method,
            "security_status": security_status,
            "security_declared": security_defined,
            "security_schemes": sorted(referenced_schemes),
            "required_scopes": sorted(required_scopes),
        })

    # Calculate heuristic risk from non-informational findings.
    risk_score = min(
        100,
        sum(
            SEVERITY_WEIGHTS.get(issue["risk_level"], 0)
            for issue in issues
        ),
    )

    counts = {
        level: sum(
            issue["risk_level"] == level
            for issue in issues
        )
        for level in ("critical", "high", "medium", "low", "info")
    }

    return {
        "analyzer_version": "2.0.0",
        "scheme_count": len(scheme_summary),
        "schemes": scheme_summary,
        "endpoint_count": len(endpoint_results),
        "endpoints": endpoint_results,
        "issue_count": len(issues),
        "issues": issues,
        "risk_score": risk_score,
        "risk_level": _risk_level(risk_score),
        "severity_counts": counts,
        "analysis_metadata": {
            "source": "OpenAPI contract",
            "runtime_verified": False,
            "score_type": "heuristic",
            "score_limit": 100,
            "disclaimer": (
                "This analysis identifies potential weaknesses in API "
                "documentation. It does not execute requests, verify "
                "runtime controls, or prove exploitability."
            ),
        },
    }
