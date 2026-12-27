from backend.app.services.openapi_policy_mapper import (
    map_openapi_to_policy_suggestions,
)


def make_contract(endpoints, schemes=None):
    return {
        "title": "Test API",
        "security_schemes": schemes or {},
        "endpoint_count": len(endpoints),
        "endpoints": endpoints,
    }


def endpoint(path, method="GET", security=None, defined=False):
    return {
        "path": path,
        "method": method,
        "operation_id": None,
        "security": security or [],
        "security_defined": defined,
    }


def test_protected_endpoint_generates_authentication_suggestion():
    contract = make_contract([
        endpoint("/users", security=[{"bearerAuth": []}], defined=True)
    ])
    result = map_openapi_to_policy_suggestions(contract)

    suggestion = result["suggestions"][0]
    assert suggestion["suggestion_type"] == "authentication_requirement"
    assert suggestion["security_status"] == "protected"
    assert suggestion["referenced_schemes"] == ["bearerAuth"]
    assert suggestion["executable"] is False


def test_explicitly_public_endpoint_generates_review_suggestion():
    contract = make_contract([
        endpoint("/health", defined=True)
    ])
    result = map_openapi_to_policy_suggestions(contract)

    suggestion = result["suggestions"][0]
    assert suggestion["suggestion_type"] == "public_access_review"
    assert suggestion["severity"] == "info"


def test_undocumented_endpoint_generates_warning():
    contract = make_contract([endpoint("/accounts")])
    result = map_openapi_to_policy_suggestions(contract)

    suggestion = result["suggestions"][0]
    assert suggestion["suggestion_type"] == "missing_security_documentation"
    assert suggestion["severity"] == "warning"


def test_oauth_scopes_are_preserved():
    contract = make_contract([
        endpoint(
            "/reports",
            security=[{"oauth": ["reports:read", "reports:write"]}],
            defined=True,
        )
    ])
    result = map_openapi_to_policy_suggestions(contract)

    alternatives = result["suggestions"][0]["security_alternatives"]
    assert alternatives == [
        {"schemes": {"oauth": ["reports:read", "reports:write"]}}
    ]


def test_security_alternatives_preserve_or_semantics():
    contract = make_contract([
        endpoint(
            "/users",
            security=[
                {"bearerAuth": []},
                {"apiKeyAuth": []},
            ],
            defined=True,
        )
    ])
    result = map_openapi_to_policy_suggestions(contract)

    alternatives = result["suggestions"][0]["security_alternatives"]
    assert len(alternatives) == 2
    assert alternatives[0]["schemes"] == {"bearerAuth": []}
    assert alternatives[1]["schemes"] == {"apiKeyAuth": []}


def test_multiple_schemes_in_one_requirement_preserve_and_semantics():
    contract = make_contract([
        endpoint(
            "/admin",
            security=[{"bearerAuth": [], "apiKeyAuth": []}],
            defined=True,
        )
    ])
    result = map_openapi_to_policy_suggestions(contract)

    alternatives = result["suggestions"][0]["security_alternatives"]
    assert len(alternatives) == 1
    assert set(alternatives[0]["schemes"]) == {
        "bearerAuth",
        "apiKeyAuth",
    }


def test_undefined_scheme_issue_is_attached_to_suggestion():
    contract = make_contract([
        endpoint("/users", security=[{"missingAuth": []}], defined=True)
    ])
    analysis = {
        "endpoints": [{
            "path": "/users",
            "method": "GET",
            "security_status": "protected",
        }],
        "issues": [{
            "path": "/users",
            "method": "GET",
            "type": "undefined_security_scheme",
            "scheme": "missingAuth",
        }],
    }

    result = map_openapi_to_policy_suggestions(contract, analysis)
    assert result["suggestions"][0]["issues"][0]["type"] == (
        "undefined_security_scheme"
    )


def test_suggestion_ids_are_stable():
    contract = make_contract([
        endpoint("/users", security=[{"bearerAuth": []}], defined=True)
    ])

    first = map_openapi_to_policy_suggestions(contract)
    second = map_openapi_to_policy_suggestions(contract)

    assert (
        first["suggestions"][0]["suggestion_id"]
        == second["suggestions"][0]["suggestion_id"]
    )


def test_different_endpoints_have_different_ids():
    contract = make_contract([
        endpoint("/users", security=[{"bearerAuth": []}], defined=True),
        endpoint("/orders", security=[{"bearerAuth": []}], defined=True),
    ])
    result = map_openapi_to_policy_suggestions(contract)

    ids = [item["suggestion_id"] for item in result["suggestions"]]
    assert len(set(ids)) == 2


def test_empty_contract_returns_zero_suggestions():
    result = map_openapi_to_policy_suggestions(make_contract([]))
    assert result["total"] == 0
    assert result["suggestions"] == []


def test_invalid_contract_type_is_rejected():
    import pytest

    with pytest.raises(ValueError, match="Contract must be an object"):
        map_openapi_to_policy_suggestions([])


def test_suggestions_always_require_review_and_are_not_executable():
    contract = make_contract([
        endpoint("/public", defined=True),
        endpoint("/private", security=[{"bearerAuth": []}], defined=True),
        endpoint("/unknown"),
    ])
    result = map_openapi_to_policy_suggestions(contract)

    assert result["execution_supported"] is False
    assert all(
        item["requires_human_review"] is True
        and item["executable"] is False
        for item in result["suggestions"]
    )
