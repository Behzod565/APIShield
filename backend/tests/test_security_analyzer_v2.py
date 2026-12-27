from backend.app.services.security_analyzer import analyze_security


def test_basic_authentication_is_flagged():
    result = analyze_security({
        "security_schemes": {
            "basicAuth": {"type": "http", "scheme": "basic"}
        },
        "endpoints": [],
    })

    assert any(
        issue["type"] == "http_basic_authentication"
        for issue in result["issues"]
    )


def test_api_key_in_query_is_flagged():
    result = analyze_security({
        "security_schemes": {
            "queryKey": {
                "type": "apiKey",
                "in": "query",
                "name": "key",
            }
        },
        "endpoints": [],
    })

    issue = next(
        issue for issue in result["issues"]
        if issue["type"] == "api_key_in_query"
    )

    assert issue["risk_level"] == "medium"
    assert issue["runtime_verified"] is False


def test_sensitive_query_parameter_is_flagged():
    result = analyze_security({
        "security_schemes": {},
        "endpoints": [{
            "path": "/login",
            "method": "GET",
            "security": [],
            "security_defined": True,
            "parameters": [{
                "name": "access_token",
                "in": "query",
                "schema": {"type": "string"},
            }],
        }],
    })

    assert any(
        issue["type"] == "sensitive_query_parameter"
        for issue in result["issues"]
    )


def test_unconstrained_string_parameter_is_flagged():
    result = analyze_security({
        "security_schemes": {},
        "endpoints": [{
            "path": "/users",
            "method": "GET",
            "security": [{"bearerAuth": []}],
            "security_defined": True,
            "parameters": [{
                "name": "username",
                "in": "query",
                "schema": {"type": "string"},
            }],
        }],
    })

    assert any(
        issue["type"] == "unconstrained_string_parameter"
        for issue in result["issues"]
    )


def test_string_parameter_with_constraints_is_not_flagged():
    result = analyze_security({
        "security_schemes": {
            "bearerAuth": {"type": "http", "scheme": "bearer"}
        },
        "endpoints": [{
            "path": "/users",
            "method": "GET",
            "security": [{"bearerAuth": []}],
            "security_defined": True,
            "parameters": [{
                "name": "username",
                "in": "query",
                "schema": {
                    "type": "string",
                    "maxLength": 50,
                },
            }],
        }],
    })

    assert not any(
        issue["type"] == "unconstrained_string_parameter"
        for issue in result["issues"]
    )


def test_optional_request_body_is_reported():
    result = analyze_security({
        "security_schemes": {},
        "endpoints": [{
            "path": "/users",
            "method": "POST",
            "security": [],
            "security_defined": True,
            "request_body": {"required": False},
        }],
    })

    assert any(
        issue["type"] == "optional_request_body"
        for issue in result["issues"]
    )


def test_risk_score_and_severity_counts_are_returned():
    result = analyze_security({
        "security_schemes": {},
        "endpoints": [{
            "path": "/private",
            "method": "GET",
            "security": [],
            "security_defined": False,
        }],
    })

    assert 0 <= result["risk_score"] <= 100
    assert result["risk_level"] in {
        "critical", "high", "medium", "low", "informational"
    }
    assert result["severity_counts"]["medium"] == 1


def test_every_finding_has_evidence_and_recommendation():
    result = analyze_security({
        "security_schemes": {},
        "endpoints": [{
            "path": "/private",
            "method": "GET",
            "security": [],
            "security_defined": False,
        }],
    })

    for issue in result["issues"]:
        assert issue["title"]
        assert issue["message"]
        assert issue["evidence"] is not None
        assert issue["recommendation"]
        assert issue["source"] == "openapi_contract_analysis"
        assert issue["runtime_verified"] is False


def test_invalid_contract_type_is_rejected():
    try:
        analyze_security([])
    except ValueError as exc:
        assert "Contract must be an object" in str(exc)
    else:
        raise AssertionError("Expected ValueError")
