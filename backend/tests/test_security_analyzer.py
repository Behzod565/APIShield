from backend.app.services.security_analyzer import analyze_security


def test_analyze_bearer_security():
    contract = {
        "security_schemes": {
            "bearerAuth": {
                "type": "http",
                "scheme": "bearer",
                "bearerFormat": "JWT",
            }
        },
        "endpoints": [
            {
                "path": "/users",
                "method": "GET",
                "security": [{"bearerAuth": []}],
                "security_defined": True,
            }
        ],
    }

    result = analyze_security(contract)

    assert result["scheme_count"] == 1
    assert result["endpoint_count"] == 1
    assert result["issue_count"] == 0
    assert result["endpoints"][0]["security_status"] == "protected"


def test_undocumented_security_is_reported():
    contract = {
        "security_schemes": {},
        "endpoints": [
            {
                "path": "/users",
                "method": "GET",
                "security": [],
                "security_defined": False,
            }
        ],
    }

    result = analyze_security(contract)

    assert result["issue_count"] == 1
    assert result["issues"][0]["type"] == "no_declared_security"
    assert result["issues"][0]["severity"] == "warning"
    assert result["endpoints"][0]["security_status"] == "undocumented"


def test_explicitly_public_endpoint_is_distinguished():
    contract = {
        "security_schemes": {},
        "endpoints": [
            {
                "path": "/health",
                "method": "GET",
                "security": [],
                "security_defined": True,
            }
        ],
    }

    result = analyze_security(contract)

    assert result["issue_count"] == 1
    assert result["issues"][0]["type"] == "explicitly_public_endpoint"
    assert result["issues"][0]["severity"] == "info"
    assert result["endpoints"][0]["security_status"] == "explicitly_public"


def test_undefined_security_scheme_is_reported():
    contract = {
        "security_schemes": {},
        "endpoints": [
            {
                "path": "/users",
                "method": "GET",
                "security": [{"missingAuth": []}],
                "security_defined": True,
            }
        ],
    }

    result = analyze_security(contract)

    assert result["issue_count"] == 1
    assert result["issues"][0]["type"] == "undefined_security_scheme"
    assert result["issues"][0]["scheme"] == "missingAuth"


def test_oauth_scopes_are_extracted():
    contract = {
        "security_schemes": {
            "oauthAuth": {"type": "oauth2"}
        },
        "endpoints": [
            {
                "path": "/users",
                "method": "GET",
                "security": [
                    {"oauthAuth": ["users:read", "profile:read"]}
                ],
                "security_defined": True,
            }
        ],
    }

    result = analyze_security(contract)

    assert result["endpoints"][0]["required_scopes"] == [
        "profile:read",
        "users:read",
    ]
    assert result["issue_count"] == 0


def test_empty_contract_returns_empty_analysis():
    result = analyze_security({
        "security_schemes": {},
        "endpoints": [],
    })

    assert result["scheme_count"] == 0
    assert result["endpoint_count"] == 0
    assert result["issue_count"] == 0


def test_multiple_security_requirements_are_preserved():
    contract = {
        "security_schemes": {
            "bearerAuth": {"type": "http", "scheme": "bearer"},
            "apiKeyAuth": {"type": "apiKey", "in": "header"},
        },
        "endpoints": [
            {
                "path": "/admin",
                "method": "GET",
                "security": [
                    {"bearerAuth": []},
                    {"apiKeyAuth": []},
                ],
                "security_defined": True,
            }
        ],
    }

    result = analyze_security(contract)

    assert result["endpoints"][0]["security_schemes"] == [
        "apiKeyAuth",
        "bearerAuth",
    ]
    assert result["issue_count"] == 0
