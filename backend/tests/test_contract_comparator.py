from backend.app.services.contract_comparator import (
    compare_contracts,
    hash_contract,
)


def contract(*endpoints):
    return {"endpoints": list(endpoints)}


def endpoint(method="GET", path="/items", security=None, parameters=None, defined=True):
    return {
        "method": method,
        "path": path,
        "security": security or [],
        "security_defined": defined,
        "parameters": parameters or [],
    }


def test_detects_added_endpoint():
    result = compare_contracts(
        contract(endpoint()),
        contract(endpoint(), endpoint("POST", "/items")),
    )
    assert result["summary"]["added"] == 1
    assert result["added_endpoints"] == [{"method": "POST", "path": "/items"}]


def test_detects_removed_endpoint():
    result = compare_contracts(
        contract(endpoint(), endpoint("DELETE", "/items/{item_id}")),
        contract(endpoint()),
    )
    assert result["summary"]["removed"] == 1
    assert result["review_items"][0]["change"] == "endpoint_removed"


def test_detects_security_requirement_change():
    before = endpoint(security=[{"BearerAuth": []}])
    after = endpoint(security=[], defined=True)

    result = compare_contracts(contract(before), contract(after))

    assert result["summary"]["security_changed"] == 1
    assert result["review_items"][0]["severity"] == "high"


def test_detects_oauth_scope_change():
    before = endpoint(security=[{"OAuth": ["items:read"]}])
    after = endpoint(security=[{"OAuth": ["items:read", "items:write"]}])

    result = compare_contracts(contract(before), contract(after))
    assert result["summary"]["security_changed"] == 1


def test_detects_parameter_change():
    before = endpoint(parameters=[
        {"name": "page", "in": "query", "required": False, "schema": {"type": "integer"}}
    ])
    after = endpoint(parameters=[
        {"name": "page", "in": "query", "required": True, "schema": {"type": "integer"}}
    ])

    result = compare_contracts(contract(before), contract(after))
    assert result["summary"]["parameters_changed"] == 1


def test_ignores_parameter_order():
    first = endpoint(parameters=[
        {"name": "page", "in": "query"},
        {"name": "limit", "in": "query"},
    ])
    second = endpoint(parameters=[
        {"name": "limit", "in": "query"},
        {"name": "page", "in": "query"},
    ])

    result = compare_contracts(contract(first), contract(second))
    assert result["summary"]["parameters_changed"] == 0


def test_identical_contracts_have_no_review_items():
    original = contract(endpoint(security=[{"BearerAuth": []}]))
    result = compare_contracts(original, original)

    assert result["summary"]["review_required"] == 0
    assert result["review_items"] == []
    assert result["live_api_test_performed"] is False


def test_empty_contracts():
    result = compare_contracts(contract(), contract())
    assert result["previous_endpoint_count"] == 0
    assert result["current_endpoint_count"] == 0


def test_contract_hash_is_deterministic():
    content = '{"openapi":"3.1.0"}'
    assert hash_contract(content) == hash_contract(content)
    assert len(hash_contract(content)) == 64
    assert hash_contract(content) != hash_contract(content + " ")


def test_comparison_reports_added_and_removed_separately():
    result = compare_contracts(
        contract(endpoint("GET", "/old")),
        contract(endpoint("GET", "/new")),
    )
    assert result["summary"]["added"] == 1
    assert result["summary"]["removed"] == 1
