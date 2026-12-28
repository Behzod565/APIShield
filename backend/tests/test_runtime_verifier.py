import httpx
import pytest

from backend.app.services.runtime_verifier import (
    RuntimeTargetError,
    run_runtime_checks,
    validate_target,
)


def test_allows_localhost():
    assert validate_target("http://127.0.0.1:8000") == "http://127.0.0.1:8000"


def test_rejects_external_target():
    with pytest.raises(RuntimeTargetError):
        validate_target("http://example.com")


def test_rejects_https_target():
    with pytest.raises(RuntimeTargetError):
        validate_target("https://localhost:8000")


def test_rejects_credentials():
    with pytest.raises(RuntimeTargetError):
        validate_target("http://user:pass@localhost:8000")


def test_rejects_unapproved_port():
    with pytest.raises(RuntimeTargetError):
        validate_target("http://127.0.0.1:9999")


def test_invalid_target_returns_unverified():
    result = run_runtime_checks(
        [{"method": "GET", "path": "/health"}],
        "http://example.com",
    )
    assert result["status"] == "UNVERIFIED"
    assert result["live_api_test_performed"] is False


def test_empty_endpoint_list():
    result = run_runtime_checks([], "http://127.0.0.1:8000")
    assert result["status"] == "UNVERIFIED"
    assert result["total"] == 0
    assert result["live_api_test_performed"] is False


def test_ignores_non_get_endpoints():
    result = run_runtime_checks(
        [{"method": "POST", "path": "/users"}],
        "http://127.0.0.1:8000",
    )
    assert result["total"] == 0
    assert result["live_api_test_performed"] is False


def test_rejects_non_loopback_ip():
    with pytest.raises(RuntimeTargetError):
        validate_target("http://192.168.1.10:8000")


def test_rejects_hostname_alias():
    with pytest.raises(RuntimeTargetError):
        validate_target("http://localhost.localdomain:8000")


def test_rejects_ipv6_non_loopback():
    with pytest.raises(RuntimeTargetError):
        validate_target("http://[2001:db8::1]:8000")


def test_rejects_unsafe_endpoint_paths():
    result = run_runtime_checks(
        [
            {"method": "GET", "path": "//example.com/path"},
            {"method": "GET", "path": "/health?next=external"},
            {"method": "GET", "path": "/health#fragment"},
            {"method": "GET", "path": "/health\\admin"},
        ],
        "http://127.0.0.1:8000",
    )

    assert result["total"] == 4
    assert result["unverified"] == 4
    assert result["live_api_test_performed"] is False
    assert all(item["status"] == "UNVERIFIED" for item in result["results"])


def test_rejects_invalid_endpoint_method():
    result = run_runtime_checks(
        [{"method": "DELETE", "path": "/users/1"}],
        "http://127.0.0.1:8000",
    )

    assert result["total"] == 0
    assert result["live_api_test_performed"] is False


def test_accepts_localhost_and_normalizes_target():
    assert validate_target("http://localhost:8000") == "http://127.0.0.1:8000"


def test_rejects_url_with_query():
    with pytest.raises(RuntimeTargetError):
        validate_target("http://127.0.0.1:8000?redirect=example.com")


@pytest.mark.parametrize("status_code", [401, 403])
def test_authentication_responses_are_unverified(status_code):
    def handler(request):
        return httpx.Response(status_code, request=request)

    transport = httpx.MockTransport(handler)

    result = run_runtime_checks(
        [{"method": "GET", "path": "/health"}],
        "http://127.0.0.1:8000",
        transport=transport,
    )

    assert result["status"] == "UNVERIFIED"
    assert result["unverified"] == 1
    assert result["results"][0]["http_status"] == status_code


def test_oversized_response_is_unverified():
    def handler(request):
        return httpx.Response(
            200,
            content=b"x" * 1_000_001,
            request=request,
        )

    transport = httpx.MockTransport(handler)

    result = run_runtime_checks(
        [{"method": "GET", "path": "/health"}],
        "http://127.0.0.1:8000",
        transport=transport,
    )

    assert result["status"] == "UNVERIFIED"
    assert result["unverified"] == 1
    assert "1 MB" in result["results"][0]["reason"]


@pytest.mark.parametrize(
    ("status_code", "expected"),
    [
        (200, "PASS"),
        (201, "PASS"),
        (404, "FAIL"),
        (500, "FAIL"),
        (301, "UNVERIFIED"),
        (302, "UNVERIFIED"),
    ],
)
def test_http_status_classification(status_code, expected):
    def handler(request):
        return httpx.Response(status_code, request=request)

    result = run_runtime_checks(
        [{"method": "GET", "path": "/health"}],
        "http://127.0.0.1:8000",
        transport=httpx.MockTransport(handler),
    )

    assert result["status"] == expected
    assert result["total"] == 1
    assert result["results"][0]["http_status"] == status_code
    assert result["live_api_test_performed"] is True


@pytest.mark.parametrize(
    "error",
    [
        httpx.ConnectError("Connection refused"),
        httpx.TimeoutException("Request timed out"),
    ],
)
def test_request_errors_are_unverified(error):
    def handler(request):
        raise error

    result = run_runtime_checks(
        [{"method": "GET", "path": "/health"}],
        "http://127.0.0.1:8000",
        transport=httpx.MockTransport(handler),
    )

    assert result["status"] == "UNVERIFIED"
    assert result["total"] == 1
    assert result["unverified"] == 1
    assert result["live_api_test_performed"] is True


def test_mixed_results_produce_overall_fail():
    def handler(request):
        if request.url.path == "/health":
            return httpx.Response(200, request=request)
        return httpx.Response(500, request=request)

    result = run_runtime_checks(
        [
            {"method": "GET", "path": "/health"},
            {"method": "GET", "path": "/status"},
        ],
        "http://127.0.0.1:8000",
        transport=httpx.MockTransport(handler),
    )

    assert result["status"] == "FAIL"
    assert result["total"] == 2
    assert result["passed"] == 1
    assert result["failed"] == 1
    assert result["unverified"] == 0


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1:8000@evil.example",
        "http://127.0.0.1:8000.evil.example",
        "http://127.0.0.1:8000/path",
        "http://127.0.0.1:8000#fragment",
        "http://127.0.0.1:8000:9000",
        "http://127.0.0.1:99999",
    ],
)
def test_rejects_malformed_or_non_base_urls(url):
    with pytest.raises(RuntimeTargetError):
        validate_target(url)


def test_encoded_path_is_kept_on_local_target():
    captured = []

    def handler(request):
        captured.append(request)
        return httpx.Response(200, request=request)

    result = run_runtime_checks(
        [{"method": "GET", "path": "/health%2Fstatus"}],
        "http://127.0.0.1:8000",
        transport=httpx.MockTransport(handler),
    )

    assert result["status"] == "PASS"
    assert len(captured) == 1
    assert captured[0].url.host == "127.0.0.1"
    assert captured[0].url.port == 8000
