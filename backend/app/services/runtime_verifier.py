import ipaddress
import time
from urllib.parse import urlsplit

import httpx


MAX_ENDPOINTS = 25
MAX_RESPONSE_BYTES = 1_000_000
REQUEST_TIMEOUT = 5.0
ALLOWED_METHODS = {"GET"}
ALLOWED_PORTS = {80, 3000, 5000, 8000, 8080}


class RuntimeTargetError(ValueError):
    pass


def validate_target(base_url: str) -> str:
    try:
        parsed = urlsplit(base_url)
        port = parsed.port
    except ValueError as exc:
        raise RuntimeTargetError("Invalid target URL.") from exc

    if parsed.scheme != "http":
        raise RuntimeTargetError("Only local HTTP test servers are supported.")

    if parsed.username or parsed.password:
        raise RuntimeTargetError("Credentials in target URLs are not allowed.")

    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise RuntimeTargetError("Provide only the server base URL.")

    host = parsed.hostname
    if not host:
        raise RuntimeTargetError("Target hostname is missing.")

    if port not in ALLOWED_PORTS:
        raise RuntimeTargetError("Target port is not allowlisted.")

    if host == "localhost":
        host = "127.0.0.1"
    else:
        try:
            address = ipaddress.ip_address(host)
        except ValueError as exc:
            raise RuntimeTargetError(
                "Only localhost or a literal loopback IP is permitted."
            ) from exc

        if not address.is_loopback:
            raise RuntimeTargetError("Only loopback targets are permitted.")

        host = str(address)

    return f"http://{host}:{port}"


def _read_bounded_response(response):
    total = 0

    for chunk in response.iter_bytes():
        total += len(chunk)

        if total > MAX_RESPONSE_BYTES:
            raise ValueError("Response exceeded the 1 MB size limit.")

    return total


def run_runtime_checks(
    endpoints: list[dict],
    base_url: str,
    transport: httpx.BaseTransport | None = None,
) -> dict:
    try:
        target = validate_target(base_url)
    except RuntimeTargetError as exc:
        return {
            "status": "UNVERIFIED",
            "execution_type": "local_runtime",
            "live_api_test_performed": False,
            "total": 0,
            "passed": 0,
            "failed": 0,
            "unverified": 0,
            "results": [],
            "error": str(exc),
        }

    eligible = [
        endpoint
        for endpoint in endpoints
        if isinstance(endpoint, dict)
        and str(endpoint.get("method", "")).upper() in ALLOWED_METHODS
        and isinstance(endpoint.get("path"), str)
        and "{" not in endpoint.get("path", "")
        and "}" not in endpoint.get("path", "")
    ][:MAX_ENDPOINTS]

    results = []
    requests_attempted = 0

    with httpx.Client(
        timeout=REQUEST_TIMEOUT,
        follow_redirects=False,
        trust_env=False,
        headers={"Accept": "application/json"},
        transport=transport,
    ) as client:
        for endpoint in eligible:
            path = endpoint["path"]

            if (
                not path.startswith("/")
                or path.startswith("//")
                or any(char in path for char in ("?", "#", "\\"))
                or any(ord(char) < 32 for char in path)
            ):
                results.append({
                    "path": path,
                    "method": "GET",
                    "status": "UNVERIFIED",
                    "reason": "Invalid OpenAPI endpoint path.",
                })
                continue

            started = time.perf_counter()
            requests_attempted += 1

            try:
                with client.stream("GET", f"{target}{path}") as response:
                    elapsed_ms = round(
                        (time.perf_counter() - started) * 1000,
                        2,
                    )

                    status_code = response.status_code

                    try:
                        body_size = _read_bounded_response(response)
                    except ValueError:
                        results.append({
                            "path": path,
                            "method": "GET",
                            "status": "UNVERIFIED",
                            "http_status": status_code,
                            "response_time_ms": elapsed_ms,
                            "reason": "Response exceeded the 1 MB size limit.",
                        })
                        continue

                    if 200 <= status_code < 300:
                        status = "PASS"
                        reason = "Endpoint responded successfully; availability only."
                    elif status_code in (401, 403, 300, 301, 302, 303, 304, 307, 308):
                        status = "UNVERIFIED"
                        reason = "Authentication, authorization, or redirect behavior requires separate review."
                    else:
                        status = "FAIL"
                        reason = "Endpoint returned an unexpected HTTP status."

                    results.append({
                        "path": path,
                        "method": "GET",
                        "status": status,
                        "http_status": status_code,
                        "response_time_ms": elapsed_ms,
                        "response_bytes": body_size,
                        "content_type": response.headers.get("content-type"),
                        "reason": reason,
                    })

            except httpx.HTTPError:
                results.append({
                    "path": path,
                    "method": "GET",
                    "status": "UNVERIFIED",
                    "reason": "Request could not be completed.",
                })

    counts = {
        status.lower(): sum(
            result["status"] == status for result in results
        )
        for status in ("PASS", "FAIL", "UNVERIFIED")
    }

    overall = (
        "UNVERIFIED" if not results
        else "FAIL" if counts["fail"]
        else "UNVERIFIED" if counts["unverified"]
        else "PASS"
    )

    return {
        "status": overall,
        "execution_type": "local_runtime",
        "live_api_test_performed": requests_attempted > 0,
        "total": len(results),
        "passed": counts["pass"],
        "failed": counts["fail"],
        "unverified": counts["unverified"],
        "results": results,
    }
