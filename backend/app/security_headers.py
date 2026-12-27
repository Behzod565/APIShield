from fastapi import APIRouter, Request

router = APIRouter(prefix="/security", tags=["Security"])

RECOMMENDED_HEADERS = {
    "strict-transport-security": "HSTS",
    "content-security-policy": "Content Security Policy",
    "x-content-type-options": "MIME protection",
    "x-frame-options": "Clickjacking protection",
    "referrer-policy": "Referrer protection",
    "permissions-policy": "Browser permissions",
}


@router.get("/headers")
async def inspect_headers(request: Request):
    headers = {
        key.lower(): value
        for key, value in request.app.state.security_response_headers.items()
    }

    results = {
        key: {
            "name": description,
            "present": key in headers,
            "value": headers.get(key),
        }
        for key, description in RECOMMENDED_HEADERS.items()
    }

    present = sum(item["present"] for item in results.values())

    return {
        "score": round(present / len(results) * 100),
        "present": present,
        "total": len(results),
        "headers": results,
    }
