from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from backend.app.core.config import settings
from starlette.middleware.base import BaseHTTPMiddleware

from backend.app.api.auth import router as auth_router
from backend.app.api.projects import router as projects_router
from backend.app.api.policies import router as policies_router
from backend.app.api.contracts import router as contracts_router
from backend.app.api.verifications import router as verifications_router
from backend.app.security_headers import router as security_headers_router


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        response = await call_next(request)

        security_headers = {
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "strict-origin-when-cross-origin",
            "Content-Security-Policy": "default-src 'self'",
            "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
        }

        if request.url.path in {"/docs", "/docs/oauth2-redirect", "/redoc"}:
            security_headers["Content-Security-Policy"] = (
                "default-src 'self'; "
                "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
                "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
                "img-src 'self' data:; "
                "font-src 'self' data: https://cdn.jsdelivr.net; "
                "connect-src 'self'"
            )

        if settings.ENVIRONMENT == "production":
            security_headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"

        for key, value in security_headers.items():
            response.headers[key] = value

        request.app.state.security_response_headers = dict(response.headers)
        return response


app = FastAPI(
    title="APIShield",
    description="API security verification and regression prevention platform.",
    version="0.1.0",
)

app.add_middleware(SecurityHeadersMiddleware)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth_router)
app.include_router(projects_router)
app.include_router(policies_router)
app.include_router(contracts_router)
app.include_router(verifications_router)
app.include_router(security_headers_router)


@app.get("/health", tags=["System"])
async def health_check():
    return {
        "status": "healthy",
        "service": "apishield-api",
        "version": "0.1.0",
    }
