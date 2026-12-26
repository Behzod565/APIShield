from fastapi import FastAPI

from backend.app.api.auth import router as auth_router
from backend.app.api.projects import router as projects_router

app = FastAPI(
    title="APIShield",
    description="API security verification and regression prevention platform.",
    version="0.1.0",
)

app.include_router(auth_router)
app.include_router(projects_router)


@app.get("/health", tags=["System"])
async def health_check():
    return {
        "status": "healthy",
        "service": "apishield-api",
        "version": "0.1.0",
    }
