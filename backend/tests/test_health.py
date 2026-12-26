import asyncio

import httpx

from backend.app.main import app


def test_health_check():
    async def make_request():
        transport = httpx.ASGITransport(app=app)

        async with httpx.AsyncClient(
            transport=transport,
            base_url="http://test"
        ) as client:
            return await client.get("/health")

    response = asyncio.run(make_request())

    assert response.status_code == 200
    assert response.json() == {
        "status": "healthy",
        "service": "apishield-api",
        "version": "0.1.0",
    }
