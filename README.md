# APIShield

APIShield is an API security verification platform designed to identify authorization weaknesses and prevent security regressions in multi-tenant REST APIs.

## Features
- JWT authentication and user registration
- Organization and project management
- OpenAPI specification analysis and import
- Authorization policy creation and evaluation
- Role-based access verification
- Tenant isolation verification
- Resource ownership verification
- API contract versioning and comparison
- Contract security regression detection
- Verification-run regression analysis
- Detection of new failures, persistent failures, recoveries, and regressions
- Local runtime endpoint verification
- Chronological verification history
- Detailed verification results
- Downloadable PDF security assessment reports
- JSON verification report export
- Security response headers

## Technology Stack
- Backend: Python, FastAPI, SQLAlchemy, SQLite, Pydantic, Alembic, HTTPX
- Frontend: React 19, Vite 6, JavaScript, CSS, Lucide React
- Testing: Pytest

## Local Development

Create a root `.env` file containing:
    JWT_SECRET_KEY=your_long_random_secret
    JWT_ALGORITHM=HS256
    ACCESS_TOKEN_EXPIRE_MINUTES=30

Start backend:
    source .venv/bin/activate
    pip install -r backend/requirements.txt
    PYTHONPATH=. uvicorn backend.app.main:app --reload --host 127.0.0.1 --port 8000

Start frontend in another terminal:
    cd frontend
    npm install
    npm run dev

Frontend: http://127.0.0.1:5173
API documentation: http://127.0.0.1:8000/docs
Health check: http://127.0.0.1:8000/health

## Testing
Backend:
    PYTHONPATH=. pytest -q

Frontend production build:
    cd frontend
    npm run build

## Runtime Verification Security Boundaries
- HTTP GET requests only
- Localhost and loopback addresses only
- Explicit port allowlist
- Maximum 25 endpoints per run
- Five-second request timeout
- Maximum response size of 1 MB
- Redirects disabled
- External destinations rejected

Runtime availability checks do not independently prove API security.

## Security Scope
APIShield is intended for systems users own or are explicitly authorized to test. Runtime verification is restricted to local environments.

## Project Status
MVP implementation. Backend test suite: 158 passing tests. Frontend production build successful.


## Deployment Configuration

- `ENVIRONMENT=production` enables the Strict-Transport-Security response header.
- `DATABASE_URL` configures the SQLAlchemy database connection.
- If unset, the application uses the local SQLite database at `./apishield.db`.
- Configure a production database driver separately when using a non-SQLite database.
- Serve production traffic over HTTPS and configure the reverse proxy appropriately.
