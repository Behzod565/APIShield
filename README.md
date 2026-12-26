# APIShield

APIShield is an API security verification platform focused on
authorization-policy verification and security regression prevention
for multi-tenant REST APIs.

## Core capabilities

- OpenAPI specification analysis
- Authorization policy definition
- Controlled verification against authorized test environments
- Security regression detection
- Evidence-based findings and reports

## Technology stack

- Backend: Python, FastAPI
- Frontend: Next.js, TypeScript
- Database: PostgreSQL
- Background jobs: Redis, Celery
- Testing: Pytest

## Development status

Early development — MVP scope and architecture are being established.

## Security scope

APIShield is designed for systems that users own or are explicitly
authorized to test. Production testing is not enabled by default.
