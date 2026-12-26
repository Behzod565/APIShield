# APIShield Architecture

## 1. Architecture Style

APIShield will initially use a modular monolith.

The backend will use FastAPI, with PostgreSQL as the primary
database. Background verification jobs will be introduced
when the core verification engine is ready.

## 2. Core Modules

- API: HTTP endpoints and request handling.
- Core: configuration, security and shared utilities.
- Models: database entities.
- Schemas: request and response validation.
- Services: application and verification logic.

## 3. Core Entities

- User
- Organization
- Membership
- Project
- APISpec
- Endpoint
- Policy
- TestCase
- TestRun
- Finding
- Evidence

## 4. Main Relationships

- An organization has multiple users through memberships.
- An organization owns multiple projects.
- A project contains API specifications.
- An API specification contains endpoints.
- A project has multiple authorization policies.
- A test run executes defined test cases.
- A test run produces findings and evidence.

## 5. Security Principles

- Enforce organization-level data isolation.
- Apply authorization checks server-side.
- Store secrets securely.
- Never test APIs without explicit authorization.
- Use controlled staging environments by default.
- Preserve evidence for reproducibility.
- Distinguish failed, passed and unverified policies.

## 6. Technology Stack

- Python 3.14
- FastAPI
- PostgreSQL
- SQLAlchemy
- Pydantic
- Pytest
- Next.js
- TypeScript
- Redis and Celery (later phase)

## 7. Architectural Decision

Use a modular monolith instead of microservices for the MVP.
This reduces deployment and maintenance complexity while
preserving clear module boundaries.
