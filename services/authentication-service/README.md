# ECWF Auth Service

## Overview

The Auth Service handles all authentication and registration operations for the ECWF platform. It combines identity authentication and registration verification into a single microservice.

## Features

- User registration with email verification
- User login with JWT access and refresh tokens
- Password reset flow with OTP
- Role-based access control
- Token refresh and revocation
- Rate limiting and security middleware

## Architecture

```
app/
├── api/v1/           # API versioning and route organization
│   ├── endpoints/    # Request handlers
│   └── router.py     # Router aggregation
├── core/             # Configuration and settings
├── database/         # Database connection and session management
├── models/           # SQLAlchemy ORM models
├── schemas/          # Pydantic request/response schemas
├── repositories/     # Data access layer
├── services/         # Business logic layer
├── middleware/       # HTTP middleware (auth, CORS, rate limiting)
├── security/         # JWT, password hashing, OTP utilities
├── dependencies/     # FastAPI dependency injection
├── utils/            # Helper functions
└── tests/            # Unit and integration tests
```

## API Endpoints

- `POST /api/v1/auth/register` - User registration
- `POST /api/v1/auth/login` - User login
- `POST /api/v1/auth/verify-email` - Email verification
- `POST /api/v1/auth/forgot-password` - Request password reset
- `POST /api/v1/auth/reset-password` - Reset password
- `POST /api/v1/auth/refresh-token` - Refresh access token
- `POST /api/v1/auth/logout` - User logout

## Development

```bash
# Install dependencies
pip install -r requirements.txt

# Run locally
uvicorn app.main:app --reload --port 8000

# Run tests
pytest app/tests/ -v
```

## Docker

```bash
# Build image
docker build -t auth-service .

# Run container
docker run -p 8000:8000 auth-service
```
