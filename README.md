# ECWF Microservices

Enterprise Collaboration Workflow Platform - Microservices Architecture

---

## Project Overview

ECWF (Enterprise Collaboration Workflow) is a scalable, microservices-based platform designed for enterprise collaboration and workflow management. The system is built using FastAPI and follows modern architectural patterns including Domain-Driven Design (DDD), Repository Pattern, and Service Layer architecture.

### Key Features

- **Authentication & Authorization** - JWT-based authentication with role-based access control
- **Multi-Tenant Support** - Organization and tenant isolation
- **Notification System** - Email and SMS notifications with template management
- **Modular Architecture** - Independently deployable microservices
- **API Versioning** - RESTful APIs with versioned endpoints

---

## Microservice Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                        ECWF Platform                            │
├─────────────────────────────────────────────────────────────────┤
│                                                                 │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────────────┐  │
│  │ Auth Service │  │Tenant Service│  │ Notification Service │  │
│  │    :8000     │  │    :8001     │  │        :8002         │  │
│  └──────────────┘  └──────────────┘  └──────────────────────┘  │
│          │                │                      │               │
│          └────────────────┼──────────────────────┘               │
│                           │                                     │
│                    ┌──────┴──────┐                              │
│                    │   MySQL     │                              │
│                    │    :3307    │                              │
│                    └─────────────┘                              │
│                                                                 │
└─────────────────────────────────────────────────────────────────┘
```

### Service Responsibilities

| Service | Port | Description |
|---------|------|-------------|
| **auth-service** | 8000 | User authentication, registration, JWT tokens, password management |
| **tenant-service** | 8001 | Organizations, tenants, users, roles, permissions |
| **notification-service** | 8002 | Email/SMS notifications, templates, queue management |

### Inter-Service Communication

Services communicate via HTTP REST APIs using the HTTPX client. Each service has its own database schema and operates independently.

---

## Folder Structure

```
ECWF-Microservices/
│
├── services/
│   ├── auth-service/
│   │   ├── app/
│   │   │   ├── api/v1/          # API endpoints
│   │   │   ├── core/            # Configuration
│   │   │   ├── database/        # Database connection
│   │   │   ├── models/          # SQLAlchemy models
│   │   │   ├── schemas/         # Pydantic schemas
│   │   │   ├── repositories/    # Data access layer
│   │   │   ├── services/        # Business logic
│   │   │   ├── middleware/       # HTTP middleware
│   │   │   ├── security/        # JWT, password hashing
│   │   │   ├── dependencies/    # FastAPI dependencies
│   │   │   ├── utils/           # Helper functions
│   │   │   └── tests/           # Unit & integration tests
│   │   ├── alembic/             # Database migrations
│   │   ├── Dockerfile
│   │   ├── requirements.txt
│   │   └── .env.example
│   │
│   ├── tenant-service/
│   │   └── ... (similar structure)
│   │
│   └── notification-service/
│       └── ... (similar structure)
│
├── shared/                      # Shared modules
│   ├── config/                  # Global configuration
│   ├── database/                # Database utilities
│   ├── security/                # Security utilities
│   ├── middleware/               # Shared middleware
│   ├── exceptions/              # Custom exceptions
│   ├── models/                  # Base models
│   ├── schemas/                 # Shared schemas
│   ├── constants/               # Application constants
│   ├── logging/                 # Logging configuration
│   └── utils/                   # Utility functions
│
├── docker/                      # Docker configurations
├── docs/                        # Documentation
├── scripts/                     # Utility scripts
├── tests/                       # Root-level tests
├── .github/                     # GitHub workflows
│
├── docker-compose.yml
├── requirements.txt
├── .env.example
├── .gitignore
└── README.md
```

---

## Technology Stack

### Core Technologies

| Category | Technology | Version |
|----------|------------|---------|
| **Language** | Python | 3.12 |
| **Web Framework** | FastAPI | 0.115.x |
| **ORM** | SQLAlchemy | 2.0 |
| **Migrations** | Alembic | 1.14.x |
| **Validation** | Pydantic | 2.x |
| **Database** | MySQL | 8.0 |
| **Driver** | PyMySQL | 1.1.x |

### Security

| Component | Library |
|-----------|---------|
| JWT Tokens | python-jose |
| Password Hashing | passlib + bcrypt |
| HTTP Client | HTTPX |

### Development Tools

| Tool | Purpose |
|------|---------|
| pytest | Testing framework |
| pytest-asyncio | Async test support |
| uvicorn | ASGI server |
| python-dotenv | Environment management |
| Docker | Containerization |
| Docker Compose | Multi-container orchestration |

---

## Development Workflow

### Prerequisites

- Python 3.12 or higher
- Docker and Docker Compose (optional)
- Git
- MySQL 8.0 (or use Docker)

### 1. Clone the Repository

```bash
git clone https://github.com/your-org/ecwf-microservices.git
cd ecwf-microservices
```

### 2. Create Virtual Environment

```bash
# Create virtual environment
python -m venv venv

# Activate virtual environment
# Windows
venv\Scripts\activate

# Linux/Mac
source venv/bin/activate
```

### 3. Install Dependencies

```bash
# Install root dependencies
pip install -r requirements.txt

# Install service dependencies
pip install -r services/auth-service/requirements.txt
pip install -r services/tenant-service/requirements.txt
pip install -r services/notification-service/requirements.txt
```

### 4. Configure Environment

```bash
# Copy environment files
cp .env.example .env
cp services/auth-service/.env.example services/auth-service/.env
cp services/tenant-service/.env.example services/tenant-service/.env
cp services/notification-service/.env.example services/notification-service/.env
```

Edit the `.env` files with your configuration.

### 5. Docker Preparation

```bash
# Build all services
docker-compose build

# Start services (when ready)
docker-compose up -d

# View logs
docker-compose logs -f

# Stop services
docker-compose down
```

---

## Running Services (Future)

### Local Development

```bash
# Start auth-service
uvicorn services.auth-service.app.main:app --reload --port 8000

# Start tenant-service
uvicorn services.tenant-service.app.main:app --reload --port 8001

# Start notification-service
uvicorn services.notification-service.app.main:app --reload --port 8002
```

### Docker

```bash
# Start all services
docker-compose up -d

# Start specific service
docker-compose up auth-service

# View service status
docker-compose ps
```

### API Documentation

Once services are running, access the interactive API docs:

- **Auth Service**: http://localhost:8000/docs
- **Tenant Service**: http://localhost:8001/docs
- **Notification Service**: http://localhost:8002/docs

---

## Coding Standards

### Python Style Guide

- Follow PEP 8 conventions
- Use type hints for all function signatures
- Maximum line length: 88 characters (Black formatter)
- Use f-strings for string formatting

### Code Organization

```python
# Import order
# 1. Standard library
# 2. Third-party packages
# 3. Local modules

from typing import Optional
from datetime import datetime

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.user import User
from app.schemas.user import UserCreate, UserResponse
```

### Naming Conventions

| Element | Convention | Example |
|---------|------------|---------|
| Classes | PascalCase | `UserService` |
| Functions | snake_case | `get_user_by_id` |
| Variables | snake_case | `user_email` |
| Constants | UPPER_SNAKE_CASE | `MAX_RETRY_ATTEMPTS` |
| Files | snake_case | `user_repository.py` |

### File Structure Rules

- One class per file for models
- Group related functions in service modules
- Keep routes, schemas, and models separate
- Use `__init__.py` for package exports

### Git Workflow

```bash
# Branch naming
feature/TICKET-description
bugfix/TICKET-description
hotfix/TICKET-description

# Commit messages
type(scope): description

# Examples
feat(auth): add refresh token endpoint
fix(tenant): resolve organization lookup issue
docs(readme): update installation guide
```

---

## Contribution Guidelines

### Getting Started

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit changes (`git commit -m 'feat(scope): add amazing feature'`)
4. Push to branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

### Code Review Checklist

- [ ] Code follows style guidelines
- [ ] Type hints are provided
- [ ] Tests are added/updated
- [ ] Documentation is updated
- [ ] No sensitive data is committed
- [ ] All tests pass

### Testing Requirements

```bash
# Run all tests
pytest tests/ -v

# Run with coverage
pytest tests/ --cov=app --cov-report=html

# Run specific test file
pytest tests/unit/test_auth.py -v
```

### Pull Request Template

```markdown
## Description
Brief description of changes

## Type of Change
- [ ] Bug fix
- [ ] New feature
- [ ] Breaking change
- [ ] Documentation update

## Testing
- [ ] Unit tests pass
- [ ] Integration tests pass
- [ ] Manual testing completed

## Checklist
- [ ] Code follows style guidelines
- [ ] Self-review completed
- [ ] Documentation updated
- [ ] No breaking changes
```

---

## Environment Variables

### Required Variables

| Variable | Description | Example |
|----------|-------------|---------|
| `DATABASE_URL` | Database connection string | `mysql+pymysql://user:pass@localhost/ecwf_db` |
| `SECRET_KEY` | Application secret key | `your-super-secret-key` |
| `JWT_SECRET_KEY` | JWT signing key | `your-jwt-secret-key` |
| `SMTP_HOST` | Email server host | `smtp.gmail.com` |
| `SMTP_USER` | Email server user | `your-email@gmail.com` |
| `SMTP_PASSWORD` | Email server password | `your-app-password` |

### Optional Variables

| Variable | Description | Default |
|----------|-------------|---------|
| `APP_ENV` | Application environment | `development` |
| `APP_DEBUG` | Debug mode | `true` |
| `LOG_LEVEL` | Logging level | `INFO` |
| `REDIS_URL` | Redis connection (future) | - |

---

## License

This project is licensed under the MIT License - see the LICENSE file for details.

---

## Support

For support and questions:

- Create an issue on GitHub
- Contact the development team
- Review the documentation in `/docs`

---

## Acknowledgments

- FastAPI team for the excellent framework
- SQLAlchemy for the powerful ORM
- The open-source community for inspiration
