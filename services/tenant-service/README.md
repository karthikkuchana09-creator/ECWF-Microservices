# ECWF Tenant Service

## Overview

The Tenant Service manages organizations, tenants, users, roles, and permissions for the ECWF platform. It provides multi-tenant isolation and role-based access control.

## Features

- Tenant management and isolation
- Organization hierarchy
- User-tenant associations
- Role-based access control (RBAC)
- Permission management
- Workspace management (future)
- Channel management (future)

## Architecture

```
app/
├── api/v1/
│   ├── endpoints/
│   │   ├── tenants.py
│   │   ├── organizations.py
│   │   ├── users.py
│   │   ├── roles.py
│   │   ├── permissions.py
│   │   ├── workspaces.py
│   │   └── channels.py
│   └── router.py
├── core/
│   └── config.py
├── database/
│   └── connection.py
├── models/
│   ├── tenant/
│   ├── organization/
│   ├── user/
│   ├── role/
│   ├── permission/
│   ├── workspace/
│   └── channel/
├── schemas/
│   ├── tenant/
│   ├── organization/
│   ├── user/
│   ├── role/
│   ├── permission/
│   ├── workspace/
│   └── channel/
├── repositories/
│   ├── tenant/
│   ├── organization/
│   ├── user/
│   ├── role/
│   ├── permission/
│   ├── workspace/
│   └── channel/
├── services/
│   ├── tenant/
│   ├── organization/
│   ├── user/
│   ├── role/
│   ├── permission/
│   ├── workspace/
│   └── channel/
├── middleware/
├── security/
├── dependencies/
├── utils/
└── tests/
```

## API Endpoints

- `POST /api/v1/tenants` - Create tenant
- `GET /api/v1/tenants/{id}` - Get tenant
- `PUT /api/v1/tenants/{id}` - Update tenant
- `DELETE /api/v1/tenants/{id}` - Delete tenant
- `GET /api/v1/tenants` - List tenants

- `POST /api/v1/organizations` - Create organization
- `GET /api/v1/organizations/{id}` - Get organization
- `PUT /api/v1/organizations/{id}` - Update organization
- `DELETE /api/v1/organizations/{id}` - Delete organization

- `POST /api/v1/roles` - Create role
- `GET /api/v1/roles` - List roles
- `POST /api/v1/permissions` - Create permission
- `GET /api/v1/permissions` - List permissions

## Development

```bash
# Install dependencies
pip install -r requirements.txt

# Run locally
uvicorn app.main:app --reload --port 8001

# Run tests
pytest app/tests/ -v
```

## Docker

```bash
# Build image
docker build -t tenant-service .

# Run container
docker run -p 8001:8000 tenant-service
```
