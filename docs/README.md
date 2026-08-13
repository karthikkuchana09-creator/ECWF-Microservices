# ECWF-Microservices Documentation

## Architecture

### Services
- **Auth Service** (port 8000): Combined Authentication and Registration
- **Tenant Service** (port 8001): Organization and Tenant Management
- **Notification Service** (port 8002): Email and Notification Delivery

### Shared Modules
- **config**: Application settings and environment variables
- **database**: SQLAlchemy engine and session management
- **security**: JWT tokens, password hashing, OTP generation
- **middleware**: Authentication and authorization middleware
- **handlers**: Custom exception handlers
- **utils**: Helper functions
- **schemas**: Shared Pydantic schemas

## API Endpoints

### Auth Service
- `POST /auth/register` - User registration
- `POST /auth/login` - User login
- `POST /auth/verify-email` - Email verification
- `POST /auth/forgot-password` - Request password reset
- `POST /auth/reset-password` - Reset password
- `POST /auth/refresh-token` - Refresh access token
- `POST /auth/logout` - User logout

### Tenant Service
- `POST /tenant/create` - Create tenant
- `GET /tenant/{id}` - Get tenant details
- `PUT /tenant/{id}` - Update tenant
- `DELETE /tenant/{id}` - Delete tenant
- `GET /tenant/list` - List all tenants

### Notification Service
- `POST /notification/send` - Send notification
- `GET /notification/{id}` - Get notification status
