-- ECWF Tenant Database Initialization
-- This script runs when the MySQL container starts for the first time

CREATE DATABASE IF NOT EXISTS ecwf_tenant_db;
USE ecwf_tenant_db;

-- Grant privileges
GRANT ALL PRIVILEGES ON ecwf_tenant_db.* TO 'tenant_user'@'%';
FLUSH PRIVILEGES;

-- Tables will be created by Alembic migrations
-- This script only ensures the database exists and is accessible
