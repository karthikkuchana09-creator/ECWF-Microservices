-- ECWF Notification Database Initialization
-- This script runs when the MySQL container starts for the first time

CREATE DATABASE IF NOT EXISTS ecwf_notification_db;
USE ecwf_notification_db;

-- Grant privileges
GRANT ALL PRIVILEGES ON ecwf_notification_db.* TO 'notification_user'@'%';
FLUSH PRIVILEGES;

-- Tables will be created by Alembic migrations
-- This script only ensures the database exists and is accessible
