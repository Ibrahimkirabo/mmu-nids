-- Initialize NIDS database
-- This script runs when PostgreSQL container starts

-- Create extensions
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "pg_stat_statements";

-- Create indexes for performance
-- These will be created by Alembic migrations, but we add some basic ones here

-- Log initialization
DO $$
BEGIN
    RAISE NOTICE 'NIDS Database initialized successfully';
END $$;
