-- SOC Platform v4.0.3 Data Migration
-- Fix affected_asset: migrate IP address strings to asset UUID FK references
-- Run this ONCE against the production MySQL database before deploying new code.

-- Step 1: Convert existing IP address strings in vulnerabilities.affected_asset to asset IDs
-- Only update rows where the value is NOT a valid UUID (i.e., it's an old IP string)
UPDATE vulnerabilities v
JOIN assets a ON v.affected_asset = a.ip_address
SET v.affected_asset = a.id
WHERE v.affected_asset IS NOT NULL
  AND v.affected_asset NOT REGEXP '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$';

-- Step 2: Set NULL for any remaining non-UUID values that don't match any asset
UPDATE vulnerabilities
SET affected_asset = NULL
WHERE affected_asset IS NOT NULL
  AND affected_asset NOT REGEXP '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$';

-- Step 3: Verify the migration
SELECT COUNT(*) AS 'migrated_to_uuid' FROM vulnerabilities WHERE affected_asset IS NOT NULL;
SELECT COUNT(*) AS 'set_to_null' FROM vulnerabilities WHERE affected_asset IS NULL;
