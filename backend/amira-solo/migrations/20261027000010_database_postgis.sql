-- PostGIS switched on for a PostgreSQL database (Databases → PostGIS). The
-- extension itself lives in that database (created as postgres by the root
-- helper /usr/local/lib/amira-solo/pg-extension.sh); this flag mirrors it for
-- the panel's lists and is refreshed after a backup restore.
ALTER TABLE databases ADD COLUMN IF NOT EXISTS postgis BOOLEAN NOT NULL DEFAULT false;
