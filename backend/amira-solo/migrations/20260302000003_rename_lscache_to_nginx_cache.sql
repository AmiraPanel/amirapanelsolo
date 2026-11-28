-- Rename OLS-specific "lscache_enabled" column to "nginx_cache_enabled"
-- (Amira Solo uses Nginx, not OpenLiteSpeed)
ALTER TABLE wordpress_installs RENAME COLUMN lscache_enabled TO nginx_cache_enabled;
