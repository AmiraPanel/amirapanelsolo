-- Which domains are served by proxying to a local port (an app, a Docker
-- container, a load balancer) and to which port.
--
-- Until now this fact existed only in the web server's own files (the
-- `proxy_pass` line of the Nginx site file): nothing in the database said
-- that a domain is a proxy and not a PHP site. Moving every site to another
-- web server (installer/solo/switch-webserver.sh) needs it, and must not
-- parse the other server's files to find out. The panel writes a row
-- whenever it creates a proxy site and removes it when the domain becomes a
-- PHP site or is deleted; existing sites are filled in once at panel start.
-- Additive and idempotent.
CREATE TABLE IF NOT EXISTS web_proxy_sites (
    domain      TEXT        PRIMARY KEY,
    port        INTEGER     NOT NULL CHECK (port BETWEEN 1 AND 65535),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
