-- Solo 1.30: "Send this website to a local app". The owner chose to serve a
-- domain by proxying every request to http://127.0.0.1:<port>, a service the
-- panel did not start (a docker compose or a systemd unit run by hand).
--
-- Table web_proxy_sites says THAT a site is a proxy and to which port, for
-- any reason (an app, a container, a load balancer, this). It cannot say who
-- made it one. This table is the owner's own setting: removing an app or a
-- load balancer never touches it, and turning it off never touches theirs.
-- A domain has an app, a container, a balancer or a local proxy, never two
-- (services::local_proxy refuses the second).
--
-- spa_fallback: MiraServe drops a site's single-page-app fallback when the
-- site becomes a proxy; it is noted here and turned on again when the
-- setting is cleared (on Nginx the fallback's snippet file stays).
--
-- Deleting the domain deletes the row. Additive and idempotent.
CREATE TABLE IF NOT EXISTS domain_local_proxies (
    domain_id    UUID        PRIMARY KEY REFERENCES domains(id) ON DELETE CASCADE,
    port         INTEGER     NOT NULL CHECK (port BETWEEN 1024 AND 65535),
    spa_fallback BOOLEAN     NOT NULL DEFAULT FALSE,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
