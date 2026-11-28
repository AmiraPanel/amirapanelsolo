-- Rows from before 20261201000000_local_proxy_activating
-- (test builds only) cannot say whether a first enable was interrupted: each
-- goes once through the panel's validated recovery (local_proxy::
-- recovery_loop), which writes and activates the site for its port after
-- the full checks, or puts the files site back when the port is no longer
-- safe. A row that is already pending is left as it is.
UPDATE domain_local_proxies SET activating = TRUE, updated_at = NOW()
 WHERE NOT clearing AND NOT activating AND previous_port IS NULL;
