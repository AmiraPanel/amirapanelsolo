-- PHP Hardening (services::php_hardening, Security → PHP Hardening): each
-- account's PHP-FPM pools disable the functions a web shell runs commands
-- with (exec, passthru, shell_exec, system, proc_open, popen, pcntl_exec) on
-- top of the open_basedir every pool already has. On by default for every
-- account, in every edition; this column records an explicit "off" chosen by
-- the admin, which the panel then keeps. Solo never had a switch before, so
-- no existing account is opted out: the next start rewrites their pools
-- hardened (tasks::php_fpm_pool_guard).
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS php_hardening_opt_out BOOLEAN NOT NULL DEFAULT false;
