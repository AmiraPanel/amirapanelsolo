# MiraServe and Nginx

Amira Solo can serve your websites with **MiraServe** or with **Nginx**.

MiraServe is a web server written in Rust (memory-safe). It is separate free
software, licensed Apache-2.0 OR MIT, with its own repository:
[github.com/MiraServe/miraserve](https://github.com/MiraServe/miraserve). It is
not built from this repository.

## Which one you get

- **Release package:** a new install uses MiraServe 0.1.14, which the package
  carries in its `miraserve/` folder together with MiraServe's licence files.
  To install Nginx instead, run the installer with `AMIRA_SOLO_WEB_SERVER=nginx`.
- **Your own build:** build MiraServe 0.1.14 or download it from
  [its release page](https://github.com/MiraServe/miraserve/releases/tag/v0.1.14), and pack it with
  `installer/solo/build-release.sh --with-miraserve /path/to/miraserve`, or give
  it to the installer with `AMIRA_MIRASERVE_BIN=/path/to/miraserve`. A package
  built with `--nginx-only` installs Nginx.
- **Upgrades** keep the web server you have.

## Switching

On an installed panel, as root:

```bash
sudo amira-solo-switch-webserver nginx
sudo AMIRA_MIRASERVE_BIN=/path/to/miraserve amira-solo-switch-webserver miraserve
```

You can also start it from the panel (Server → Web Server) or with the
`web_server_switch` MCP tool. Before it changes anything, the switch checks that
no site would lose a setting on the other web server, and stops with a list if
one would. It saves the old configuration first, checks every site after the
switch, and goes back to the old web server if a site does not answer as
before.

## Configuration

The installer and the switch write the web server into
`/opt/amira-solo/config/solo.toml`. Do not change `server` by hand; use the
switch. On MiraServe the section looks like this:

```toml
[web]
server = "miraserve"

[web.miraserve]
binary = "/usr/local/bin/miraserve"
config_path = "/etc/miraserve/conf/miraserve.kdl"
pid_file = "/run/miraserve/miraserve.pid"
run_as = "miraserve"
panel_port = 3080
panel_hosts = ["panel.example.com"]
landlock = true
http3 = false   # true, then `ufw allow 443/udp` and restart the panel
tls12 = true    # false = TLS 1.3 only
access_log = "/var/log/miraserve/access.log"
```

If the installer could not find `solo.toml`, add this section yourself, with
`panel_hosts` set to the names and addresses you open the panel with.

## What works on MiraServe

- Static sites, PHP sites (one PHP-FPM pool per account), WordPress, Laravel and
  other PHP apps with pretty URLs, also in a sub-folder.
- Node.js, Python and binary apps, Docker and Compose apps, WebSocket, and the
  load balancer (round robin and least connections).
- Let's Encrypt and uploaded certificates, automatic renewal, HTTP/2 (HTTP/3 can
  be switched on).
- Redirects, custom error pages, hotlink protection, the page for a suspended
  account.
- Visitor statistics, the live view and the per-site access log.
- The panel, webmail and the terminal on the panel's address; the real visitor
  address behind Cloudflare.

## What is not available on MiraServe yet

The panel greys these pages and the API answers that the feature is not
available with MiraServe. Switch to Nginx if you need them.

- Page cache.
- The web application firewall (ModSecurity with the OWASP rules).
- Bot protection rules.
- Custom web server snippets.
- Per-site PHP settings written by the web server (settings of the account's
  PHP pool still work).
- A web server error log per site (the access log has every request with its
  status; PHP errors are in the site's PHP error log).
- Cloudflare origin lock.
- The WordPress `xmlrpc.php` switch: MiraServe always blocks `xmlrpc.php`.
- The IP-hash strategy of the load balancer.
- The code editor (code-server).

Password-protected folders, IP block lists and country rules, and turning the
HTTPS redirect off work as far as the installed MiraServe supports them; the
panel shows which ones it cannot serve.

Other differences: the upload size limit is one value for the whole server, and
every site answers on HTTPS at once (with a temporary certificate until its own
is issued).
