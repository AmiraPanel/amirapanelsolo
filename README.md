# Amira Solo Community

**Host websites and email on your own server, even one with no public IP.**

Amira Solo is a hosting control panel for one server and one owner: your VPS, a
machine at home, or a box in the office. It is Cloudflare-first. Cloudflare
Tunnel serves your sites from a server behind NAT, and Cloudflare Access puts a
login in front of the admin areas. AI assistants can run the server for you
through 163 built-in MCP tools.

This repository is the **Community edition**, free and open source under the
[GNU AGPLv3](LICENSE). It is built by [AmiraTech](https://amiratech.io) (a brand of Multimedia & Technology Solutions Sole Co., LTD),
which also sells Solo Full and Amira Agency on
[amirapanel.com](https://amirapanel.com).

## What you get

- **Websites:** static sites, PHP 8.1 to 8.4 with one PHP-FPM pool per account, Node.js and Python apps, Docker containers.
  - served by [MiraServe](docs/MIRASERVE.md) (the default of the release package) or by Nginx;
  - one-click WordPress and Laravel;
  - redirects, custom error pages, hotlink protection and password-protected folders;
  - a web file manager, a terminal and SSH keys.
- **SSL:** Let's Encrypt certificates, issued and renewed automatically. Before it asks Let's Encrypt, Solo checks that DNS points at the server and tells you exactly what to fix if it doesn't.
- **Cloudflare:**
  - your zones and DNS records kept in sync;
  - **Cloudflare Tunnel**, to serve sites, the panel and webmail from a server without a public IP or open ports;
  - **Cloudflare Access** in front of admin areas;
  - real visitor IPs in logs, fail2ban and the WAF.
- **Behind NAT:** Solo detects the public address and puts it, not 192.168.x.x, in your DNS records. It follows the address when it changes.
- **DNS:** your own authoritative DNS (PowerDNS), or Cloudflare.
- **Email:** Postfix, Dovecot and Rspamd, with webmail, DKIM/SPF/DMARC, mail logs and the mail queue.
- **Databases:** MySQL and PostgreSQL, with a built-in database manager.
- **Security:** firewall (UFW), fail2ban, ModSecurity WAF with the OWASP Core Rule Set (on Nginx), IP block lists, the Security Checkup, automatic OS security updates, and malware/rootkit/Lynis scans from the UI.
- **Backups:** local backups with schedules.
- **Monitoring:** CPU, memory, disk and network charts, a live view of each app, service status and alerts.
- **AI:** 163 MCP tools that let Claude, ChatGPT and other MCP clients manage domains, SSL, DNS, email, databases, files (including resumable large uploads), WordPress, apps and Docker. Every call is authenticated, scoped and audited.

## Community and Solo Full

| | Community (this repo) | Solo Full |
|---|---|---|
| Everything listed above | ✅ | ✅ |
| Cloudflare Tunnel and Access | ✅ | ✅ |
| MCP tools | 163 | 211 |
| AI automation tools (e-commerce store deploys, security automation) | — | ✅ |
| Bot Protection (bot activity per site, scraping detection, Auto-protect, outgoing connection limits) | — | ✅ |
| WordPress Security & Toolkit (daily scans, known plugin vulnerabilities, break-in checks, virtual patches, clone to staging, per-site backups) | — | ✅ |
| AI Security Guard (stops web shells, miners and mailbox takeovers; optional AI investigator) | — | ✅ |
| Email marketing (lists, campaigns, reports) | — | ✅ |
| Remote backups (S3, Backblaze B2, Google Cloud Storage, Google Drive, SFTP) | — | ✅ |
| Email IP pool with RBL monitoring and warm-up | — | ✅ |
| AI assistant inside the panel | — | ✅ |
| Import a cPanel account, including .htaccess conversion | — | ✅ |
| License | GNU AGPLv3 | Commercial |

The rule: you can do everything yourself in the panel; Solo Full adds AI
automation, security automation and a few separate products. See
[amirapanel.com/pricing](https://amirapanel.com/pricing).

## Install

On a fresh **Ubuntu 24.04 LTS** server (x86_64, 1 GB RAM and 10 GB disk minimum), as root:

```bash
curl -fsSL https://get.amirapanel.com/solo | bash
```

That installs the official build from amirapanel.com. It is a single binary
that also contains Solo Full, which stays locked without a license. Without a
license it gives you exactly the Community feature set described here. To run
only code from this repository, build it yourself (below).

The release package installs **MiraServe 0.1.14** as the web server. MiraServe
is separate free software (Apache-2.0 OR MIT), not built from this repository;
see [docs/MIRASERVE.md](docs/MIRASERVE.md). To install Nginx instead, run the
installer with `AMIRA_SOLO_WEB_SERVER=nginx`.

When the install finishes, open `https://<your-server>/` and follow the setup
wizard (hostname, DNS: Cloudflare or self-managed, Let's Encrypt).

To upgrade an install of the official build later: `sudo amira-solo-upgrade --yes`.
That installs the official package. A panel you built from this repository is
upgraded from your checkout instead (see below).

## What this software contacts

The panel and its installer make these outbound connections. Everything else
(Let's Encrypt, Cloudflare, Docker images, Git repositories, webhooks, mail)
happens only when you set it up or ask for it.

| What | When | To | How to turn it off |
|---|---|---|---|
| Install report: a random installation ID, the Amira Solo version, source or release install, the OS, CPU cores, RAM and disk size (and the license key, if one is set). No hostname, no domains, no content. The installer prints it. | once, at the end of an install | `license.amirapanel.com` | install with `AMIRA_TELEMETRY=0` |
| Update check: downloads the number of the latest version. | every 12 hours | `amirapanel.com` | set the panel setting `update_check_enabled` to `false` (table `panel_settings`) |
| GeoIP and network (ASN) databases (DB-IP Lite, CC BY 4.0), for visitor countries in the statistics and network rules. | checked daily; downloaded when missing or a month old | `amirapanel.com`, then `download.db-ip.com` | there is no switch yet |
| Kernel security advisories, to tell you when a kernel update fixes a known problem. | at most every 12 hours, only while OS updates are waiting | `amirapanel.com` | set `guard_settings.vuln_feed_url` to another HTTPS address (your own mirror) |
| Cloudflare's published address ranges, so visitors that come through Cloudflare are recognised by their real address. | daily, whether or not you use Cloudflare | `www.cloudflare.com` (`/ips-v4`, `/ips-v6`) | there is no switch yet |
| The server's public IPv4 address, to pick the mail host name from its reverse DNS when the system host name is not a full name. | once, during the install (mail setup), only when the host name is not a full name and `MAIL_HOSTNAME` is not set | `ifconfig.me` | install with `MAIL_HOSTNAME=mail.example.com` |
| Public address check, on a server with a private address (behind NAT), to keep DNS records right. | every 5 minutes, only behind NAT | `api.ipify.org` (or the dynamic-DNS provider you chose) | set the public address by hand in the panel |
| Mail blocklist check: DNS lookups of the server's own public addresses at public blocklists (RBLs such as Spamhaus), to warn you when mail from the server would be refused. | every 6 hours | the blocklists' DNS servers | there is no switch yet |
| Remote images in received mail, when a webmail user opens such a message: the server fetches them (public addresses only), so the sender sees the server's address, not the reader's. Cached one day per address. | when a message with remote images is shown | the image's own server | none yet; it happens only for mail that contains remote images |
| Dynamic DNS: the public address, to update your DNS records when it changes. | every 5 minutes, only when you switch dynamic DNS on | `api.ipify.org`, `icanhazip.com` or `ifconfig.me` (your choice) | switch dynamic DNS off |
| Install and upgrade downloads: the release package, MiraServe, tools such as WP-CLI and code-server (pinned versions with checksums), Ubuntu packages. | when you install or upgrade | `amirapanel.com`, `github.com`, Ubuntu mirrors | install from a local tarball (`installer/install.sh` in an unpacked package), point upgrades at your own mirror with `AMIRA_SOLO_DOWNLOADS`, or upgrade a source build with `upgrade.sh --local` |

**How downloads are checked.** The release package and its upgrades are
checked against a SHA-256 checksum that is downloaded from the same server
(`amirapanel.com`) as the package; WP-CLI and code-server, and cloudflared
for Cloudflare Tunnel, are checked against SHA-256 checksums written into the
installer (`installer/lib/pinned_tools.sh`, `installer/cloudflare-helper.sh`). Nothing is signed: a checksum from the same
origin protects against a damaged download, not against a compromised server.
The GeoIP databases and the advisory feed are checked only for their format.
If you need more, build from source and install from your own tarball.

The official build from amirapanel.com also sends a daily heartbeat (the
version, the number of domains and accounts, uptime) while it has a license.
Panels built from this repository have no license client and send no heartbeat.

```bash
curl -fsSL https://get.amirapanel.com/solo | AMIRA_TELEMETRY=0 bash
# or, from a release tarball:
sudo AMIRA_TELEMETRY=0 bash installer/install.sh
```

## Build from source

You need Rust (stable), Node.js 22 and npm.

```bash
# Backend
cd backend
cargo build --release            # target/release/amira-solo

# Frontend
cd ../frontends/solo
npm ci
npm run build                    # build/

# Release tarball for the installer (backend + frontend + migrations + installer)
cd ../..
bash installer/solo/build-release.sh --skip-build --with-miraserve /path/to/miraserve
# or, for a package that installs Nginx:
bash installer/solo/build-release.sh --skip-build --nginx-only
# -> /tmp/amira-solo-release.tar.gz; on the server:
#    tar xzf amira-solo-release.tar.gz && sudo bash installer/install.sh
```

MiraServe is not part of this repository. Build it from
[github.com/MiraServe/miraserve](https://github.com/MiraServe/miraserve)
(MiraServe 0.1.14), or download that release from
[its release page](https://github.com/MiraServe/miraserve/releases/tag/v0.1.14). Its licence files
(`LICENSE-APACHE`, `LICENSE-MIT`, `LICENSE-h2-MIT`, `THIRD-PARTY-LICENSES.md`)
must lie next to the binary you pass to `--with-miraserve`; the package then
carries them in its `miraserve/` folder. `build-release.sh` accepts only the
binary of the official package (same checksum); for your own build of
MiraServe set `AMIRA_MIRASERVE_ANY=1`. Instead of packing it, you can also give
the installer a binary with `AMIRA_MIRASERVE_BIN=/path/to/miraserve`.

**Upgrading a source build:** pull the new version, then on the server run
`sudo bash installer/solo/upgrade.sh --local` from your checkout. It builds the
backend and the frontend and installs them. Do not use `amira-solo-upgrade`:
it would replace your build with the official package.

Configuration lives in `/opt/amira-solo/config/solo.toml`; see
[`config/solo.toml.example`](config/solo.toml.example). Database migrations are
in `backend/amira-solo/migrations/`.

## Repository layout

| Path | What |
|---|---|
| `backend/amira-solo/` | The panel: one Rust binary (Axum, SQLx/PostgreSQL) that serves the API and runs the background tasks |
| `backend/amira-*/` | Libraries the panel uses: MiraServe configuration, OS updates, WAF rules, security checks |
| `frontends/solo/` | The web UI (SvelteKit, Svelte 5, shadcn-svelte, Tailwind) |
| `installer/solo/` | Installer, upgrader, sudoers rules and root helpers |
| `integrations/openclaw/` | Optional OpenClaw skill: manage the server from chat apps |
| `config/` | Example configuration |
| `docs/` | MiraServe notes and the support playbooks the panel shows |

## Contributing

Issues and pull requests are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md).
Contributions need a one-time Contributor License Agreement ([CLA.md](CLA.md));
CONTRIBUTING.md says how to sign it.

Report security problems privately; see [SECURITY.md](SECURITY.md).

## License and trademarks

Amira Solo Community is licensed under the [GNU Affero General Public License
v3.0 only](LICENSE). If you run a modified version and let other people use it
over a network, you must offer them its source code. [NOTICE](NOTICE) and
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) list the third-party software
it is built from.

"Amira", "Amira Panel", "Amira Solo", "AmiraTech" and the Amira logos are
trademarks of Multimedia & Technology Solutions Sole Co., LTD and are not covered by the AGPL. A fork has to use
its own name; see [TRADEMARKS.md](TRADEMARKS.md).

Copyright © 2026 Multimedia & Technology Solutions Sole Co., LTD
