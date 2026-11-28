---
id: deploy-app-with-ai
title: Deploy an app with an AI agent (Codex, Claude, ChatGPT) over MCP
products: [pro, solo]
symptoms: ["deploy my app", "deploy from GitHub", "replace docker compose", "move off docker compose", "need another database user", "runtime database role", "cannot create role", "docker build failed", "cannot resolve host during build", "request too large", "permission denied .docker", "postgres container will not start", "which deploy tool"]
tools: [deploy_git, git_credentials_list, db_user_create, db_user_grant, db_user_list, git_deploy, git_setup_webhook, deploy_docker, deploy_compose, docker_build_image, deploy_nodejs, deploy_python, deploy_php, deploy_static, upload_open, upload_status, create_database, list_databases, cloudflare_tunnel_route, docker_update_env, container_logs, get_deploy_status]
since: 1.35.3
---

# Deploy an app with an AI agent over MCP

Pick the path first; most failed deploys used the wrong one.

## 1. Choose the path

| The app | Use | Why |
|---|---|---|
| In a Git repository with a Dockerfile | **`deploy_git`** (one container per service; `git_credentials_list` for a private repo) | Builds on the server with network, keeps a deploy history, rebuilds on every push (the GitHub webhook is registered for you) |
| Plain Node.js / Python app in a Git repository | **Git app** (`git_deploy`, then `git_setup_webhook`) | Runs as the site's user without Docker |
| Several services (app + worker + cache) | `deploy_git` once per service (preferred), or `deploy_compose` | One stack per site; files in `<site>/.docker` (never served: every site config denies dot-folders) |
| One container from a public image | `deploy_docker` | No build needed |
| Plain Node.js / Python / PHP / static code | `deploy_nodejs` / `deploy_python` / `deploy_php` / `deploy_static`, or the **Deploy** page (upload a folder or zip) | The panel detects the type and runs it as the site's user |
| A Dockerfile without a repository | `docker_build_image` (Dockerfile + files, at most 10 MB of context) | Small builds only |

## 2. Big files

Never put large files (release archives, database dumps, media) inline in a
tool call — requests are size-limited. Use the chunked upload: `upload_open`
(it returns where to send the parts), then `upload_status`; extract or import
from there.

## 3. Builds need the internet

Panels from **1.35.3** build MCP images with normal networking (`apt`, `npm`,
`cargo` work). Older panels built `docker_build_image` / `deploy_docker`
images with **no network**, so `RUN apt-get install …` failed with "could not
resolve host": upgrade (`panel_update`), or use a Git app, whose builds always
had network.

## 4. Databases: use the panel's, not a container

Containers run as the **site's own user**, not root (a hosting rule). Images
that expect to start as root and change owner — the official `postgres`,
`mysql`, `mariadb` images — fail on their data folder. Instead:

- `create_database` (PostgreSQL for container apps): the panel's database server, with
  backups, users and the database manager included.
- From a container, connect to PostgreSQL at `172.17.0.1:5433` with the user
  the panel created. The panel's MySQL listens only on `127.0.0.1` (for PHP
  sites), so containerised apps should use PostgreSQL.
- An app that needs more than one login (a runtime user with fewer rights
  than the migration user, a read-only user): `db_user_create` +
  `db_user_grant`. Users carry the account prefix and can never be
  superuser or create roles; a design that needs a login-less owner role or
  role memberships needs the server administrator.
- Put the connection string in the app's environment (`docker_update_env`).
  Secret values are hidden from AI tools in results; sending the hidden
  placeholder back keeps the real value.

## 5. Make it reachable

- Domain on this server: the site's address works once its DNS points here
  (or `cloudflare_tunnel_route` when the panel uses a Cloudflare Tunnel —
  then the app must not also publish the port publicly).
- Check: the public URL answers, `container_logs` show no errors,
  `get_deploy_status` shows success.

## Don't

- Don't build on your own machine and copy images or binaries to the server
  when a Git app or a server build works — the next deploy cannot be
  reproduced by anyone else.
- Don't run a database in Compose next to the panel's database server.
- Don't change Docker networking or DNS on the server to make a build work.

## Real case

app.example-wa.com on panel.example-apps.com (2026-11-06, Codex): the upload hit the
request-size limit (should have used `upload_open`), `docker_build_image`
had no network (fixed in 1.35.3), `deploy_compose` failed with "Permission
denied" on a `.docker` folder the panel had created as root (fixed in
1.35.3), and the `postgres` image would not start as the site's user (use
`create_database`). The app went live after Codex compiled locally and
reworked the database image.

example-business on panel.example-apps.com (2026-11-09, Codex): moving from
`docker compose` to the panel stalled because MCP had no Git-build tool and no
way to add the app's runtime/coordinator database logins. Added `deploy_git`,
`git_credentials_list` and the `db_user_*` tools (Pro 1.38.0, Solo 1.23.0);
the roles that need a login-less owner were created by the administrator.
