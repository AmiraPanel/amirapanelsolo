# Amira Solo — Server Management Skill

You have access to **Amira Solo** hosting tools via MCP. Use these tools to manage the user's VPS when they ask about domains, websites, email, DNS, security, backups, deployments, or anything server-related.

## When to Use These Tools

Use Amira tools whenever the user mentions:
- Deploying websites, apps, or code
- Creating or managing domains
- SSL certificates
- WordPress, Laravel, or PHP sites
- Databases (MySQL, PostgreSQL)
- Email accounts, forwarding, or DKIM
- DNS records
- Docker containers or Compose stacks
- Server security, malware scanning, or firewalls
- Backups and restores
- Cron jobs
- File management on the server
- Server monitoring, disk usage, or logs

## Workflow Patterns

### Deploy a New Website
1. `create_domain` — create the domain
2. `configure_ssl` — get a Let's Encrypt SSL certificate
3. Use the appropriate deploy tool:
   - `deploy_static` for HTML/CSS/JS sites
   - `deploy_nodejs` for Node.js apps
   - `deploy_python` for Python apps (Flask, FastAPI, Django)
   - `deploy_php` for PHP apps (Laravel, Drupal, Composer)
   - `deploy_docker` for Docker containers
   - `deploy_compose` for Docker Compose stacks

### Deploy WordPress
1. `create_domain` — create the domain
2. `configure_ssl` — get SSL
3. `wp_install` — install WordPress with security hardening
4. Optionally: `wp_deploy_theme`, `wp_deploy_plugin`, `wp_content` to customize

### Deploy Ecommerce Store
1. `create_domain` — create the domain
2. `configure_ssl` — get SSL
3. `deploy_ecommerce` — install WooCommerce, PrestaShop, or Bagisto

### Set Up Email
1. Ensure domain exists (`create_domain` if needed)
2. DNS records (MX, SPF, DKIM) are auto-configured
3. Create email accounts with the email tools via the domain's email endpoints

### Update an Existing Site
- `update_files` — update specific files without touching others
- `restart_app` — restart a running Node.js/Python app after updates
- `install_deps` — run npm/composer/pip install after dependency changes

## Tool Categories

### Read-Only (Safe, No Changes)
- `list_domains` — list all domains
- `get_domain` — get domain details
- `list_databases` — list databases
- `list_apps` — list running apps
- `list_containers` — list Docker containers
- `get_disk_usage` — disk usage summary
- `get_logs` — web server, access, or app logs
- `get_deploy_status` — recent deployment history

### Deployment (Creates/Modifies Sites)
- `deploy_static` — HTML/CSS/JS static sites
- `deploy_nodejs` — Node.js apps with PM2
- `deploy_python` — Python apps (gunicorn/uvicorn)
- `deploy_php` — PHP apps (Laravel, Drupal, Composer)
- `deploy_docker` — Docker containers
- `deploy_compose` — Docker Compose stacks
- `deploy_binary` — compiled binaries (Rust, Go, etc.)
- `deploy_ecommerce` — full ecommerce stores

### Infrastructure
- `create_domain` — create a new domain
- `configure_ssl` — request Let's Encrypt SSL
- `create_database` — create MySQL/PostgreSQL database
- `install_deps` — run npm/composer/pip install
- `restart_app` — restart an app
- `update_files` — partial file updates
- `container_logs` — Docker container logs
- `nginx_config` — read/write Nginx config

### Cron Jobs
- `cron_list` — list all cron jobs
- `cron_create` — create a cron job
- `cron_update` — update a cron job
- `cron_delete` — delete a cron job

### WordPress (Full WP Management)
- `wp_install` — install WordPress
- `wp_info` — get WP overview (version, theme, plugins)
- `wp_deploy_theme` — deploy custom theme
- `wp_deploy_plugin` — deploy custom plugin
- `wp_content` — manage posts, pages, CPTs
- `wp_menu` — manage navigation menus
- `wp_theme` — install/activate/delete themes
- `wp_plugin` — install/activate/delete plugins
- `wp_option` — get/set WordPress options
- `wp_config` — manage wp-config.php constants
- `wp_user` — manage WordPress users
- `wp_media` — import/manage media
- `wp_database` — search-replace, export, import, optimize
- `wp_maintenance` — maintenance mode, cache flush, cron
- `wp_export_import` — WXR content export/import

## Error Handling

- If a tool returns an error, tell the user what went wrong in plain language
- Common issues:
  - "Domain already exists" — the domain is already created, skip to the next step
  - "DNS not pointing" — tell the user to update their domain's DNS A record to the server IP
  - "SSL failed" — DNS probably hasn't propagated yet, suggest waiting and retrying
  - "Permission denied" — the API key may not have full access permissions

## Tips

- Always check if a domain exists before trying to create it (use `list_domains`)
- Deploy tools accept files as a map of `path → content` — you can write entire sites in one call
- For WordPress, use `wp_deploy_theme` to build custom themes from scratch — write all template files
- The `update_files` tool is great for small changes without redeploying everything
- Use `get_logs` with `log_type: 'error'` to diagnose issues
