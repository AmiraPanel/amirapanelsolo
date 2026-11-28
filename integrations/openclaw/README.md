# @amira/openclaw-skill

Manage your VPS from WhatsApp, Telegram, Discord, and 20+ messaging platforms using [Amira Solo](https://amirapanel.com) + [OpenClaw](https://github.com/openclaw/openclaw).

## What This Does

This OpenClaw skill connects your AI assistant to Amira Solo's MCP tools, letting you manage your entire VPS from any messaging app:

- Deploy websites and apps (static, Node.js, Python, PHP, Docker)
- Manage WordPress (install, themes, plugins, content)
- Configure domains, SSL, DNS
- Manage databases (MySQL, PostgreSQL)
- Set up email accounts
- Monitor server health and logs
- Run security scans
- Manage backups and cron jobs

## Prerequisites

- [OpenClaw](https://github.com/openclaw/openclaw) installed and running
- [Amira Solo](https://amirapanel.com) installed on your VPS
- An Amira API key (create one at your panel's MCP page)

## Installation

```bash
openclaw plugins install @amira/openclaw-skill
```

## Configuration

Edit your `~/.openclaw/openclaw.yaml` and add the plugin config:

```yaml
plugins:
  @amira/openclaw-skill:
    amiraUrl: "https://your-server:3080"  # Optional — auto-detects on localhost
    apiKey: "amira_key_YOUR_API_KEY_HERE"
```

If Amira Solo is running on the same machine as OpenClaw, you can omit `amiraUrl` — it will be auto-detected.

## Usage

Once configured, just talk to your AI assistant via any connected messaging platform:

**WhatsApp:**
> "Deploy my portfolio site to example.com"

**Telegram:**
> "Create a WordPress blog at blog.example.com"

**Discord:**
> "How much disk space is left on my server?"

The AI assistant will automatically use Amira's MCP tools to fulfill your requests.

## Getting an API Key

1. Log into your Amira Solo panel
2. Go to **MCP / AI Deploy**
3. Click **Create API Key**
4. Copy the key (starts with `amira_key_`)
5. Add it to your OpenClaw config

## How It Works

```
You (WhatsApp/Telegram/Discord)
  → OpenClaw Gateway
    → AI Agent (Claude/GPT/Gemini/Llama)
      → Amira Solo MCP Server
        → Your VPS
```

The skill registers Amira as an MCP server and provides a `SKILL.md` that teaches the LLM how to use all available hosting tools effectively.

## License

AGPL-3.0-only, as the rest of this repository (see LICENSE).
