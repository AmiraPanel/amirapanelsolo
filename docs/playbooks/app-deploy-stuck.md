---
id: app-deploy-stuck
title: A Git/Docker app does not redeploy (stuck on "Building", push does nothing)
products: [pro, solo]
symptoms: ["redeploy does nothing", "still old version after push", "build in progress", "stuck building", "A build is already in progress for this container", "webhook deploy not working", "latest commit not deployed"]
tools: [list_containers, docker_rebuild, container_logs, docker_inspect, git_deploy, git_deploy_status, get_deploy_status, monitor_resources, docker_engine_info]
since: 1.35.1
---

# A Git/Docker app does not redeploy

## Symptoms

The developer pushes to GitHub (or presses Redeploy) and the app keeps
running the old version. The panel shows the last deploy as **Building** for
a long time, and new deploys are refused with "A build is already in progress
for this container".

## Diagnose

1. `list_containers` / the app's Deploy history: is the newest deploy
   `building` / `pending` for much longer than a normal build (compare with
   the previous successful deploys, e.g. 2–4 minutes)?
2. Is a build actually running? `container_logs` shows the running app, not
   the build; `docker_engine_info` / `monitor_resources` show whether the
   server is busy compiling. No CPU use and no progress = nothing is building.
3. Did the panel restart at that time (an upgrade, a reboot)? Builds run
   inside the panel process; a restart kills the build but, before panel
   1.35.1, left its record on "building" — and that record blocks every later
   deploy of the app.

## Fix

- Panel **1.35.1 or later** clears these leftovers by itself at start-up
  (the stuck deploy is marked failed with "The panel restarted while this
  build ran"). Upgrade with `panel_update`, then redeploy.
- Older panels: the server admin marks the stuck deploy event failed in the
  panel database (`docker_deploy_events.status = 'failed'` for that one id),
  then `docker_rebuild` (or push again).
- If a build really fails, its log is in the deploy history; read the first
  error (missing build ARG, out of memory while compiling, a changed lock
  file) before retrying.

## Don't

- Don't delete and re-create the app to "unstick" it (you lose its settings,
  volumes and webhook).
- Don't restart Docker or the whole server; the running old version keeps
  serving visitors while you fix the deploy.

## Check

The new deploy reaches **success**, the container's created time is new, and
the site answers.

## Real case

waapi.example.la on panel.example-apps.com (2026-11-04): a push started a build at
09:12; the Solo 1.20.0 upgrade restarted the panel at 09:14, killing it. The
record stayed "building" and Codex's redeploys over MCP were refused. Marked
failed, rebuilt — success in 4 minutes.
