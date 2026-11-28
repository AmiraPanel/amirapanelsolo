#!/usr/bin/env bash
# Amira Solo — Docker engine, Buildx and the Compose v2 plugin.
#
# The panel's container features (services::docker, services::apps,
# services::git_deploy, the MCP deploy tools) all shell out to `docker`:
#   docker build / create / run / start / stop / logs / stats / prune
#   docker compose -f <path> up -d        <- Compose **v2**, a docker subcommand
# The anchored sudo rules in installer/solo/lib/sudoers.sh expect exactly those
# binaries at /usr/bin/docker. A fresh box had no Docker at all, so every
# container deploy failed on a brand-new install — this component closes that.
#
# Ubuntu's own packages are used on purpose: docker.io, docker-buildx and
# docker-compose-v2 are supported by the distro and keep `docker` at
# /usr/bin/docker, which is what the sudoers rules are anchored to. (Docker's
# upstream repo installs to /usr/bin/docker as well, but pulls in its own
# containerd and needs a third-party key — not worth it here.)

install_docker() {
    print_header "Installing Docker"

    if command_exists docker && docker compose version >/dev/null 2>&1; then
        log_info "Docker already installed: $(docker --version 2>/dev/null)"
    else
        log_step "Installing Docker engine, Buildx and Compose v2..."
        apt_install docker.io docker-buildx docker-compose-v2
    fi

    if [[ ! -x /usr/bin/docker ]]; then
        log_error "docker is not at /usr/bin/docker — the panel's sudo rules are anchored to that path"
        return 1
    fi

    # Container logs are unbounded by default and have filled panel disks
    # before; cap them and keep the daemon's own log quiet.
    if [[ ! -f /etc/docker/daemon.json ]]; then
        log_step "Writing /etc/docker/daemon.json (log rotation)..."
        mkdir -p /etc/docker
        cat > /etc/docker/daemon.json <<'EOF'
{
  "log-driver": "json-file",
  "log-opts": { "max-size": "20m", "max-file": "3" },
  "live-restore": true
}
EOF
    fi

    service_enable_start docker

    # `docker compose` must work as a subcommand (v2), not the legacy
    # docker-compose script: the sudoers rule and the panel both use the former.
    if ! docker compose version >/dev/null 2>&1; then
        log_error "docker compose (v2 plugin) is not available — container deploys will fail"
        return 1
    fi

    if docker info >/dev/null 2>&1; then
        # The hosting accounts' one-time build container (sudoers.sh
        # BUILDKIT_IMAGE), fetched now; a failure is a warning (the first
        # build fetches it, under its own two-minute limit).
        if ! timeout -k 10 300 docker pull -q moby/buildkit:v0.35.0 >/dev/null 2>&1; then
            log_warn "The build container image moby/buildkit:v0.35.0 could not be fetched now; the first Docker build fetches it"
        fi
        log_success "Docker ready: $(docker --version | cut -d, -f1), $(docker compose version --short 2>/dev/null)"
    else
        log_error "Docker installed but the daemon is not responding (docker info failed)"
        return 1
    fi
}
