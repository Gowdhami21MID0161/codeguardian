#!/usr/bin/env bash
# One-time VM preparation (Ubuntu 24.04). Idempotent; run by infra/vm/deploy.ps1 with sudo.
#  - Docker + Compose v2 from Ubuntu's own packages
#  - 6 GB swap (headroom for Elasticsearch + a running scan)
#  - vm.max_map_count required by Elasticsearch
#  - Docker log rotation so container logs cannot fill the disk
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
if ! command -v docker >/dev/null || ! docker compose version >/dev/null 2>&1; then
  apt-get update -qq
  apt-get install -y -qq docker.io docker-compose-v2 >/dev/null
fi
usermod -aG docker "${SUDO_USER:-azureuser}"
if [ ! -f /etc/docker/daemon.json ]; then
  printf '{\n  "log-driver": "json-file",\n  "log-opts": {"max-size": "20m", "max-file": "5"}\n}\n' > /etc/docker/daemon.json
  systemctl restart docker
fi
systemctl enable --now docker >/dev/null 2>&1
if ! swapon --show | grep -q /swapfile; then
  fallocate -l 6G /swapfile && chmod 600 /swapfile && mkswap /swapfile >/dev/null && swapon /swapfile
  grep -q '^/swapfile' /etc/fstab || echo "/swapfile none swap sw 0 0" >> /etc/fstab
fi
echo "vm.max_map_count=262144" > /etc/sysctl.d/99-elasticsearch.conf
sysctl -q --system
echo "VM ready: $(docker --version), $(docker compose version), swap $(free -m | awk '/Swap/{print $2}') MB"
