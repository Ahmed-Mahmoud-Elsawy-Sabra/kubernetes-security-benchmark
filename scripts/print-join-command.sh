#!/usr/bin/env bash
set -Eeuo pipefail
need() { command -v "$1" >/dev/null 2>&1 || { echo "Missing command: $1" >&2; exit 1; }; }
need kubeadm
sudo kubeadm token create --print-join-command
