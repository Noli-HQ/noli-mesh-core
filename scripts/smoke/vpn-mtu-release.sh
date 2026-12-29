#!/usr/bin/env bash
# Disposable privileged namespace on the GitHub-hosted Linux runner.
set -euo pipefail
DESKTOP_TAGS=$(python3 scripts/release/build.py tags)
docker run --rm --cap-add=NET_ADMIN --cap-add=NET_RAW \
  -e NOLI_MESH_DISPOSABLE_NAMESPACE=1 \
  -e NOLI_MESH_TEST_TAGS="$DESKTOP_TAGS" \
  --mount type=bind,src="$PWD",dst=/work -w /work \
  golang:1.27.4-bookworm bash -euc \
  'apt-get update -qq; apt-get install -y -qq iproute2 iptables openssh-client; bash scripts/smoke/vpn-mtu-linux.sh'
