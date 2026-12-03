#!/usr/bin/env bash
# Destroy every droplet tagged nfs2root and the lab firewall.
set -uo pipefail
doctl compute droplet delete --tag-name nfs2root --force
fw=$(doctl compute firewall list --format ID,Name --no-header | awk '$2=="nfs2root-lab"{print $1}')
[ -n "$fw" ] && doctl compute firewall delete "$fw" --force
sleep 5
echo "left with tag nfs2root:"; doctl compute droplet list --tag-name nfs2root --format Name --no-header
