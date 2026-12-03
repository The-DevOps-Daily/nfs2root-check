#!/usr/bin/env bash
# Create the throwaway lab: three 1 vCPU / 1 GB droplets on DigitalOcean, tagged nfs2root.
#   server: Ubuntu 24.04 with nfs-kernel-server (its tracker had no fixed kernel when we ran this)
#   client: Debian 13, used as the NFS client and to test the Debian kernel check
#   alma:   AlmaLinux 9, to test the RHEL-family kernel check before and after the update
# A cloud firewall allows SSH from MY_IP only, and any traffic between the lab droplets.
# The script then proves from this machine that a test port on every droplet is filtered,
# and destroys the lab if it is not. Tear down with ./down.sh.
#
#   MY_IP=203.0.113.7 SSH_KEY_ID=12345 ./up.sh
set -euo pipefail
: "${MY_IP:?set MY_IP to the address you SSH from}"
: "${SSH_KEY_ID:?set SSH_KEY_ID (doctl compute ssh-key list)}"
REGION=${REGION:-ams3}
SIZE=${SIZE:-s-1vcpu-1gb}
TAG=nfs2root
HERE=$(cd "$(dirname "$0")" && pwd)
# Any failure from here on destroys whatever was created.
trap 'echo "up.sh failed, destroying the lab"; "$HERE/down.sh"' ERR
SSHO=(-o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="${KNOWN_HOSTS:-$HOME/.ssh/known_hosts}" -o ConnectTimeout=5)

doctl compute tag create $TAG >/dev/null 2>&1 || true

doctl compute firewall create --name nfs2root-lab --tag-names $TAG \
  --inbound-rules "protocol:tcp,ports:22,address:$MY_IP/32 protocol:tcp,ports:all,tag:$TAG protocol:udp,ports:all,tag:$TAG protocol:icmp,tag:$TAG" \
  --outbound-rules "protocol:tcp,ports:all,address:0.0.0.0/0,address:::/0 protocol:udp,ports:all,address:0.0.0.0/0,address:::/0 protocol:icmp,address:0.0.0.0/0,address:::/0" \
  --format ID,Name

pids=()
for pair in server:ubuntu-24-04-x64 client:debian-13-x64 alma:almalinux-9-x64; do
  name=nfs2root-${pair%%:*}; image=${pair#*:}
  doctl compute droplet create "$name" --image "$image" --size "$SIZE" --region "$REGION" \
    --ssh-keys "$SSH_KEY_ID" --tag-name $TAG --enable-private-networking --wait --format ID,Name >/dev/null &
  pids+=($!)
done
for p in "${pids[@]}"; do wait "$p"; done

# In our first run the tag alone did not filter the new droplets: tcp/2049 answered from the
# internet. Attaching the firewall by droplet ID fixed it. Do both, then prove it.
fw=$(doctl compute firewall list --format ID,Name --no-header | awk '$2=="nfs2root-lab"{print $1}')
ids=$(doctl compute droplet list --tag-name $TAG --format ID --no-header | paste -sd, -)
doctl compute firewall add-droplets "$fw" --droplet-ids "$ids"
st=
for i in $(seq 1 30); do
  st=$(doctl compute firewall get "$fw" --format Status --no-header)
  [ "$st" = succeeded ] && break
  sleep 5
done
if [ "$st" != succeeded ]; then echo "firewall status is '$st', destroying the lab"; "$HERE/down.sh"; exit 1; fi

doctl compute droplet list --tag-name $TAG --format Name,Image,Memory,VCPUs,Status

# Prove the firewall from outside: a throwaway listener on 40123 must time out from here.
# A refused connection does not count: it means the packet got through.
list=$(doctl compute droplet list --tag-name $TAG --format Name,PublicIPv4 --no-header)
[ "$(printf '%s\n' "$list" | grep -c .)" = 3 ] || { echo "expected 3 droplets, got: $list"; "$HERE/down.sh"; exit 1; }
checked=0
while read -r name ip; do
  [ -n "$ip" ] || { echo "$name has no public IP yet, destroying the lab"; "$HERE/down.sh"; exit 1; }
  for i in $(seq 1 30); do ssh "${SSHO[@]}" "root@$ip" true 2>/dev/null </dev/null && break; sleep 5; done
  ssh "${SSHO[@]}" "root@$ip" 'nohup timeout 60 python3 -m http.server 40123 >/dev/null 2>&1 & sleep 2; ss -Htln "sport = :40123" | grep -q 40123' </dev/null ||
    { echo "$name: could not start the test listener, destroying the lab"; "$HERE/down.sh"; exit 1; }
  rc=0; timeout 8 bash -c 'exec 3<>"/dev/tcp/$1/40123"' x "$ip" 2>/dev/null || rc=$?
  if [ $rc != 124 ]; then
    echo "$name: test port did not time out from outside (rc=$rc), destroying the lab"; "$HERE/down.sh"; exit 1
  fi
  echo "$name: test port 40123 timed out from outside (ok)"
  checked=$((checked + 1))
done <<< "$list"
[ $checked = 3 ] || { echo "only $checked of 3 droplets checked, destroying the lab"; "$HERE/down.sh"; exit 1; }
