#!/usr/bin/env bash
# Create the throwaway lab: three 1 GB droplets on DigitalOcean, tagged nfs2root.
#   server: Ubuntu 24.04 with nfs-kernel-server (its tracker had no fixed kernel when we ran this)
#   client: Debian 13, used as the NFS client and to test the Debian kernel check
#   alma:   AlmaLinux 9, to test the RHEL-family kernel check before and after the update
# A cloud firewall allows SSH from MY_IP only, and any traffic between the lab droplets.
# No NFS port is reachable from the internet at any point. Tear down with ./down.sh.
#
#   MY_IP=203.0.113.7 SSH_KEY_ID=12345 ./up.sh
set -euo pipefail
: "${MY_IP:?set MY_IP to the address you SSH from}"
: "${SSH_KEY_ID:?set SSH_KEY_ID (doctl compute ssh-key list)}"
REGION=${REGION:-ams3}
SIZE=${SIZE:-s-1vcpu-1gb}
TAG=nfs2root

doctl compute tag create $TAG >/dev/null 2>&1 || true

# Create the firewall first. It is tagged, but see below: we also attach it by droplet ID.
doctl compute firewall create --name nfs2root-lab --tag-names $TAG \
  --inbound-rules "protocol:tcp,ports:22,address:$MY_IP/32 protocol:tcp,ports:all,tag:$TAG protocol:udp,ports:all,tag:$TAG protocol:icmp,tag:$TAG" \
  --outbound-rules "protocol:tcp,ports:all,address:0.0.0.0/0,address:::/0 protocol:udp,ports:all,address:0.0.0.0/0,address:::/0 protocol:icmp,address:0.0.0.0/0,address:::/0" \
  --format ID,Name

for pair in server:ubuntu-24-04-x64 client:debian-13-x64 alma:almalinux-9-x64; do
  name=nfs2root-${pair%%:*}; image=${pair#*:}
  doctl compute droplet create "$name" --image "$image" --size "$SIZE" --region "$REGION" \
    --ssh-keys "$SSH_KEY_ID" --tag-name $TAG --enable-private-networking --wait --format ID,Name >/dev/null &
done
wait

# In our first run the tag alone did not filter the new droplets: a port on them answered
# from the internet minutes after creation. Attaching by ID fixed it. Do both, then verify.
fw=$(doctl compute firewall list --format ID,Name --no-header | awk '$2=="nfs2root-lab"{print $1}')
ids=$(doctl compute droplet list --tag-name $TAG --format ID --no-header | paste -sd, -)
doctl compute firewall add-droplets "$fw" --droplet-ids "$ids"
for i in $(seq 1 30); do
  st=$(doctl compute firewall get "$fw" --format Status --no-header)
  [ "$st" = succeeded ] && break; sleep 5
done
doctl compute droplet list --tag-name $TAG --format Name,PublicIPv4,PrivateIPv4,Image,Status

cat <<'MSG'

Before installing anything, verify the firewall from OUTSIDE the lab (this machine):
  ssh root@<droplet> 'timeout 60 python3 -m http.server 40123 >/dev/null 2>&1 &'
  curl -m 8 http://<droplet public IP>:40123/    # must time out
Then run-tests.sh also drops 111 and 2049 on the public NIC with nftables before it installs NFS.
MSG
