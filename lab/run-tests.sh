#!/usr/bin/env bash
# Run the mitigation tests against the lab from ./up.sh and save every output under results/.
# Nothing here sends a malformed request: the client only mounts, and the server only
# records the operations it receives through the kernel's own nfsd tracepoints.
#
#   SSH_CONFIG=ssh_config ./run-tests.sh
#
# The ssh_config needs Host entries nfs2root-server, nfs2root-client and nfs2root-alma.
set -uo pipefail
cd "$(dirname "$0")/.."
SSHC=${SSH_CONFIG:?path to an ssh_config with the three lab hosts}
OUT=results/lab-$(date -u +%Y-%m-%d)
mkdir -p "$OUT"
LOGNAME_=${RUN_NAME:-run}
S="ssh -F $SSHC nfs2root-server"
C="ssh -F $SSHC nfs2root-client"
A="ssh -F $SSHC nfs2root-alma"

SERVER_PRIV=$($S "ip -4 -o addr show eth1 | awk '{print \$4}' | cut -d/ -f1")
SERVER_PUB=$($S "ip -4 -o addr show eth0 | awk '{print \$4}' | head -1 | cut -d/ -f1")
CLIENT_PRIV=$($C "ip -4 -o addr show eth1 | awk '{print \$4}' | cut -d/ -f1")
TRUSTED=192.0.2.10   # TEST-NET-1: the one "trusted" client, which does not exist

# Replace real addresses in saved output with labels.
scrub() { sed -e "s/$SERVER_PRIV/SERVER_PRIV/g" -e "s/$SERVER_PUB/SERVER_PUBLIC/g" -e "s/$CLIENT_PRIV/CLIENT_PRIV/g"; }
log() { echo; echo "===== $* ($(date -u +%H:%M:%SZ))"; }
copy_tools() { for h in nfs2root-server nfs2root-client nfs2root-alma; do scp -q -F "$SSHC" check.sh probe.sh "$h":/root/; done; }

trace_on() {
  $S 'cd /sys/kernel/tracing && echo 0 > tracing_on && echo > trace &&
      for e in nfsd_compound nfsd_compound_status nfsd_clid_fresh nfsd_clid_confirmed nfsd_clid_destroyed; do
        echo 1 > events/nfsd/$e/enable; done && echo 1 > events/sunrpc/svc_authenticate/enable && echo 1 > tracing_on'
}
trace_dump() {
  # Keep the event name and its fields; drop task/CPU/timestamp columns.
  $S 'cd /sys/kernel/tracing && echo 0 > tracing_on && grep -v "^#" trace |
      sed -E "s/^.*\] [^ ]+ +[0-9.]+: //"; echo 0 > events/nfsd/enable; echo 0 > events/sunrpc/svc_authenticate/enable'
}
client_mount() {
  # $1 = mount options. Always unmount after, and report the result in one line.
  $C "mkdir -p /mnt/t; timeout 40 mount -t nfs -o $1,timeo=50,retrans=1 $SERVER_PRIV:/srv/share /mnt/t 2>&1; rc=\$?;
      if [ \$rc = 0 ]; then echo \"mounted: \$(grep ' /mnt/t ' /proc/mounts | grep -o 'vers=[0-9.]*')\"; umount /mnt/t; else echo \"mount exit \$rc\"; fi"
}
server_check() { $S '/root/check.sh; echo "exit=$?"'; }

{
echo "check.sh sha256 $(sha256sum check.sh | cut -c1-16), probe.sh sha256 $(sha256sum probe.sh | cut -c1-16), run-tests.sh sha256 $(sha256sum lab/run-tests.sh | cut -c1-16)"
log "setup: host guard on the public NIC first, then the NFS server"
$S "nft list table inet guard >/dev/null 2>&1 || {
      nft add table inet guard
      nft add chain inet guard input '{ type filter hook input priority -100; policy accept; }'
      nft add rule inet guard input iifname eth0 tcp dport { 111, 2049 } drop
      nft add rule inet guard input iifname eth0 udp dport { 111, 2049 } drop; }
    nft list table inet guard | grep drop
    export DEBIAN_FRONTEND=noninteractive; apt-get -qq update >/dev/null; apt-get -qq install -y nfs-kernel-server >/dev/null 2>&1
    systemctl is-active nfs-server"
$C 'export DEBIAN_FRONTEND=noninteractive; apt-get -qq install -y nfs-common >/dev/null 2>&1; echo client ready'
copy_tools
log "0. server: stock Ubuntu nfs-kernel-server, one export for $TRUSTED only"
$S "mkdir -p /srv/share /srv/other && echo hello > /srv/share/hello.txt &&
    echo '/srv/share $TRUSTED(rw,sync,no_subtree_check)' > /etc/exports && exportfs -ra && exportfs -v"
$S 'uname -r; uname -v; dpkg-query -W linux-image-$(uname -r); sed -n "/^\[nfsd\]/,/^\[/p" /etc/nfs.conf | grep -v "^#"; cat /proc/fs/nfsd/versions; echo; ss -Htln "sport = :2049"'

log "1. check.sh on the stock server"
server_check

log "2. probe from the internet side (this machine) to the public address"
./probe.sh "$SERVER_PUB"; echo "exit=$?"

log "3. probe from the client in the same VPC to the private address"
$C "/root/probe.sh $SERVER_PRIV; echo exit=\$?"

log "4a. client that matches NO export mounts with vers=4.2; server traces what it processed"
trace_on
client_mount vers=4.2
trace_dump

log "4b. client added to a different, read-only export; it asks for /srv/share, which it may not mount"
$S "echo '/srv/other $CLIENT_PRIV(ro,sync,no_subtree_check)' >> /etc/exports && exportfs -ra && exportfs -v"
trace_on
client_mount vers=4.2
trace_dump | head -16
server_check

log "5. mitigation A: vers4.1=n and vers4.2=n in /etc/nfs.conf"
$S "sed -i '/^\[nfsd\]/a vers4.1=n\nvers4.2=n' /etc/nfs.conf && sed -n '/^\[nfsd\]/,/^\[/p' /etc/nfs.conf | grep -v '^#' &&
    systemctl restart nfs-server && cat /proc/fs/nfsd/versions; echo"
server_check
trace_on
log "5a. vers=4.2 and vers=4.1 from the same client"
client_mount vers=4.2
client_mount vers=4.1
trace_dump
log "5b. mount the export the client is allowed (/srv/other) with no vers= option"
trace_on
$C "timeout 40 mount -t nfs -o ro,timeo=50,retrans=1 $SERVER_PRIV:/srv/other /mnt/t 2>&1; grep ' /mnt/t ' /proc/mounts | grep -o 'vers=[0-9.]*'; ls /mnt/t >/dev/null && echo 'listing works'; umount /mnt/t"
trace_dump | head -12
log "5c. reboot the server: does the setting survive?"
$S 'systemctl reboot' 2>/dev/null
sleep 20
for i in $(seq 1 30); do $S 'true' 2>/dev/null && break; sleep 5; done
$S 'uptime -s; systemctl is-active nfs-server; cat /proc/fs/nfsd/versions; echo'

log "6. mitigation B: undo A, firewall tcp/2049 to $TRUSTED only (nftables)"
$S "sed -i '/^vers4.1=n$/d; /^vers4.2=n$/d' /etc/nfs.conf && systemctl restart nfs-server && cat /proc/fs/nfsd/versions; echo
    nft add table inet nfs2root
    nft add chain inet nfs2root input '{ type filter hook input priority -10; policy accept; }'
    nft add rule inet nfs2root input ip saddr $TRUSTED tcp dport 2049 accept
    nft add rule inet nfs2root input tcp dport 2049 drop
    nft add rule inet nfs2root input udp dport 2049 drop
    nft list table inet nfs2root"
client_mount vers=4.2
$C "/root/probe.sh $SERVER_PRIV; echo exit=\$?"
server_check
$S 'nft delete table inet nfs2root'

log "7. mitigation C: stop the NFS server"
$S 'systemctl stop nfs-server; systemctl is-active nfs-server; cat /proc/fs/nfsd/threads; ss -Htln "sport = :2049" | wc -l; lsmod | grep -c "^nfsd"'
server_check
$C "/root/probe.sh $SERVER_PRIV; echo exit=\$?"
$S 'systemctl start nfs-server'

log "8. Debian 13 client: kernel check"
$C 'uname -r; uname -v; /root/check.sh; echo "exit=$?"'

log "9. AlmaLinux 9: kernel check before the update"
$A 'uname -r; /root/check.sh; echo "exit=$?"'
log "9a. dnf update kernel (not rebooted yet)"
$A 'dnf -q -y update kernel >/dev/null 2>&1; rpm -q kernel | sort -V; /root/check.sh > /tmp/c.out; rc=$?; grep -E "status|installed|VERDICT|note" /tmp/c.out; echo "exit=$rc"'
log "9b. reboot into the new kernel"
$A 'systemctl reboot' 2>/dev/null
sleep 20
for i in $(seq 1 30); do $A 'true' 2>/dev/null && break; sleep 5; done
$A 'uptime -s; uname -r; /root/check.sh; echo "exit=$?"'
} 2>&1 | scrub | tee "$OUT/$LOGNAME_.log"
