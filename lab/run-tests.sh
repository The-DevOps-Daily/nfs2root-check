#!/usr/bin/env bash
# Run the mitigation tests against the lab from ./up.sh and save a transcript under results/.
# Every remote command is printed as "[host]# command" before its output, so the log is the
# exact record of what ran. Nothing here sends a malformed request: the client only mounts,
# and the server records what it receives through the kernel's own tracepoints.
#
#   SSH_CONFIG=ssh_config RUN_NAME=run ./run-tests.sh
#
# The ssh_config needs Host entries nfs2root-server, nfs2root-client and nfs2root-alma.
set -uo pipefail
cd "$(dirname "$0")/.."
SSHC=${SSH_CONFIG:?path to an ssh_config with the three lab hosts}
OUT=results/lab-$(date -u +%Y-%m-%d)
mkdir -p "$OUT"
LOG="$OUT/${RUN_NAME:-run}.log"
[ -e "$LOG" ] && { echo "$LOG exists; pick another RUN_NAME" >&2; exit 1; }

ssh_to() { ssh -F "$SSHC" -o ConnectTimeout=10 "nfs2root-$1" "$2" </dev/null; }
SERVER_PRIV=$(ssh_to server "ip -4 -o addr show eth1 | awk '{print \$4}' | cut -d/ -f1")
SERVER_PUB=$(ssh_to server "ip -4 -o addr show eth0 | awk '{print \$4}' | head -1 | cut -d/ -f1")
CLIENT_PRIV=$(ssh_to client "ip -4 -o addr show eth1 | awk '{print \$4}' | cut -d/ -f1")
[ -n "$SERVER_PRIV" ] && [ -n "$SERVER_PUB" ] && [ -n "$CLIENT_PRIV" ] || { echo "cannot read lab addresses" >&2; exit 1; }
TRUSTED=192.0.2.10   # TEST-NET-1: the one "trusted" client, which does not exist

# Replace real addresses in the saved transcript with labels.
scrub() { sed -u -e "s/$SERVER_PRIV/SERVER_PRIV/g" -e "s/$SERVER_PUB/SERVER_PUBLIC/g" -e "s/$CLIENT_PRIV/CLIENT_PRIV/g"; }
log() { echo; echo "===== $* ($(date -u +%H:%M:%SZ))"; }
# on HOST CMD: print the command, run it, print its exit status.
on() { echo "[$1]# $2"; ssh_to "$1" "$2" 2>&1; local rc=$?; echo "[exit $rc]"; return $rc; }
local_run() { echo "[local]\$ $*"; "$@" 2>&1; local rc=$?; echo "[exit $rc]"; return $rc; }

die() {
  echo "ABORT: $*"
  ssh_to server 'systemctl stop nfs-server rpcbind.socket rpcbind 2>/dev/null' || true
  exit 1
}
guard_ok() {
  # The guard chain must be exactly the hooked chain with the two drop rules, in that order
  # (nothing that could accept first), and nftables must be enabled and active for reboots.
  # Other tables cannot undo it: a drop in any base chain is final.
  ssh_to server 'want="table inet guard {
chain input {
type filter hook input priority -100; policy accept;
iifname \"eth0\" tcp dport { 111, 2049 } drop
iifname \"eth0\" udp dport { 111, 2049 } drop
}
}"
    got=$(nft list chain inet guard input 2>/dev/null | sed "s/^[[:space:]]*//" | grep -v "^$") || exit 1
    [ "$got" = "$want" ] || exit 1
    [ "$(systemctl is-enabled nftables 2>/dev/null)" = enabled ] || exit 1
    [ "$(systemctl is-active nftables 2>/dev/null)" = active ]' >/dev/null 2>&1
}
outside_closed() {
  # From this machine (the internet side), 2049 on the public address must not answer.
  ./probe.sh "$SERVER_PUB" >/dev/null 2>&1; [ $? = 0 ]
}

trace_on() {
  ssh_to server 'cd /sys/kernel/tracing && echo 0 > tracing_on && echo > trace &&
      for e in nfsd_compound nfsd_compound_status nfsd_clid_fresh nfsd_clid_confirmed nfsd_clid_destroyed; do
        echo 1 > events/nfsd/$e/enable; done && echo 1 > events/sunrpc/svc_authenticate/enable && echo 1 > tracing_on'
}
TRACE_DUMP='cd /sys/kernel/tracing && echo 0 > tracing_on && grep -v "^#" trace | sed -E "s/^.*\] [^ ]+ +[0-9.]+: //"'

{
echo "check.sh sha256 $(sha256sum check.sh | cut -c1-16), probe.sh sha256 $(sha256sum probe.sh | cut -c1-16), run-tests.sh sha256 $(sha256sum lab/run-tests.sh | cut -c1-16)"

log "setup: host guard on the public NIC (kept across reboots), then the NFS server"
on server "cat > /etc/nftables.conf <<'EOF'
#!/usr/sbin/nft -f
flush ruleset
table inet guard {
  chain input {
    type filter hook input priority -100; policy accept;
    iifname \"eth0\" tcp dport { 111, 2049 } drop
    iifname \"eth0\" udp dport { 111, 2049 } drop
  }
}
EOF
nft -c -f /etc/nftables.conf && systemctl enable nftables && systemctl restart nftables && nft list table inet guard" || die "could not load the guard"
# The NFS server may only start when the guard has loaded, also after a reboot.
on server "mkdir -p /etc/systemd/system/nfs-server.service.d && printf '[Unit]\nRequires=nftables.service\nAfter=nftables.service\n' > /etc/systemd/system/nfs-server.service.d/10-guard.conf && systemctl daemon-reload && cat /etc/systemd/system/nfs-server.service.d/10-guard.conf" || die "could not tie nfs-server to the guard"
guard_ok || die "guard rules not loaded"
on server 'export DEBIAN_FRONTEND=noninteractive; apt-get -qq update >/dev/null && apt-get -qq install -y nfs-kernel-server >/dev/null 2>&1; systemctl is-active nfs-server' || die "nfs-server did not start"
guard_ok || die "guard rules missing after install"
outside_closed || die "tcp/2049 answers from outside"
on client 'export DEBIAN_FRONTEND=noninteractive; apt-get -qq update >/dev/null && apt-get -qq install -y nfs-common >/dev/null 2>&1; echo client ready'
for h in server client alma; do
  scp -q -F "$SSHC" check.sh probe.sh "nfs2root-$h":/root/ || die "copy to $h failed"
  on "$h" 'nproc; free -m | awk "/^Mem:/ {print \$2\" MB RAM\"}"'
done

log "0. server: stock Ubuntu nfs-kernel-server, one export for $TRUSTED only"
on server "mkdir -p /srv/share /srv/other && echo hello > /srv/share/hello.txt && echo '/srv/share $TRUSTED(rw,sync,no_subtree_check)' > /etc/exports && exportfs -ra && exportfs -v"
on server 'uname -r; uname -v; dpkg-query -W linux-image-$(uname -r)'
on server 'cat /proc/fs/nfsd/versions; echo; ss -Htln "sport = :2049"'

log "1. check.sh on the stock server"
on server '/root/check.sh'

log "2. probe from the internet side (this machine) to the public address"
local_run ./probe.sh "$SERVER_PUB"

log "3. probe from the client in the same private network"
on client "/root/probe.sh $SERVER_PRIV"

log "4a. client that matches NO export line mounts with vers=4.2; the server traces what it processed"
trace_on
on client "mkdir -p /mnt/t; timeout 40 mount -t nfs -o vers=4.2,timeo=50,retrans=1 $SERVER_PRIV:/srv/share /mnt/t"
on server "$TRACE_DUMP"

log "4b. client added to a different, read-only export; it asks for /srv/share, which it may not mount"
on server "echo '/srv/other $CLIENT_PRIV(ro,sync,no_subtree_check)' >> /etc/exports && exportfs -ra && exportfs -v"
trace_on
on client "timeout 40 mount -t nfs -o vers=4.2,timeo=50,retrans=1 $SERVER_PRIV:/srv/share /mnt/t"
on server "$TRACE_DUMP | head -16"
on server '/root/check.sh'

log "5. mitigation A: vers4.1=n and vers4.2=n in /etc/nfs.conf"
on server "sed -i '/^\[nfsd\]/a vers4.1=n\nvers4.2=n' /etc/nfs.conf && sed -n '/^\[nfsd\]/,/^\[/p' /etc/nfs.conf | grep -v '^#'"
on server 'systemctl restart nfs-server && cat /proc/fs/nfsd/versions'
on server '/root/check.sh'
log "5a. vers=4.2 and vers=4.1 from the same client"
trace_on
on client "timeout 40 mount -t nfs -o vers=4.2,timeo=50,retrans=1 $SERVER_PRIV:/srv/share /mnt/t"
on client "timeout 40 mount -t nfs -o vers=4.1,timeo=50,retrans=1 $SERVER_PRIV:/srv/share /mnt/t"
on server "$TRACE_DUMP"
log "5b. mount the export the client is allowed (/srv/other) with no vers= option"
trace_on
on client "timeout 40 mount -t nfs -o ro,timeo=50,retrans=1 $SERVER_PRIV:/srv/other /mnt/t && grep ' /mnt/t ' /proc/mounts | grep -o 'vers=[0-9.]*' && ls /mnt/t && umount /mnt/t"
on server "$TRACE_DUMP | head -12"
log "5c. reboot the server: does the setting survive?"
ssh_to server 'systemctl reboot' >/dev/null 2>&1
sleep 20
for i in $(seq 1 30); do ssh_to server true 2>/dev/null && break; sleep 5; done
guard_ok || die "guard rules missing after reboot"
outside_closed || die "tcp/2049 answers from outside after reboot"
on server 'uptime -s; systemctl is-active nfs-server; cat /proc/fs/nfsd/versions'

log "6. mitigation B: undo A, then nftables accepts tcp/2049 from $TRUSTED only"
on server "sed -i '/^vers4.1=n$/d; /^vers4.2=n$/d' /etc/nfs.conf && systemctl restart nfs-server && cat /proc/fs/nfsd/versions"
on server "nft add table inet nfs2root && nft add chain inet nfs2root input '{ type filter hook input priority -10; policy accept; }' && nft add rule inet nfs2root input ip saddr $TRUSTED tcp dport 2049 accept && nft add rule inet nfs2root input tcp dport 2049 drop && nft add rule inet nfs2root input udp dport 2049 drop && nft list table inet nfs2root"
on client "timeout 40 mount -t nfs -o vers=4.2,timeo=50,retrans=1 $SERVER_PRIV:/srv/other /mnt/t"
on client "/root/probe.sh $SERVER_PRIV"
on server '/root/check.sh'
on server 'nft delete table inet nfs2root'

log "7. mitigation C: stop the NFS server"
on server 'systemctl stop nfs-server; systemctl is-active nfs-server; cat /proc/fs/nfsd/threads; ss -Htln "sport = :2049" | wc -l; lsmod | grep -c "^nfsd"'
on server '/root/check.sh'
on client "/root/probe.sh $SERVER_PRIV"

log "8. Debian 13 client: kernel check"
on client 'uname -r; uname -v; /root/check.sh'

log "9. AlmaLinux 9: kernel check before the update"
on alma 'uname -r; /root/check.sh'
log "9a. dnf update kernel, not rebooted yet"
on alma 'start=$(date +%s); dnf -q -y update kernel >/dev/null 2>&1; echo "dnf update kernel: exit $?, $(( $(date +%s) - start )) s"; rpm -q kernel | sort -V'
on alma '/root/check.sh'
log "9b. reboot into the new kernel"
ssh_to alma 'systemctl reboot' >/dev/null 2>&1
sleep 20
for i in $(seq 1 30); do ssh_to alma true 2>/dev/null && break; sleep 5; done
on alma 'uptime -s; uname -r; /root/check.sh'
} 2>&1 | scrub | tee "$LOG"
