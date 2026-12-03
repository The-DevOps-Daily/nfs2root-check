#!/usr/bin/env bash
# probe.sh: from another machine, does <host> answer on tcp/2049?
# It opens one TCP connection and, if rpcinfo is installed, sends the NFS NULL procedure
# (an RPC ping that every NFS server answers). It sends nothing else.
#
#   ./probe.sh 203.0.113.10
#
# Only probe hosts you own or are allowed to test.
# Exit codes: 0 closed or filtered, 1 open (an NFS server answers), 3 usage error.
set -uo pipefail
host=${1:-}
port=${2:-2049}
[ -n "$host" ] || { echo "usage: $0 <host> [port]" >&2; exit 3; }

if timeout 5 bash -c "exec 3<>/dev/tcp/$host/$port" 2>/dev/null; then
  echo "tcp/$port on $host: open"
  if command -v rpcinfo >/dev/null 2>&1; then
    for v in 3 4; do
      if out=$(timeout 10 rpcinfo -n "$port" -t "$host" nfs "$v" 2>&1); then
        echo "  NFSv$v NULL call: $out"
      else
        echo "  NFSv$v NULL call: no answer (${out##*: })"
      fi
    done
    echo "  (minor versions 4.1/4.2 are negotiated per session; run check.sh on the server to see them)"
  fi
  echo "RESULT: OPEN. Anything that can reach this port can reach the vulnerable code until the kernel is fixed."
  exit 1
fi
echo "tcp/$port on $host: closed or filtered (no connection within 5 s)"
echo "RESULT: NOT REACHABLE from here. Probe again from every network that should not reach it."
exit 0
