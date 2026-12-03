#!/usr/bin/env bash
# probe.sh: from another machine, does <host> answer on tcp/2049?
# It opens one TCP connection and, if rpcinfo is installed, sends the NFS NULL procedure
# (an RPC ping that every NFS client sends). It sends nothing else.
#
#   ./probe.sh 203.0.113.10 [port]
#
# This tests reachability only. Whether a reachable client can also set up an NFSv4.1 session
# depends on the server's export lists; run check.sh on the server for that.
# Only probe hosts you own or are allowed to test.
# Exit codes: 0 not reachable (refused or timed out), 1 reachable, 3 could not test.
set -uo pipefail
host=${1:-}
port=${2:-2049}
if [ -z "$host" ]; then echo "usage: $0 <host> [port]" >&2; exit 3; fi
if ! [[ $host =~ ^[A-Za-z0-9._:-]+$ ]] || [[ $host == -* ]]; then echo "invalid host: $host" >&2; exit 3; fi
if ! [[ $port =~ ^[0-9]+$ ]] || [ "$port" -lt 1 ] || [ "$port" -gt 65535 ]; then echo "invalid port: $port" >&2; exit 3; fi
command -v timeout >/dev/null 2>&1 || { echo "probe.sh needs timeout (coreutils)" >&2; exit 3; }
if command -v getent >/dev/null 2>&1 && ! [[ $host =~ ^[0-9.]+$|: ]]; then
  getent ahosts "$host" >/dev/null 2>&1 || { echo "cannot resolve $host" >&2; exit 3; }
fi

# The host and port are passed as arguments, never pasted into the shell program.
err=$(timeout 5 bash -c 'exec 3<>"/dev/tcp/$1/$2"' probe "$host" "$port" 2>&1)
rc=$?
if [ $rc = 0 ]; then
  echo "tcp/$port on $host: open"
  if command -v rpcinfo >/dev/null 2>&1; then
    for v in 3 4; do
      if out=$(timeout 10 rpcinfo -n "$port" -t "$host" nfs "$v" 2>&1); then
        echo "  NFSv$v NULL call: $out"
      else
        echo "  NFSv$v NULL call: no answer (${out##*: })"
      fi
    done
  fi
  echo "RESULT: REACHABLE. tcp/$port answers from here. Whether this machine can also open an NFSv4.1 session depends on the export lists (run check.sh on the server)."
  exit 1
elif [ $rc = 124 ]; then
  echo "tcp/$port on $host: no answer within 5 s (filtered)"
elif [[ $err == *"Connection refused"* ]]; then
  echo "tcp/$port on $host: connection refused (closed)"
elif [[ $err == *"No route to host"* || $err == *"Network is unreachable"* ]]; then
  echo "tcp/$port on $host: no route ($err)"
else
  echo "could not test $host:$port: ${err:-exit $rc}" >&2
  exit 3
fi
echo "RESULT: NOT REACHABLE from here. Probe again from every network that should not reach it."
exit 0
