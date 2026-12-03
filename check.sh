#!/usr/bin/env bash
# nfs2root-check: is this host exposed to CVE-2026-99362 (nfsd SEQUENCE reply-cache overflow)?
# Read-only. It sends nothing over the network and changes nothing.
#
#   sudo ./check.sh          human-readable report
#   sudo ./check.sh --json   one JSON object
#
# Exit codes: 0 not exposed (fixed kernel running, or nfsd not serving)
#             1 exposed (vulnerable kernel, nfsd serving NFSv4.1/4.2 on a non-loopback socket)
#             2 vulnerable kernel, but mitigated (NFSv4.1/4.2 off, or nfsd only on loopback)
#             3 could not tell (run as root, or unknown distro and no upstream match)
set -uo pipefail
export LC_ALL=C

CVE=CVE-2026-99362
DATA_DATE=2026-12-03
JSON=0
[ "${1:-}" = "--json" ] && JSON=1

# Fixed builds from the vendor trackers, checked $DATA_DATE.
# key<TAB>fixed version<TAB>source
# Debian keys are source package versions, RPM keys are the dist tag in `uname -r`
# or the Amazon Linux kernel line.
FIXED_TABLE='debian:13	6.12.117-1	security-tracker.debian.org (trixie)
debian:12:linux	6.1.192-3	DLA-4942-1
debian:12:linux-6.12	6.12.117-1~deb12u1	DLA-4927-1
el7	3.10.0-1160.172.1.el7	RHSA-2026:107000
el8_4	4.18.0-305.222.1.el8_4	RHSA-2026:104853
el8_6	4.18.0-372.230.1.el8_6	RHSA-2026:104030
el8_8	4.18.0-477.182.1.el8_8	RHSA-2026:104958
el8_10	4.18.0-553.190.1.el8_10	RHSA-2026:103817
el9_2	5.14.0-284.206.1.el9_2	RHSA-2026:104738
el9_4	5.14.0-427.166.1.el9_4	RHSA-2026:104677
el9_6	5.14.0-570.161.1.el9_6	RHSA-2026:104959
el9_8	5.14.0-687.69.2.el9_8	RHSA-2026:104951
el9_9	5.14.0-741.29.1.el9_9	RHSA-2026:105696
el10_0	6.12.0-55.121.1.el10_0	RHSA-2026:104032
el10_2	6.12.0-211.78.1.el10_2	RHSA-2026:104044
el10_3	6.12.0-264.22.1.el10_3	RHSA-2026:105695
amzn2023:6.1	6.1.190-237.446.amzn2023	ALAS2023-2026-3540
amzn2023:6.12	6.12.115-140.213.amzn2023	ALAS2023-2026-3539
amzn2023:6.18	6.18.62-127.179.amzn2023	ALAS2023-2026-3538
amzn2:4.14	4.14.355-287.771.amzn2	ALAS2-2026-4166
amzn2:5.4	5.4.302-229.521.amzn2	ALAS2KERNEL-5.4-2026-139
amzn2:5.10	5.10.273-275.1137.amzn2	ALAS2KERNEL-5.10-2026-140
amzn2:5.15	5.15.224-160.267.amzn2	ALAS2KERNEL-5.15-2026-123
opensuse-tumbleweed	7.3.6-2.1	openSUSE-Tumbleweed-2026-12733'

# Distros whose tracker listed no released fix on $DATA_DATE.
NO_FIX_YET='ubuntu	ubuntu.com/security/CVE-2026-99362 (status "needed")
sles	suse.com/security/cve/CVE-2026-99362.html (packages "in QA")
opensuse-leap	suse.com/security/cve/CVE-2026-99362.html (status "Affected")'

# Upstream stable releases that carry the fix (from the CVE record).
UPSTREAM_FIXED='5.10 275
5.15 226
6.1 193
6.6 163
6.12 117
6.18 61
7.3 2'

notes=()
note() { notes+=("$1"); }

# ---------- version comparison ----------
# vercmp A B -> prints -1, 0 or 1. Uses the package manager's own rules.
vercmp() {
  local a=$1 b=$2
  if command -v dpkg >/dev/null 2>&1; then
    if dpkg --compare-versions "$a" lt "$b"; then echo -1
    elif dpkg --compare-versions "$a" eq "$b"; then echo 0
    else echo 1; fi
    return
  fi
  local py
  for py in /usr/libexec/platform-python python3; do
    if command -v "$py" >/dev/null 2>&1 && "$py" -c 'import rpm' 2>/dev/null; then
      "$py" -c 'import rpm,sys
def evr(s):
    v, _, r = s.rpartition("-")
    return ("0", v, r) if v else ("0", s, "")
print(rpm.labelCompare(evr(sys.argv[1]), evr(sys.argv[2])))' "$a" "$b"
      return
    fi
  done
  if command -v rpm >/dev/null 2>&1; then
    local r
    r=$(rpm --eval "%{lua: print(rpm.vercmp('$a', '$b'))}" 2>/dev/null)
    case "$r" in -1|0|1) echo "$r"; return ;; esac
  fi
  # Last resort: sort -V. Fine for plain upstream versions, not for every distro suffix.
  if [ "$a" = "$b" ]; then echo 0
  elif [ "$(printf '%s\n%s\n' "$a" "$b" | sort -V | head -1)" = "$a" ]; then echo -1
  else echo 1; fi
}

# ---------- distro and kernel ----------
ID=unknown; VERSION_ID=; ID_LIKE=
# shellcheck disable=SC1091
[ -r /etc/os-release ] && . /etc/os-release
KREL=$(uname -r)
KVER=$(uname -v)
ARCH=$(uname -m)

kernel_status=unknown     # fixed | vulnerable | no-fix-published | unknown
kernel_detail=
running_build=
fixed_build=
fixed_source=
installed_fixed=no        # yes when a fixed kernel is installed but not running

lookup() { printf '%s\n' "$FIXED_TABLE" | awk -F'\t' -v k="$1" '$1==k {print $2"\t"$3; exit}'; }

changelog_mentions_cve() {
  # Ubuntu and RHEL changelogs list CVE IDs; Debian's usually do not.
  local f
  for f in "/usr/share/doc/linux-image-$KREL/changelog.Debian.gz" \
           "/usr/share/doc/linux-modules-$KREL/changelog.Debian.gz"; do
    [ -r "$f" ] && zgrep -q "$CVE" "$f" 2>/dev/null && return 0
  done
  if command -v rpm >/dev/null 2>&1; then
    local pkg
    pkg=$(rpm -qf "/lib/modules/$KREL" 2>/dev/null | head -1)
    [ -n "$pkg" ] && rpm -q --changelog "$pkg" 2>/dev/null | grep -q "$CVE" && return 0
  fi
  return 1
}

check_deb_installed() {
  # Is any installed linux-image package at or above the fixed version?
  local fixed=$1 pkgprefix=$2 v
  while read -r v; do
    [ -n "$v" ] || continue
    [ "$(vercmp "$v" "$fixed")" -ge 0 ] && { installed_fixed=yes; return; }
  done < <(dpkg-query -W -f='${Package} ${Version} ${Status}\n' "$pkgprefix" 2>/dev/null |
           awk '$NF=="installed" {print $2}')
}

check_rpm_installed() {
  local fixed=$1 v
  while read -r v; do
    [ -n "$v" ] || continue
    [ "$(vercmp "$v" "$fixed")" -ge 0 ] && { installed_fixed=yes; return; }
  done < <(rpm -q --qf '%{VERSION}-%{RELEASE}\n' kernel-core kernel kernel-default kernel6.12 kernel6.18 2>/dev/null | grep -v 'not installed')
}

case "$ID" in
  debian)
    major=${VERSION_ID%%.*}
    # uname -v on Debian ends with "Debian <source version> (<date>)"
    running_build=$(printf '%s' "$KVER" | sed -n 's/.*Debian \([^ ]*\) .*/\1/p')
    if [ "$major" = 12 ] && printf '%s' "$running_build" | grep -q '~deb12'; then key=debian:12:linux-6.12
    elif [ "$major" = 12 ]; then key=debian:12:linux
    else key=debian:$major; fi
    row=$(lookup "$key")
    # Only trust the Debian table for Debian archive kernels: same upstream line, no epoch,
    # no vendor suffix (Raspberry Pi OS ships "1:6.12.x-1+rpt1" and reports ID=debian).
    run_mm=$(printf '%s' "$running_build" | cut -d. -f1-2)
    fix_mm=$(printf '%s' "${row%%	*}" | cut -d. -f1-2)
    if [ -n "$row" ] && [ -n "$running_build" ] && [ "$run_mm" = "$fix_mm" ] &&
       ! printf '%s' "$running_build" | grep -qE '^[0-9]+:|\+rpt|\+rpi'; then
      fixed_build=${row%%	*}; fixed_source=${row#*	}
      if [ "$(vercmp "$running_build" "$fixed_build")" -ge 0 ]; then kernel_status=fixed
      else kernel_status=vulnerable; check_deb_installed "$fixed_build" 'linux-image-[0-9]*'; fi
    elif [ -n "$running_build" ]; then
      note "running kernel ($running_build) is not a Debian archive build; comparing the upstream version instead"
    fi
    ;;
  ubuntu)
    # uname -r 6.8.0-88-generic + uname -v #89-Ubuntu -> package 6.8.0-88.89
    abi=$(printf '%s' "$KREL" | sed -n 's/^\([0-9.]*-[0-9]*\)-.*/\1/p')
    upl=$(printf '%s' "$KVER" | sed -n 's/^#\([0-9]*\)[~-].*/\1/p')
    [ -n "$abi" ] && [ -n "$upl" ] && running_build="$abi.$upl"
    if changelog_mentions_cve; then kernel_status=fixed; kernel_detail="running kernel's changelog lists $CVE"
    else
      kernel_status=no-fix-published
      fixed_source=$(printf '%s\n' "$NO_FIX_YET" | awk -F'\t' '$1=="ubuntu"{print $2}')
      kernel_detail="no fixed Ubuntu kernel on $DATA_DATE; the changelog of the running kernel does not list $CVE"
    fi
    ;;
  rhel|almalinux|rocky|centos|ol|amzn|opensuse-tumbleweed|sles|sled|opensuse-leap)
    pkg=$(rpm -qf "/lib/modules/$KREL" 2>/dev/null | head -1)
    running_build=$(rpm -q --qf '%{VERSION}-%{RELEASE}' "$pkg" 2>/dev/null)
    [ -z "$running_build" ] && running_build=${KREL%.$ARCH}
    case "$ID" in
      amzn)
        line=$(printf '%s' "$KREL" | cut -d. -f1-2)
        key="amzn$VERSION_ID:$line" ;;
      opensuse-tumbleweed) key=opensuse-tumbleweed ;;
      sles|sled|opensuse-leap) key= ;;
      *) key=$(printf '%s' "$KREL" | grep -o 'el[0-9]*\(_[0-9]*\)\?' | tail -1) ;;
    esac
    row=
    [ -n "$key" ] && row=$(lookup "$key")
    if [ -n "$row" ]; then
      fixed_build=${row%%	*}; fixed_source=${row#*	}
      if [ "$(vercmp "$running_build" "$fixed_build")" -ge 0 ]; then kernel_status=fixed
      else kernel_status=vulnerable; check_rpm_installed "$fixed_build"; fi
      case "$ID" in almalinux|rocky|centos|ol)
        note "$ID rebuilds RHEL kernels; the fixed build above is Red Hat's NVR. AlmaLinux shipped the same NVRs; confirm with your vendor's errata." ;;
      esac
    elif changelog_mentions_cve; then
      kernel_status=fixed; kernel_detail="running kernel's changelog lists $CVE"
    else
      nf=$(printf '%s\n' "$NO_FIX_YET" | awk -F'\t' -v i="${ID%d}" '$1==i || ($1=="sles" && i=="sle") {print $2}')
      if [ -n "$nf" ]; then kernel_status=no-fix-published; fixed_source=$nf; fi
    fi
    ;;
esac

# Unknown distro, or a known one we could not parse: compare the upstream version.
if [ "$kernel_status" = unknown ]; then
  base=$(printf '%s' "$KREL" | grep -o '^[0-9]*\.[0-9]*\(\.[0-9]*\)\?')
  mm=$(printf '%s' "$base" | cut -d. -f1-2); sub=$(printf '%s' "$base" | cut -d. -f3); sub=${sub:-0}
  maj=${mm%%.*}; min=${mm#*.}
  fixsub=$(printf '%s\n' "$UPSTREAM_FIXED" | awk -v m="$mm" '$1==m {print $2}')
  if [ -n "$fixsub" ]; then
    fixed_build="$mm.$fixsub"; fixed_source="upstream stable (CVE record)"
    if [ "$sub" -ge "$fixsub" ]; then kernel_status=fixed; else kernel_status=vulnerable; fi
    kernel_detail="upstream version compare only: distro kernels backport fixes, so check your vendor's tracker"
  elif [ "$maj" -gt 7 ] || { [ "$maj" = 7 ] && [ "$min" -ge 4 ]; }; then
    kernel_status=fixed; fixed_build="7.4-rc1"; fixed_source="mainline"
    kernel_detail="7.4 and later carry the fix"
  elif [ "$maj" -lt 3 ] || { [ "$maj" = 3 ] && [ "$min" -lt 16 ]; }; then
    kernel_detail="upstream $base predates the 3.16 change the CVE record names, but vendor kernels backport; check your vendor"
  else
    kernel_detail="upstream $mm is not a maintained stable line with a fix; treat as vulnerable unless your vendor says otherwise"
    kernel_status=vulnerable
  fi
fi

# ---------- nfsd state ----------
nfsd_loaded=no; nfsd_threads=; nfsd_versions=; v41=unknown; v42=unknown
[ -d /sys/module/nfsd ] && nfsd_loaded=yes
if [ "$nfsd_loaded" = yes ] && [ ! -r /proc/fs/nfsd/threads ] && [ "$(id -u)" = 0 ]; then
  note "nfsd is loaded but /proc/fs/nfsd is not mounted; thread and version info unavailable"
fi
[ -r /proc/fs/nfsd/threads ] && nfsd_threads=$(cat /proc/fs/nfsd/threads 2>/dev/null)
if [ -r /proc/fs/nfsd/versions ]; then
  nfsd_versions=$(cat /proc/fs/nfsd/versions 2>/dev/null)
  case " $nfsd_versions " in *" +4.1 "*) v41=on ;; *" -4.1 "*) v41=off ;; esac
  case " $nfsd_versions " in *" +4.2 "*) v42=on ;; *" -4.2 "*) v42=off ;; esac
  # "+4" with no minor list (very old kernels) means 4.0 only.
fi

service=none
for s in nfs-server nfs-kernel-server; do
  units=
  command -v systemctl >/dev/null 2>&1 && units=$(systemctl list-unit-files --no-legend "$s.service" 2>/dev/null)
  if printf '%s\n' "$units" | grep -q "^$s.service"; then
    service="$s:$(systemctl is-active "$s" 2>/dev/null)/$(systemctl is-enabled "$s" 2>/dev/null)"
    break
  fi
done

# ---------- sockets ----------
listen_all=(); listen_public=no; listen_any=no
if command -v ss >/dev/null 2>&1; then
  while read -r addr; do
    [ -n "$addr" ] || continue
    listen_all+=("$addr"); listen_any=yes
    case "$addr" in
      127.*|\[::1\]*|::1*) ;;
      *) listen_public=yes ;;
    esac
  done < <(ss -Htln 'sport = :2049' 2>/dev/null | awk '{print $4}' | sed 's/:2049$//' | sort -u)
fi
# nfsd sockets belong to the kernel, so ss shows no process. /proc/fs/nfsd/portlist confirms they are nfsd's.
portlist=
[ -r /proc/fs/nfsd/portlist ] && portlist=$(tr '\n' ' ' < /proc/fs/nfsd/portlist)

# ---------- exports ----------
# The RPC layer refuses a client whose address matches no export line (auth.unix.ip), before
# any NFSv4 operation runs. A client that matches ANY line, even a read-only export of some
# other directory, gets a session. So the export client list is part of the exposure.
exports=(); clients=(); wide=()
if [ -r /var/lib/nfs/etab ]; then
  while read -r path spec; do
    [ -n "$path" ] || continue
    c=${spec%%(*}
    exports+=("$path $c")
    clients+=("$c")
    case "$c" in
      '*'|*'*'*|*'?'*|@*|0.0.0.0/0|::/0|0.0.0.0/0.0.0.0) wide+=("$c") ;;
      */*) pfx=${c##*/}
           if printf '%s' "$pfx" | grep -q '\.'; then
             # dotted netmask: count the bits
             bits=0; IFS=. read -r o1 o2 o3 o4 <<< "$pfx"
             for o in "$o1" "$o2" "$o3" "$o4"; do
               while [ "${o:-0}" -gt 0 ]; do bits=$((bits + (o & 1))); o=$((o >> 1)); done
             done
             pfx=$bits
           fi
           [ "$pfx" -le 16 ] 2>/dev/null && wide+=("$c") ;;
    esac
  done < <(awk '{print $1, $2}' /var/lib/nfs/etab | sort -u)
fi
mapfile -t clients < <(printf '%s\n' ${clients[@]+"${clients[@]}"} | sort -u | sed '/^$/d')

# ---------- firewall hints (informational) ----------
fw=()
if command -v nft >/dev/null 2>&1 && [ "$(id -u)" = 0 ]; then
  n=$(nft list ruleset 2>/dev/null | grep -cE '(dport|port) [{ ]*([0-9, ]*)?2049')
  [ "$n" -gt 0 ] && fw+=("nftables: $n rule(s) mention 2049")
fi
if command -v iptables-save >/dev/null 2>&1 && [ "$(id -u)" = 0 ]; then
  n=$(iptables-save 2>/dev/null | grep -cE -- '--dport 2049|dports [0-9,]*2049|nfs')
  [ "$n" -gt 0 ] && fw+=("iptables: $n rule(s) mention 2049")
fi
if command -v ufw >/dev/null 2>&1 && [ "$(id -u)" = 0 ]; then
  st=$(ufw status 2>/dev/null | head -1)
  fw+=("ufw: ${st#Status: }")
  ufw status 2>/dev/null | grep -qE '^2049|NFS' && fw+=("ufw: has a 2049/NFS rule")
fi
if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
  z=$(firewall-cmd --get-default-zone 2>/dev/null)
  firewall-cmd --zone="$z" --list-services 2>/dev/null | grep -qw nfs && fw+=("firewalld: nfs service open in zone $z")
  firewall-cmd --zone="$z" --list-rich-rules 2>/dev/null | grep -q nfs && fw+=("firewalld: rich rule for nfs in zone $z")
fi
[ ${#fw[@]} -eq 0 ] && fw+=("no host firewall rule for 2049 found (a cloud or network firewall may still filter it)")

# ---------- verdict ----------
serving=no
if [ "$nfsd_loaded" = yes ] && [ -n "$nfsd_threads" ] && [ "$nfsd_threads" != 0 ]; then serving=yes; fi
[ "$listen_any" = yes ] && [ "$nfsd_loaded" = yes ] && serving=yes
sessions=unknown
if [ "$v41" = off ] && [ "$v42" = off ]; then sessions=off
elif [ "$v41" = on ] || [ "$v42" = on ]; then sessions=on; fi

if [ "$kernel_status" = fixed ]; then
  verdict=PATCHED; code=0
elif [ "$serving" = no ]; then
  if [ "$(id -u)" != 0 ] && [ "$nfsd_loaded" = yes ]; then verdict=UNKNOWN; code=3
  else verdict=NOT-SERVING; code=0; fi
elif [ "$sessions" = off ]; then
  verdict=MITIGATED; code=2
elif [ "$listen_public" = no ] && [ "$listen_any" = yes ]; then
  verdict=MITIGATED; code=2; note "nfsd listens on loopback only"
elif [ ${#exports[@]} -eq 0 ] && [ -r /var/lib/nfs/etab ]; then
  verdict=MITIGATED; code=2; note "no active exports: the RPC layer refuses every client before NFSv4 runs"
elif [ "$sessions" = on ] || [ "$listen_public" = yes ]; then
  verdict=EXPOSED; code=1
  if [ ${#wide[@]} -gt 0 ]; then note "wide export client spec(s): ${wide[*]} (every host they match can open a session)"; fi
else
  verdict=UNKNOWN; code=3
fi
[ "$kernel_status" = unknown ] && [ "$verdict" != NOT-SERVING ] && { verdict=UNKNOWN; code=3; }
[ "$installed_fixed" = yes ] && note "a fixed kernel is installed but not running: reboot to finish the update"
[ "$(id -u)" != 0 ] && note "not running as root: firewall and some nfsd details were skipped"

advice=
case "$verdict" in
  EXPOSED) advice="Update and reboot when your distro ships the fix. Until then: firewall tcp/2049 to known clients and narrow the export client lists, or set vers4.1=n and vers4.2=n under [nfsd] in /etc/nfs.conf and restart the NFS server, or stop nfsd if you do not need it." ;;
  MITIGATED) advice="Keep the mitigation until a fixed kernel is running, then undo it." ;;
  NOT-SERVING) advice="nfsd is not serving, so the bug is not reachable here. Take the kernel update when it ships anyway." ;;
  PATCHED) advice="Nothing to do for $CVE." ;;
  UNKNOWN) advice="Run as root; if it still says UNKNOWN, check your vendor's tracker for $CVE." ;;
esac

# ---------- output ----------
jstr() { printf '%s' "$1" | python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()), end="")' 2>/dev/null ||
         printf '"%s"' "$(printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g')"; }
jarr() { local first=1 x; printf '['; for x in "$@"; do [ $first = 1 ] || printf ','; first=0; jstr "$x"; done; printf ']'; }

if [ $JSON = 1 ]; then
  printf '{"cve":"%s","data_date":"%s","host":%s,"os":%s,"kernel":%s,"running_build":%s,' \
    "$CVE" "$DATA_DATE" "$(jstr "$(hostname)")" "$(jstr "$ID $VERSION_ID")" "$(jstr "$KREL")" "$(jstr "$running_build")"
  printf '"kernel_status":"%s","fixed_build":%s,"fixed_source":%s,"fixed_installed_not_running":"%s",' \
    "$kernel_status" "$(jstr "$fixed_build")" "$(jstr "$fixed_source")" "$installed_fixed"
  printf '"nfsd_loaded":"%s","nfsd_threads":%s,"nfsd_versions":%s,"nfsv41":"%s","nfsv42":"%s","service":%s,' \
    "$nfsd_loaded" "$(jstr "$nfsd_threads")" "$(jstr "$nfsd_versions")" "$v41" "$v42" "$(jstr "$service")"
  printf '"listen_2049":%s,"exports":%s,"wide_export_clients":%s,"firewall":%s,"verdict":"%s","exit":%s,"advice":%s,"notes":%s}\n' \
    "$(jarr ${listen_all[@]+"${listen_all[@]}"})" "$(jarr ${exports[@]+"${exports[@]}"})" "$(jarr ${wide[@]+"${wide[@]}"})" "$(jarr "${fw[@]}")" \
    "$verdict" "$code" "$(jstr "$advice")" "$(jarr ${notes[@]+"${notes[@]}"})"
  exit $code
fi

echo "nfs2root-check for $CVE (fix data as of $DATA_DATE)"
echo
echo "Kernel"
echo "  os:             $ID $VERSION_ID"
echo "  running:        $KREL${running_build:+ (build $running_build)}"
echo "  status:         $kernel_status"
[ -n "$fixed_build" ] && echo "  fixed in:       $fixed_build ($fixed_source)"
[ -z "$fixed_build" ] && [ -n "$fixed_source" ] && echo "  tracker:        $fixed_source"
[ -n "$kernel_detail" ] && echo "  detail:         $kernel_detail"
[ "$installed_fixed" = yes ] && echo "  installed:      a fixed kernel is installed, not running"
echo
echo "NFS server"
echo "  nfsd module:    $nfsd_loaded"
echo "  service:        $service"
echo "  threads:        ${nfsd_threads:-n/a}"
echo "  versions:       ${nfsd_versions:-n/a}"
echo "  NFSv4.1/4.2:    $v41/$v42  (the bug needs a v4.1+ session)"
if [ "$listen_any" = yes ]; then echo "  tcp/2049 on:    ${listen_all[*]}"; else echo "  tcp/2049 on:    nothing listening"; fi
[ -n "$portlist" ] && echo "  portlist:       $portlist"
if [ ${#exports[@]} -gt 0 ]; then
  echo "  exports:        ${#exports[@]}"
  for e in "${exports[@]}"; do echo "                  $e"; done
  echo "  can connect:    any host matching ${clients[*]} (one match is enough, whatever the export or ro/rw)"
  [ ${#wide[@]} -gt 0 ] && echo "  wide specs:     ${wide[*]}"
else
  echo "  exports:        none"
fi
echo
echo "Firewall hints"
for f in "${fw[@]}"; do echo "  $f"; done
echo "  From another host, ./probe.sh <this-host> tells you whether tcp/2049 answers."
echo
if [ ${#notes[@]} -gt 0 ]; then for n in "${notes[@]}"; do echo "note: $n"; done; fi
echo "VERDICT: $verdict"
echo "$advice"
exit $code
