#!/usr/bin/env bash
# nfs2root-check: is this host exposed to CVE-2026-99362 (nfsd SEQUENCE reply-cache overflow)?
# Read-only. It sends nothing over the network and changes nothing.
#
#   sudo ./check.sh          human-readable report
#   sudo ./check.sh --json   one JSON object (needs python3 or jq)
#
# Exit codes: 0 not exposed (vendor-confirmed fixed kernel running, or nfsd confirmed not serving)
#             1 exposed (vulnerable kernel, nfsd serving NFSv4.1/4.2 on a non-loopback socket)
#             2 vulnerable kernel, but mitigated (NFSv4.1 and 4.2 off, or nfsd on loopback only)
#             3 could not tell (missing data, unconfirmed fix, or an unknown kernel build)
# When in doubt the script says UNKNOWN rather than a reassuring verdict.
set -uo pipefail
export LC_ALL=C

CVE=CVE-2026-99362
DATA_DATE=2026-12-03
JSON=0
[ "${1:-}" = "--json" ] && JSON=1

# Fixed builds from the vendor trackers, checked $DATA_DATE.
# key<TAB>fixed version<TAB>source
# Debian keys are source package versions. RPM keys are the dist tag in `uname -r`
# (RHEL), or the Amazon Linux release and kernel line.
FIXED_TABLE='debian:13	6.12.117-1	DSA-6628-1 / security-tracker.debian.org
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
TMP=$(mktemp -d) || exit 3
trap 'rm -rf "$TMP"' EXIT

# ---------- version comparison ----------
# vercmp FAMILY A B -> prints -1, 0 or 1, or "err". FAMILY is deb or rpm.
VERSION_CHARS='^[A-Za-z0-9.+~:_-]+$'
vercmp() {
  local fam=$1 a=$2 b=$3 rc
  [[ $a =~ $VERSION_CHARS && $b =~ $VERSION_CHARS ]] || { echo err; return; }
  if [ "$fam" = deb ]; then
    command -v dpkg >/dev/null 2>&1 || { echo err; return; }
    dpkg --compare-versions "$a" lt "$b" 2>/dev/null; rc=$?
    [ $rc -gt 1 ] && { echo err; return; }
    [ $rc = 0 ] && { echo -1; return; }
    dpkg --compare-versions "$a" eq "$b" 2>/dev/null; rc=$?
    [ $rc -gt 1 ] && { echo err; return; }
    if [ $rc = 0 ]; then echo 0; else echo 1; fi
    return
  fi
  local py r
  for py in /usr/libexec/platform-python python3; do
    if command -v "$py" >/dev/null 2>&1 && "$py" -c 'import rpm' 2>/dev/null; then
      r=$("$py" -c 'import rpm,sys
def evr(s):
    v, _, r = s.rpartition("-")
    return ("0", v, r) if v else ("0", s, "")
print(rpm.labelCompare(evr(sys.argv[1]), evr(sys.argv[2])))' "$a" "$b" 2>/dev/null)
      case "$r" in -1|0|1) echo "$r"; return ;; esac
    fi
  done
  if command -v rpm >/dev/null 2>&1; then
    # Strings were checked against VERSION_CHARS above, so they cannot break out of the quotes.
    r=$(rpm --eval "%{lua: print(rpm.vercmp('$a', '$b'))}" 2>/dev/null)
    case "$r" in -1|0|1) echo "$r"; return ;; esac
  fi
  echo err
}

# ---------- distro and kernel ----------
ID=unknown; VERSION_ID=
# shellcheck disable=SC1091
[ -r /etc/os-release ] && . /etc/os-release
KREL=$(uname -r)
KVER=$(uname -v)
ARCH=$(uname -m)
IS_ROOT=no; [ "$(id -u)" = 0 ] && IS_ROOT=yes

# fixed | fixed-unconfirmed | vulnerable | no-fix-published | unknown
kernel_status=unknown
kernel_detail=
running_build=
fixed_build=
fixed_source=
installed_fixed=no        # yes when a fixed kernel of the same line is installed but not running
compare_failed=no         # a vendor comparison failed: stay UNKNOWN, no upstream fallback

lookup() { printf '%s\n' "$FIXED_TABLE" | awk -F'\t' -v k="$1" '$1==k {print $2"\t"$3; exit}'; }
mm_of() { printf '%s' "$1" | sed -E 's/^[0-9]+://' | cut -d. -f1-2; }

# Does the changelog of the RUNNING kernel package list the CVE? Supporting evidence only.
changelog_mentions_cve() {
  local f
  for f in "/usr/share/doc/linux-image-$KREL/changelog.Debian.gz" \
           "/usr/share/doc/linux-modules-$KREL/changelog.Debian.gz"; do
    if [ -r "$f" ]; then
      zcat "$f" > "$TMP/cl" 2>/dev/null && grep -q "$CVE" "$TMP/cl" && return 0
    fi
  done
  if command -v rpm >/dev/null 2>&1; then
    local pkg
    pkg=$(rpm -qf "/lib/modules/$KREL" 2>/dev/null) || pkg=
    pkg=${pkg%%$'\n'*}
    if [ -n "$pkg" ] && rpm -q --changelog "$pkg" > "$TMP/cl" 2>/dev/null; then
      grep -q "$CVE" "$TMP/cl" && return 0
    fi
  fi
  return 1
}

compare_running() {
  # $1 family, sets kernel_status from running_build vs fixed_build
  local c
  c=$(vercmp "$1" "$running_build" "$fixed_build")
  case "$c" in
    0|1) kernel_status=fixed ;;
    -1) kernel_status=vulnerable ;;
    *) kernel_status=unknown; compare_failed=yes; kernel_detail="could not compare $running_build with $fixed_build" ;;
  esac
}

check_deb_installed() {
  # Installed linux-image packages of the same Debian kernel line, at or above the fixed version.
  local fixed=$1 want_mm want_bpo v
  want_mm=$(mm_of "$fixed")
  case "$fixed" in *~deb*) want_bpo=yes ;; *) want_bpo=no ;; esac
  dpkg-query -W -f='${Version} ${Status}\n' 'linux-image-[0-9]*' > "$TMP/debk" 2>/dev/null || return
  while read -r v _; do
    [ -n "$v" ] || continue
    # Only Debian archive version strings: no epoch, no local suffix.
    [[ $v =~ ^[0-9]+\.[0-9]+\.[0-9]+-[0-9]+(~deb[0-9]+u[0-9]+)?$ ]] || continue
    [ "$(mm_of "$v")" = "$want_mm" ] || continue
    case "$v" in *~deb*) [ $want_bpo = yes ] || continue ;; *) [ $want_bpo = no ] || continue ;; esac
    case "$(vercmp deb "$v" "$fixed")" in 0|1) installed_fixed=yes; return ;; esac
  done < <(awk '$NF=="installed" {print $1}' "$TMP/debk")
}

check_rpm_installed() {
  # Installed kernel packages of the same dist tag or kernel line, at or above the fixed version.
  local fixed=$1 key=$2 v
  rpm -q --qf '%{VERSION}-%{RELEASE}\n' kernel-core kernel kernel6.12 kernel6.18 > "$TMP/rpmk" 2>/dev/null
  while read -r v; do
    case "$v" in ''|*' '*) continue ;; esac
    case "$key" in
      el*) [[ $v == *".$key" ]] || continue ;;
      amzn*) [ "$(mm_of "$v")" = "${key#*:}" ] || continue ;;
    esac
    case "$(vercmp rpm "$v" "$fixed")" in 0|1) installed_fixed=yes; return ;; esac
  done < "$TMP/rpmk"
}

case "$ID" in
  debian)
    major=${VERSION_ID%%.*}
    # uname -v on Debian ends with "Debian <source version> (<date>)"
    running_build=$(printf '%s' "$KVER" | sed -n 's/.*Debian \([^ ]*\) .*/\1/p')
    case "$running_build" in *~deb12*) key=debian:12:linux-6.12 ;; *) key=debian:$major ;; esac
    [ "$key" = debian:12 ] && key=debian:12:linux
    row=$(lookup "$key")
    # Trust the Debian table only for Debian archive kernels: a plain Debian version string
    # on the same upstream line, and a Debian flavour in uname -r. Raspberry Pi OS, for one,
    # reports ID=debian but ships "1:6.12.x-1+rpt1".
    if [ -n "$row" ] && [ -n "$running_build" ] &&
       [[ $running_build =~ ^[0-9]+\.[0-9]+\.[0-9]+-[0-9]+(~deb[0-9]+u[0-9]+)?$ ]] &&
       [[ $KREL =~ ^[0-9]+\.[0-9]+\.[0-9]+(\+deb[0-9]+)?-(amd64|arm64|cloud-amd64|cloud-arm64|rt-amd64|rt-arm64|686|686-pae|armmp|armmp-lpae|powerpc64le|s390x)$|^[0-9]+\.[0-9]+\.0-[0-9]+-(amd64|arm64|cloud-amd64|cloud-arm64|rt-amd64|rt-arm64|686|686-pae|armmp|armmp-lpae|powerpc64le|s390x)$ ]] &&
       [ "$(mm_of "$running_build")" = "$(mm_of "${row%%	*}")" ]; then
      fixed_build=${row%%	*}; fixed_source=${row#*	}
      compare_running deb
      [ "$kernel_status" = vulnerable ] && check_deb_installed "$fixed_build"
    elif [ -n "$running_build" ] || [ -n "$row" ]; then
      note "running kernel ($KREL, build ${running_build:-unknown}) is not a Debian archive build we recognise; comparing the upstream version instead"
    fi
    ;;
  ubuntu)
    # uname -r 6.8.0-88-generic + uname -v #89-Ubuntu -> package 6.8.0-88.89
    abi=$(printf '%s' "$KREL" | sed -n 's/^\([0-9.]*-[0-9]*\)-.*/\1/p')
    upl=$(printf '%s' "$KVER" | sed -n 's/^#\([0-9]*\)[~-].*/\1/p')
    [ -n "$abi" ] && [ -n "$upl" ] && running_build="$abi.$upl"
    fixed_source=$(printf '%s\n' "$NO_FIX_YET" | awk -F'\t' '$1=="ubuntu"{print $2}')
    if changelog_mentions_cve; then
      kernel_status=fixed-unconfirmed
      kernel_detail="the running kernel's changelog lists $CVE, but this script has no confirmed Ubuntu fixed build; check the tracker"
    else
      kernel_status=no-fix-published
      kernel_detail="no fixed Ubuntu kernel on $DATA_DATE; the changelog of the running kernel does not list $CVE"
    fi
    ;;
  rhel|almalinux|rocky|centos|ol|amzn|opensuse-tumbleweed|sles|sled|opensuse-leap)
    pkg=$(rpm -qf "/lib/modules/$KREL" 2>/dev/null) || pkg=
    pkg=${pkg%%$'\n'*}
    running_build=
    if [ -n "$pkg" ]; then running_build=$(rpm -q --qf '%{VERSION}-%{RELEASE}' "$pkg" 2>/dev/null) || running_build=; fi
    if [ -z "$running_build" ]; then
      note "could not find the package that owns /lib/modules/$KREL; using uname -r"
      running_build=${KREL%."$ARCH"}
    fi
    case "$ID" in
      amzn) key="amzn$VERSION_ID:$(mm_of "$KREL")" ;;
      opensuse-tumbleweed) key=opensuse-tumbleweed ;;
      sles|sled|opensuse-leap) key= ;;
      *) key=$(printf '%s\n' "$KREL" | grep -oE '\.el[0-9]+(_[0-9]+)?(\.|$)' | tail -1 | tr -d .) ;;
    esac
    row=
    [ -n "$key" ] && row=$(lookup "$key")
    if [ -n "$row" ]; then
      fixed_build=${row%%	*}; fixed_source=${row#*	}
      compare_running rpm
      [ "$kernel_status" = vulnerable ] && check_rpm_installed "$fixed_build" "$key"
      case "$ID" in
        rocky|centos|ol)
          # Not verified against these vendors' errata. A "fixed" result needs confirmation.
          [ "$kernel_status" = fixed ] && kernel_status=fixed-unconfirmed
          kernel_detail="compared with Red Hat's fixed build for $key; $ID's own errata were not checked" ;;
        almalinux)
          note "AlmaLinux ships the same kernel NVRs as Red Hat for this fix (ALSA-2026:103817, 105695, 105696)" ;;
      esac
    elif changelog_mentions_cve; then
      kernel_status=fixed-unconfirmed
      kernel_detail="the running kernel's changelog lists $CVE, but this script has no confirmed fixed build for it; check your vendor's tracker"
    else
      nf=$(printf '%s\n' "$NO_FIX_YET" | awk -F'\t' -v i="$ID" '$1==i || ($1=="sles" && i=="sled") {print $2}')
      if [ -n "$nf" ]; then kernel_status=no-fix-published; fixed_source=$nf; fi
    fi
    ;;
esac

# Unknown distro, or a known one with a build we do not recognise: compare the upstream version.
# Not when a vendor comparison failed: that stays UNKNOWN.
if [ "$kernel_status" = unknown ] && [ "$compare_failed" = no ]; then
  base=$(printf '%s' "$KREL" | grep -oE '^[0-9]+\.[0-9]+(\.[0-9]+)?')
  if [ -z "$base" ]; then
    kernel_detail="cannot parse kernel release $KREL"
  else
    mm=$(printf '%s' "$base" | cut -d. -f1-2); sub=$(printf '%s' "$base" | cut -d. -f3); sub=${sub:-0}
    maj=${mm%%.*}; min=${mm#*.}
    fixsub=$(printf '%s\n' "$UPSTREAM_FIXED" | awk -v m="$mm" '$1==m {print $2}')
    if [ -n "$fixsub" ]; then
      fixed_build="$mm.$fixsub"; fixed_source="upstream stable (CVE record)"
      # Upstream numbers say little about a vendor kernel, so "at or above" stays unconfirmed.
      if [ "$sub" -ge "$fixsub" ]; then kernel_status=fixed-unconfirmed; else kernel_status=vulnerable; fi
      kernel_detail="upstream version compare only: vendors backport fixes, so check your vendor's tracker"
    elif [ "$maj" -gt 7 ] || { [ "$maj" = 7 ] && [ "$min" -ge 4 ]; }; then
      kernel_status=fixed-unconfirmed; fixed_build="7.4-rc1"; fixed_source="mainline"
      kernel_detail="upstream 7.4 and later carry the fix; vendor kernels can differ"
    elif [ "$maj" -lt 3 ] || { [ "$maj" = 3 ] && [ "$min" -lt 16 ]; }; then
      kernel_detail="upstream $base predates the 3.16 change the CVE record names, but vendor kernels backport; check your vendor"
    else
      kernel_status=vulnerable
      kernel_detail="upstream $mm is not a stable line with a fix; treat as vulnerable unless your vendor says otherwise"
    fi
  fi
fi

# ---------- nfsd state ----------
# Each fact is yes, no or unknown. Unknown never turns into a reassuring verdict.
nfsd_loaded=unknown
if [ -d /sys/module ]; then
  if [ -d /sys/module/nfsd ]; then nfsd_loaded=yes; else nfsd_loaded=no; fi
fi
nfsd_threads=; nfsd_versions=; v41=unknown; v42=unknown
[ -r /proc/fs/nfsd/threads ] && nfsd_threads=$(cat /proc/fs/nfsd/threads 2>/dev/null)
if [ -r /proc/fs/nfsd/versions ]; then
  nfsd_versions=$(cat /proc/fs/nfsd/versions 2>/dev/null)
  case " $nfsd_versions " in *" +4.1 "*) v41=on ;; *" -4.1 "*) v41=off ;; esac
  case " $nfsd_versions " in *" +4.2 "*) v42=on ;; *" -4.2 "*) v42=off ;; esac
fi
if [ "$nfsd_loaded" = yes ] && [ ! -r /proc/fs/nfsd/threads ]; then
  note "nfsd is loaded but /proc/fs/nfsd is not readable (not mounted, or not root)"
fi

service=none
if command -v systemctl >/dev/null 2>&1; then
  for s in nfs-server nfs-kernel-server; do
    units=$(systemctl list-unit-files --no-legend "$s.service" 2>/dev/null) || units=
    if [[ $units == "$s.service"* ]]; then
      service="$s:$(systemctl is-active "$s" 2>/dev/null)/$(systemctl is-enabled "$s" 2>/dev/null)"
      break
    fi
  done
fi

# ---------- sockets ----------
listen_all=(); listen_public=no; listen_any=no; ss_ok=no
if command -v ss >/dev/null 2>&1 && ss -Htln 'sport = :2049' > "$TMP/ss" 2>/dev/null; then
  ss_ok=yes
  while read -r addr; do
    [ -n "$addr" ] || continue
    listen_all+=("$addr"); listen_any=yes
    case "$addr" in
      127.*|\[::1\]*|::1*) ;;
      *) listen_public=yes ;;
    esac
  done < <(awk '{print $4}' "$TMP/ss" | sed 's/:2049$//' | sort -u)
fi
# nfsd's sockets belong to the kernel. /proc/fs/nfsd/portlist lists them when nfsd runs.
portlist=
[ -r /proc/fs/nfsd/portlist ] && portlist=$(tr '\n' ' ' < /proc/fs/nfsd/portlist)

# ---------- exports ----------
# In our lab (Ubuntu 24.04, kernel 6.8, AUTH_SYS), the RPC layer refused a client whose address
# matched no export line before any NFSv4 operation ran, and a client that matched any line, even a
# read-only export of another directory, got a session. So the export client list is reported,
# but it never turns into a MITIGATED verdict.
exports=(); clients=(); wide=(); etab=unreadable
if [ -r /var/lib/nfs/etab ]; then
  etab=read
  while read -r path spec; do
    [ -n "$path" ] || continue
    c=${spec%%(*}
    exports+=("$path $c")
    clients+=("$c")
    case "$c" in
      '*'|*'*'*|*'?'*|@*|0.0.0.0/0|::/0|0.0.0.0/0.0.0.0) wide+=("$c") ;;
      */*) pfx=${c##*/}
           if [[ $pfx == *.* ]]; then
             bits=0; IFS=. read -r o1 o2 o3 o4 <<< "$pfx"
             for o in "$o1" "$o2" "$o3" "$o4"; do
               [[ ${o:-0} =~ ^[0-9]+$ ]] || o=0
               while [ "$o" -gt 0 ]; do bits=$((bits + (o & 1))); o=$((o >> 1)); done
             done
             pfx=$bits
           fi
           [[ $pfx =~ ^[0-9]+$ ]] && [ "$pfx" -le 16 ] && wide+=("$c") ;;
    esac
  done < <(awk '{print $1, $2}' /var/lib/nfs/etab | sort -u)
fi
if [ ${#clients[@]} -gt 0 ]; then mapfile -t clients < <(printf '%s\n' "${clients[@]}" | sort -u); fi

# ---------- firewall hints (informational) ----------
fw=()
if [ $IS_ROOT = yes ] && command -v nft >/dev/null 2>&1 && nft list ruleset > "$TMP/nft" 2>/dev/null; then
  n=$(grep -cE '(dport|port) [{ ]*([0-9, ]*)?2049' "$TMP/nft")
  [ "$n" -gt 0 ] && fw+=("nftables: $n rule(s) mention 2049")
fi
if [ $IS_ROOT = yes ] && command -v iptables-save >/dev/null 2>&1 && iptables-save > "$TMP/ipt" 2>/dev/null; then
  n=$(grep -cE -- '--dport 2049|dports [0-9,]*2049|nfs' "$TMP/ipt")
  [ "$n" -gt 0 ] && fw+=("iptables: $n rule(s) mention 2049")
fi
if [ $IS_ROOT = yes ] && command -v ufw >/dev/null 2>&1 && ufw status > "$TMP/ufw" 2>/dev/null; then
  st=$(head -1 "$TMP/ufw")
  fw+=("ufw: ${st#Status: }")
  grep -qE '^2049|NFS' "$TMP/ufw" && fw+=("ufw: has a 2049/NFS rule")
fi
if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
  z=$(firewall-cmd --get-default-zone 2>/dev/null)
  firewall-cmd --zone="$z" --list-services > "$TMP/fwd" 2>/dev/null && grep -qw nfs "$TMP/fwd" && fw+=("firewalld: nfs service open in zone $z")
  firewall-cmd --zone="$z" --list-rich-rules > "$TMP/fwr" 2>/dev/null && grep -q nfs "$TMP/fwr" && fw+=("firewalld: rich rule for nfs in zone $z")
fi
[ ${#fw[@]} -eq 0 ] && fw+=("no host firewall rule for 2049 found (a cloud or network firewall may still filter it)")

# ---------- verdict ----------
# serving: yes if any positive sign; no only if we positively saw it stopped.
serving=unknown
userspace_2049=no
if [ "$listen_any" = yes ] && [ $IS_ROOT = yes ] && ss -Htlnp 'sport = :2049' > "$TMP/ssp" 2>/dev/null; then
  # Kernel nfsd sockets have no owning process; a userspace server (NFS-Ganesha) does.
  grep -q 'users:((' "$TMP/ssp" && ! grep -qv 'users:((' "$TMP/ssp" && userspace_2049=yes
fi
if { [ -n "$nfsd_threads" ] && [ "$nfsd_threads" != 0 ]; } || [ -n "${portlist// /}" ]; then
  serving=yes                                   # positive evidence wins
elif [ "$listen_any" = yes ] && [ "$nfsd_loaded" = yes ]; then
  serving=yes
elif [ "$listen_any" = yes ] && [ "$userspace_2049" = yes ]; then
  serving=no; note "tcp/2049 belongs to a userspace process, not the kernel nfsd"
elif [ "$listen_any" = yes ]; then
  serving=unknown                               # something listens on 2049 and we cannot tell what
elif [ "$ss_ok" = yes ] && { [ "$nfsd_loaded" = no ] || [ "$nfsd_threads" = 0 ]; }; then
  serving=no                                    # nothing on 2049, and nfsd absent or idle
fi
sessions=unknown
if [ "$v41" = off ] && [ "$v42" = off ]; then sessions=off
elif [ "$v41" = on ] || [ "$v42" = on ]; then sessions=on; fi

if [ "$kernel_status" = fixed ]; then
  verdict=PATCHED; code=0
elif [ "$serving" = no ]; then
  verdict=NOT-SERVING; code=0
elif [ "$serving" = unknown ]; then
  verdict=UNKNOWN; code=3; note "could not tell whether nfsd is serving"
elif [ "$kernel_status" = fixed-unconfirmed ] || [ "$kernel_status" = unknown ]; then
  verdict=UNKNOWN; code=3
elif [ "$sessions" = off ]; then
  verdict=MITIGATED; code=2
elif [ "$ss_ok" = yes ] && [ "$listen_any" = yes ] && [ "$listen_public" = no ]; then
  verdict=MITIGATED; code=2; note "nfsd listens on loopback only"
else
  verdict=EXPOSED; code=1
  [ "$sessions" = unknown ] && note "could not read the enabled NFS versions; assuming NFSv4.1/4.2 are on (the default)"
fi
if [ ${#wide[@]} -gt 0 ]; then note "wide export client spec(s): ${wide[*]}"; fi
if [ "$serving" = yes ] && [ "$etab" = read ] && [ ${#exports[@]} -eq 0 ]; then
  note "no active exports in /var/lib/nfs/etab; we did not test whether that stops sessions, so the verdict ignores it"
fi
[ "$installed_fixed" = yes ] && note "a fixed kernel of the same line is installed but not running: reboot to finish the update"
[ $IS_ROOT = no ] && note "not running as root: firewall rules and some nfsd details were skipped"

advice=
case "$verdict" in
  EXPOSED) advice="Update and reboot when your distro ships the fix. Until then: firewall tcp/2049 to known clients and narrow the export client lists, or set vers4.1=n and vers4.2=n under [nfsd] in /etc/nfs.conf and restart the NFS server, or stop nfsd if you do not need it." ;;
  MITIGATED) advice="Keep the mitigation until a fixed kernel is running, then undo it." ;;
  NOT-SERVING) advice="nfsd is not serving, so the bug is not reachable here. Take the kernel update when it ships anyway." ;;
  PATCHED) advice="Nothing to do for $CVE." ;;
  UNKNOWN) advice="Run as root, and check your vendor's tracker for $CVE. Until you know, treat a serving NFS server as exposed." ;;
esac

# ---------- output ----------
if [ $JSON = 1 ]; then
  enc=
  if command -v python3 >/dev/null 2>&1; then enc=py; elif command -v jq >/dev/null 2>&1; then enc=jq; fi
  [ -n "$enc" ] || { echo "--json needs python3 or jq" >&2; exit 3; }
  jstr() { if [ $enc = py ]; then printf '%s' "$1" | python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()), end="")'
           else printf '%s' "$1" | jq -Rs .  | tr -d '\n'; fi; }
  jarr() { local first=1 x; printf '['; for x in "$@"; do [ $first = 1 ] || printf ','; first=0; jstr "$x"; done; printf ']'; }
  printf '{"cve":"%s","data_date":"%s","host":%s,"os":%s,"kernel":%s,"running_build":%s,' \
    "$CVE" "$DATA_DATE" "$(jstr "$(hostname)")" "$(jstr "$ID $VERSION_ID")" "$(jstr "$KREL")" "$(jstr "$running_build")"
  printf '"kernel_status":"%s","fixed_build":%s,"fixed_source":%s,"fixed_installed_not_running":"%s",' \
    "$kernel_status" "$(jstr "$fixed_build")" "$(jstr "$fixed_source")" "$installed_fixed"
  printf '"nfsd_loaded":"%s","nfsd_serving":"%s","nfsd_threads":%s,"nfsd_versions":%s,"nfsv41":"%s","nfsv42":"%s","service":%s,' \
    "$nfsd_loaded" "$serving" "$(jstr "$nfsd_threads")" "$(jstr "$nfsd_versions")" "$v41" "$v42" "$(jstr "$service")"
  printf '"listen_2049":%s,"exports":%s,"wide_export_clients":%s,"firewall":%s,"verdict":"%s","exit":%s,"advice":%s,"notes":%s}\n' \
    "$(jarr ${listen_all[@]+"${listen_all[@]}"})" "$(jarr ${exports[@]+"${exports[@]}"})" "$(jarr ${wide[@]+"${wide[@]}"})" \
    "$(jarr "${fw[@]}")" "$verdict" "$code" "$(jstr "$advice")" "$(jarr ${notes[@]+"${notes[@]}"})"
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
echo "  serving:        $serving"
echo "  service:        $service"
echo "  threads:        ${nfsd_threads:-n/a}"
echo "  versions:       ${nfsd_versions:-n/a}"
echo "  NFSv4.1/4.2:    $v41/$v42  (the bug needs a v4.1+ session)"
if [ "$ss_ok" = no ]; then echo "  tcp/2049 on:    unknown (ss failed or missing)"
elif [ "$listen_any" = yes ]; then echo "  tcp/2049 on:    ${listen_all[*]}"
else echo "  tcp/2049 on:    nothing listening"; fi
[ -n "$portlist" ] && echo "  portlist:       $portlist"
if [ ${#exports[@]} -gt 0 ]; then
  echo "  exports:        ${#exports[@]}"
  for e in "${exports[@]}"; do echo "                  $e"; done
  echo "  export clients: ${clients[*]}"
  echo "                  (in our lab, one matching line was enough for a session, whatever the export or ro/rw)"
else
  if [ "$etab" = read ]; then echo "  exports:        none"; else echo "  exports:        unknown (/var/lib/nfs/etab not readable)"; fi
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
