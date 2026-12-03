# nfs2root-check

Is this Linux host exposed to **CVE-2026-99362** ("NFS2ROOT"), the heap out-of-bounds write in the kernel NFS server, and has your distro shipped the fix yet?

```bash
curl -fsSLO https://raw.githubusercontent.com/The-DevOps-Daily/nfs2root-check/main/check.sh
sudo bash check.sh          # or: sudo bash check.sh --json
```

`check.sh` is read-only: it reads `/proc`, `/sys`, the package database and the firewall rules, sends nothing over the network and changes nothing.

| Exit | Verdict | Meaning |
|---|---|---|
| 0 | `PATCHED` or `NOT-SERVING` | a vendor-confirmed fixed kernel is running, or nfsd is confirmed not serving |
| 1 | `EXPOSED` | vulnerable kernel, nfsd serving NFSv4.1/4.2 on a non-loopback socket |
| 2 | `MITIGATED` | vulnerable kernel, but NFSv4.1 and 4.2 are off, or nfsd listens on loopback only |
| 3 | `UNKNOWN` | missing data, a fix it cannot confirm (for example Rocky Linux, or a changelog that only mentions the CVE), or a kernel it cannot place |

When a fact cannot be read, the script says `UNKNOWN` instead of a reassuring verdict.

Write-up with the measurements and the distro patch timeline: [devops-daily.com/posts/nfs2root-cve-2026-99362-nfs-server-exposure-patch-lag](https://devops-daily.com/posts/nfs2root-cve-2026-99362-nfs-server-exposure-patch-lag)

This repository has no exploit code and no trigger for the bug.

## What it checks

1. **Kernel.** The running build against the fixed build from your vendor's tracker (Debian, RHEL, AlmaLinux, Amazon Linux, openSUSE Tumbleweed), using `dpkg` or `rpm` version rules. Ubuntu and SLES had no released fix on the data date: the script says so, and if the running kernel's changelog lists the CVE it reports an unconfirmed fix. Rocky Linux, Oracle Linux and CentOS are compared with Red Hat's builds and reported as unconfirmed. Other distros get an upstream version compare, also unconfirmed. It tells you when a fixed kernel of the same line is installed but not running.
2. **nfsd.** Module loaded, thread count, `/proc/fs/nfsd/versions` (the bug needs an NFSv4.1 or 4.2 session), the systemd unit, and what listens on tcp/2049.
3. **Exports.** Who matches an export line. In our lab (Ubuntu 24.04, kernel 6.8, `AUTH_SYS`), a client that matched no export line was refused at the RPC layer before any NFSv4 operation ran, and a client that matched any line, even a read-only export of another directory, got a session. The script reports the list and flags wide specs (`*`, wildcards, netgroups, /16 or wider), but never treats the export list as a mitigation.
4. **Firewall hints.** nftables, iptables, ufw and firewalld rules that mention 2049. This is a hint, not proof. Run `probe.sh` from the networks that should not reach the server.

A userspace NFS server such as NFS-Ganesha is not this bug: `check.sh` only counts tcp/2049 as serving when the kernel `nfsd` module is loaded.

## Other scripts

| Script | What it does |
|---|---|
| `probe.sh <host>` | From another machine: does tcp/2049 accept a connection, and does the server answer the NFS NULL procedure? Exit 0 not reachable, 1 reachable, 3 could not test. Reachability only: whether that machine can open a session depends on the export lists. Probe only hosts you are allowed to test. |
| `tracker-snapshot.py` | Fetches the CVE record and the Ubuntu, Debian, Red Hat, AlmaLinux, SUSE and Amazon Linux trackers, writes `data/trackers-<date>.json`, and prints the patch-lag table. Stdlib only. |
| `lab/up.sh`, `lab/run-tests.sh`, `lab/down.sh` | The DigitalOcean lab we used: an Ubuntu 24.04 NFS server, a Debian 13 client and an AlmaLinux 9 host, with the mitigations tested one by one. |

## Results

- `data/trackers-2026-12-03.json`: the tracker snapshot behind the table in the post, with the source URL of every row.
- `data/upstream-timeline.json`: upstream commit, tag and advisory dates.
- `results/tracker-table-2026-12-03.md`: the snapshot as a Markdown table.
- `results/lab-2026-12-03/run4.log`: the lab transcript quoted in the post. Every command is printed as `[host]# command` before its output. Real addresses are replaced with `SERVER_PRIV`, `SERVER_PUBLIC` and `CLIENT_PRIV`. The first line holds the hashes of the scripts that produced it: `check.sh` and `probe.sh` match the current files; `lab/run-tests.sh` was changed afterwards only to check the guard rules more strictly.
- `results/lab-2026-12-03/run2-superseded.log` and `run3.log`: the same tests with earlier versions of the scripts (run 2 records outputs without the commands). Same findings; superseded after two review rounds changed the scripts.
- `results/lab-2026-12-03/run1-discarded.log` and `run1-incident.txt`: the first run, stopped early. Its tcp/2049 answered from the internet because the tag-based cloud firewall was not filtering the new droplets. We stopped the server, destroyed it, attached the firewall by droplet ID, verified it from outside, and added a host nftables guard before reinstalling. `lab/up.sh` and `lab/run-tests.sh` now do the same and abort if a check fails.
- `results/check-v1-raspberry-pi-os.txt`: the version-comparison bug we fixed before the first commit.

## Lab safety

A DigitalOcean cloud firewall allows SSH from one address and traffic between the lab droplets only. `up.sh` attaches it by droplet ID and proves from outside that a test port on every droplet times out, or destroys the lab. `run-tests.sh` loads an nftables rule that drops 111 and 2049 on the public interface (kept across reboots) before it installs the NFS server, and aborts if that rule is missing or tcp/2049 answers from outside, before and after the server reboot. Destroy the lab with `lab/down.sh`.

## License

MIT
