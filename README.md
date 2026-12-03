# nfs2root-check

Is this Linux host exposed to **CVE-2026-99362** ("NFS2ROOT"), the heap out-of-bounds write in the kernel NFS server, and has your distro shipped the fix yet?

```bash
curl -fsSLO https://raw.githubusercontent.com/The-DevOps-Daily/nfs2root-check/main/check.sh
sudo bash check.sh          # or: sudo bash check.sh --json
```

`check.sh` is read-only: it reads `/proc`, `/sys`, the package database and the firewall rules, sends nothing over the network and changes nothing.

| Exit | Verdict | Meaning |
|---|---|---|
| 0 | `PATCHED` or `NOT-SERVING` | a fixed kernel is running, or nfsd is not serving |
| 1 | `EXPOSED` | vulnerable kernel, nfsd serving NFSv4.1/4.2 on a non-loopback socket |
| 2 | `MITIGATED` | vulnerable kernel, but NFSv4.1 and 4.2 are off, no exports are active, or nfsd listens on loopback only |
| 3 | `UNKNOWN` | not run as root, or a distro and kernel it cannot place |

Write-up with the measurements and the distro patch timeline: [devops-daily.com/posts/nfs2root-cve-2026-99362-nfs-server-exposure-patch-lag](https://devops-daily.com/posts/nfs2root-cve-2026-99362-nfs-server-exposure-patch-lag)

This repository has no exploit code and no trigger for the bug.

## What it checks

1. **Kernel.** The running build against the fixed build from your vendor's tracker (Debian, Ubuntu, RHEL and its rebuilds, Amazon Linux, SUSE), using `dpkg` or `rpm` version rules. When a tracker listed no fix on the data date, it says so and also greps the running kernel's changelog for the CVE ID, so a later Ubuntu fix is picked up. On other distros it compares the upstream stable version and says that is only a hint. It also tells you when a fixed kernel is installed but not running.
2. **nfsd.** Module loaded, thread count, `/proc/fs/nfsd/versions` (the bug needs an NFSv4.1 or 4.2 session), the systemd unit, and what listens on tcp/2049.
3. **Exports.** Who matches an export line. In our lab, a client that matched no export line was refused at the RPC layer before any NFSv4 operation ran. A client that matched any line, even a read-only export of another directory, got a session. Wide specs (`*`, wildcards, netgroups, /16 or wider) are flagged.
4. **Firewall hints.** nftables, iptables, ufw and firewalld rules that mention 2049. This is a hint, not proof. Run `probe.sh` from the networks that should not reach the server.

## Other scripts

| Script | What it does |
|---|---|
| `probe.sh <host>` | From another machine: does tcp/2049 accept a connection, and does the server answer the NFS NULL procedure? Probe only hosts you are allowed to test. |
| `tracker-snapshot.py` | Fetches the CVE record and the Ubuntu, Debian, Red Hat, AlmaLinux, SUSE and Amazon Linux trackers, writes `data/trackers-<date>.json`, and prints the patch-lag table. Stdlib only. |
| `lab/up.sh`, `lab/run-tests.sh`, `lab/down.sh` | The DigitalOcean lab we used: an Ubuntu 24.04 NFS server, a Debian 13 client and an AlmaLinux 9 host, with the mitigations tested one by one. |

## Results

- `data/trackers-2026-12-03.json`: the tracker snapshot behind the table in the post.
- `results/tracker-table-2026-12-03.md`: that table as Markdown.
- `results/lab-2026-12-03/run.log`: the full lab run. Real addresses are replaced with `SERVER_PRIV`, `SERVER_PUBLIC` and `CLIENT_PRIV`.
- `results/lab-2026-12-03/run1-discarded.log`: the first run, stopped early. Its tcp/2049 answered from the internet because the tag-based cloud firewall had not been applied to the new droplets. We stopped the server, destroyed it, attached the firewall by droplet ID, verified it from outside, and added a host nftables guard before reinstalling. `lab/up.sh` now does the same.

## Lab safety

The lab never exposes NFS to the internet on purpose: a DigitalOcean cloud firewall allows SSH from one address and traffic between the lab droplets only, and `run-tests.sh` drops 111 and 2049 on the public interface with nftables before it installs the NFS server. Verify the firewall from outside before you install anything (see the note `up.sh` prints). Destroy the lab with `lab/down.sh`.

## License

MIT
