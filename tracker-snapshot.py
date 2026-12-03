#!/usr/bin/env python3
"""Snapshot the public trackers for CVE-2026-99362 and print the patch-lag table.

    python3 tracker-snapshot.py                 # prints the table, writes data/trackers-<UTC date>.json
    python3 tracker-snapshot.py --out other.json

Stdlib only. Every row carries the URL it came from, so each number can be checked by hand.
Dates are the dates the vendor states (advisory release date, DLA mail date, snapshot.debian.org
first-seen). Lag is counted in whole days from the CVE publication (2026-11-19 UTC).
"""
import datetime as dt
import html
import json
import re
import sys
import urllib.request

CVE = "CVE-2026-99362"
CVE_PUBLISHED = dt.date(2026, 11, 19)
UA = {"User-Agent": "nfs2root-check/1.0 (+https://github.com/The-DevOps-Daily/nfs2root-check)"}


def get(url, timeout=60):
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode("utf-8", "replace")


def text(page):
    page = re.sub(r"<(script|style)[^>]*>.*?</\1>", "", page, flags=re.S)
    page = re.sub(r"<[^>]+>", " ", page)
    return re.sub(r"\s+", " ", html.unescape(page))


def lag(date):
    if not date:
        return None
    return (dt.date.fromisoformat(date[:10]) - CVE_PUBLISHED).days


rows, errors = [], []


def row(distro, release, fixed, date, source, url, status="fixed"):
    rows.append({"distro": distro, "release": release, "fixed": fixed, "date": date,
                 "lag_days": lag(date) if status == "fixed" else None,
                 "status": status, "source": source, "url": url})


def upstream():
    rec = json.loads(get(f"https://cveawg.mitre.org/api/cve/{CVE}"))
    meta = rec["cveMetadata"]
    fixed = [v["version"] for v in rec["containers"]["cna"]["affected"][1]["versions"]
             if v["status"] == "unaffected" and v["version"] != "0"]
    return {"published": meta["datePublished"], "updated": meta["dateUpdated"], "fixed_in": fixed}


def ubuntu():
    url = f"https://ubuntu.com/security/cves/{CVE}.json"
    d = json.loads(get(url))
    want = {"xenial": "16.04", "bionic": "18.04", "focal": "20.04", "jammy": "22.04",
            "noble": "24.04", "resolute": "26.04"}
    for p in d["packages"]:
        if p["name"] != "linux":
            continue
        for s in p["statuses"]:
            rel = want.get(s["release_codename"])
            if not rel:
                continue
            if s["status"] == "released":
                notice = next((n for n in d.get("notices", []) if rel in json.dumps(n)), None)
                row("Ubuntu", rel, s["description"], notice and notice.get("published"),
                    notice and notice.get("id"), url)
            else:
                row("Ubuntu", rel, s.get("description") or "-", None, f'status "{s["status"]}"',
                    url, status=s["status"])


def debian():
    url = f"https://security-tracker.debian.org/tracker/{CVE}"
    t = text(get(url))
    # "The information below is based on the following data on fixed versions" table:
    # "<package> source <suite> <version> [DLA-NNNN-1]"
    fixed = re.findall(r"(linux(?:-6\.12)?) source (\w+) (\S+)(?: (DLA-\d+-1|DSA-\d+-1))?", t)
    snap = "https://snapshot.debian.org/mr/package/{}/{}/srcfiles?fileinfo=1"
    lts = get("https://lists.debian.org/debian-lts-announce/2026/11/threads.html")
    for pkg, suite, v, adv in fixed:
        rel = {"trixie": "13", "bookworm": "12"}.get(suite)
        if not rel:
            continue
        date, source = None, adv or None
        if adv.startswith("DLA"):
            link = re.search(rf'href="(msg\d+\.html)">\[SECURITY\] \[DLA {adv[4:-2]}-1\]', lts)
            if link:
                mail = get("https://lists.debian.org/debian-lts-announce/2026/11/" + link.group(1))
                d = re.search(r"X-Date: \w+, (\d+ \w+ \d{4})", mail)
                date = dt.datetime.strptime(d.group(1), "%d %b %Y").date().isoformat()
        else:
            # No advisory names the CVE: the fix arrived with a stable-series update.
            # Use the day the version first reached the security archive.
            info = json.loads(get(snap.format(pkg, v)))["fileinfo"]
            seen = sorted(x["first_seen"] for files in info.values() for x in files
                          if x["archive_name"] == "debian-security")
            if seen:
                date = dt.datetime.strptime(seen[0], "%Y%m%dT%H%M%SZ").date().isoformat()
                source = "debian-security first seen (snapshot.debian.org); its DSA does not name the CVE"
        row("Debian", f"{rel} ({pkg})", v, date, source, url)


def redhat():
    url = f"https://access.redhat.com/hydra/rest/securitydata/cve/{CVE}.json"
    d = json.loads(get(url))
    main = {"Red Hat Enterprise Linux 8": "8", "Red Hat Enterprise Linux 9": "9",
            "Red Hat Enterprise Linux 10": "10",
            "Red Hat Enterprise Linux 7 Extended Lifecycle Support": "7 ELS"}
    seen = set()
    for r in d.get("affected_release", []):
        rel = main.get(r["product_name"])
        if not rel or rel in seen or not r["package"].startswith("kernel-0:"):
            continue
        seen.add(rel)
        adv = r["advisory"]
        csaf = json.loads(get("https://security.access.redhat.com/data/csaf/v2/advisories/"
                              f"{adv[5:9]}/{adv.lower().replace(':', '_')}.json"))
        date = csaf["document"]["tracking"]["initial_release_date"]
        row("RHEL", rel, r["package"].split(":", 1)[1], date[:10], adv, url)
    return d.get("mitigation", {}).get("value", "")


def alma():
    for rel, adv in (("8", "103817"), ("9", "105696"), ("10", "105695")):
        url = f"https://errata.almalinux.org/{rel}/ALSA-2026-{adv}.html"
        try:
            t = text(get(url))
        except Exception as e:  # not published yet
            row("AlmaLinux", rel, "-", None, f"ALSA-2026:{adv} not found ({e})", url, status="open")
            continue
        if CVE not in t:
            row("AlmaLinux", rel, "-", None, f"ALSA-2026:{adv} does not list {CVE}", url, status="open")
            continue
        date = re.search(r"Release date: (\d{4}-\d\d-\d\d)", t).group(1)
        pkg = re.search(r"kernel-(\d[^ ]*)\.x86_64\.rpm", t).group(1)
        row("AlmaLinux", rel, pkg, date, f"ALSA-2026:{adv}", url)


def suse():
    url = f"https://www.suse.com/security/cve/{CVE}.html"
    t = text(get(url))
    state = re.search(r"Overall state of this security issue: (\w+)", t)
    for product, rel in (("SUSE Linux Enterprise Server 15 SP7", "SLES 15 SP7"),
                         ("SUSE Linux Enterprise Server 16.0", "SLES 16.0")):
        st = re.search(re.escape(product) + r" kernel-default (Released|In progress|Affected|Not affected)", t)
        status = st.group(1) if st else "unknown"
        if status == "Released":
            row("SUSE", rel, "see tracker", None, "Released", url)
        else:
            row("SUSE", rel, "-", None, f'"{status}" (overall: {state.group(1) if state else "?"})', url,
                status=status.lower())
    tw = re.search(r"openSUSE Tumbleweed kernel-devel >= (\S+)", t)
    if tw:
        row("openSUSE", "Tumbleweed", tw.group(1), None, "released (tracker shows no date)", url,
            status="fixed-undated")


def amazon():
    url = f"https://explore.alas.aws.amazon.com/{CVE}.html"
    t = text(get(url))
    for plat, pkg, date, adv in re.findall(
            r"(Amazon Linux 2023|Amazon Linux 2 - [\w.\- ]+?) (kernel[\d.]*) (\d{4}-\d\d-\d\d) (ALAS[\w.\-]+) Fixed", t):
        base = "https://alas.aws.amazon.com/" + ("AL2023/" if "2023" in plat else "AL2/") + adv + ".html"
        a = text(get(base))
        v = re.search(r" kernel(?:6\.\d+)?-(\d[^ ]*)\.x86_64", a)
        row("Amazon Linux", f"{plat.replace('Amazon Linux ', '')} {pkg}".replace(" - ", " "),
            v.group(1) if v else "-", date, adv, url)


def main():
    out = None
    if "--out" in sys.argv:
        out = sys.argv[sys.argv.index("--out") + 1]
    snap = {"taken_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"), "cve": CVE}
    try:
        snap["upstream"] = upstream()
    except Exception as e:
        errors.append(f"cve.org: {e}")
    for fn in (ubuntu, debian, redhat, alma, suse, amazon):
        try:
            r = fn()
            if fn is redhat and r:
                snap["redhat_mitigation"] = r
        except Exception as e:
            errors.append(f"{fn.__name__}: {e}")
    snap["rows"], snap["errors"] = rows, errors
    out = out or f"data/trackers-{snap['taken_at'][:10]}.json"
    with open(out, "w") as f:
        json.dump(snap, f, indent=2)

    print("| Distro | Release | Fixed kernel | Date | Days after CVE | Source |")
    print("|---|---|---|---|---|---|")
    for r in rows:
        d = r["date"] or "-"
        if r["status"] == "fixed":
            l = str(r["lag_days"]) if r["lag_days"] is not None else "?"
        elif r["status"] == "fixed-undated":
            l = "?"
        else:
            l = "not fixed yet"
        print(f"| {r['distro']} | {r['release']} | `{r['fixed']}` | {d} | {l} | {r['source']} |")
    for e in errors:
        print("error:", e, file=sys.stderr)
    print(f"\nwrote {out}", file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
