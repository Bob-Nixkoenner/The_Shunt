#!/usr/bin/env python3
"""Rebuild dnslists/superadblocktest.txt from the hosts that
https://superadblocktest.com/ tests (its adblock.js, the list(`...`) blocks).

The site has no list of its own on GitHub, so we keep one. Paths
("vk.com/rtrg") become their host. The file only changes when the set of
hosts changes, so a weekly run without news gives no diff.

Usage: superadblocktest-sync.py [OUT]   (default dnslists/superadblocktest.txt)
Exit 0 = written or unchanged, 1 = the page could not be read or looked wrong.
"""
import re
import sys
import urllib.parse
import urllib.request

SITE = "https://superadblocktest.com/"
OUT = sys.argv[1] if len(sys.argv) > 1 else "dnslists/superadblocktest.txt"
MIN_HOSTS = 200  # fewer = the page changed its format; keep the old list
HOST_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$")


def get(url):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (list sync; The Shunt)"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return r.read(5 << 20).decode("utf-8", "replace")


def hosts():
    page = get(SITE)
    m = re.search(r'<script[^>]+src="(\.?/?adblock\.js[^"]*)"', page)
    if not m:
        raise SystemExit("adblock.js not found on the page")
    js = get(urllib.parse.urljoin(SITE, m.group(1)))
    out = set()
    for block in re.findall(r"list\(\s*`([^`]*)`", js):
        for item in block.split():
            h = item.split("/")[0].strip().lower().rstrip(".")
            if HOST_RE.match(h):
                out.add(h)
    if len(out) < MIN_HOSTS:
        raise SystemExit(f"only {len(out)} hosts found, page format changed? old list kept")
    return sorted(out)


def main():
    new = hosts()
    try:
        old = sorted(l.strip() for l in open(OUT) if l.strip() and not l.startswith(("!", "#")))
    except FileNotFoundError:
        old = []
    if new == old:
        print(f"unchanged: {len(new)} hosts")
        return
    lines = [
        "# Title: superadblocktest.com - tested hosts",
        "# Source: " + SITE + " (the hosts its adblock test checks; the site has no list of its own)",
        "# Built by .github/scripts/superadblocktest-sync.py, refreshed weekly. Do not edit by hand.",
        "# Format: one name per line, comments with # - works as is in The Shunt, Pi-hole",
        "# (Adlists) and AdGuard Home (DNS blocklists). Only the name itself is blocked, not",
        "# its subdomains (same in all three).",
        "# Warning: contains video and social hosts (YouTube playback, Instagram, VK, JW Player) -",
        "#          blocking them breaks those services. Opt-in, paranoid level.",
        f"# Hosts: {len(new)}",
        "#",
    ] + new
    with open(OUT, "w") as f:
        f.write("\n".join(lines) + "\n")
    added, gone = sorted(set(new) - set(old)), sorted(set(old) - set(new))
    print(f"written: {len(new)} hosts (+{len(added)} -{len(gone)})")
    for h in added:
        print("  +", h)
    for h in gone:
        print("  -", h)


if __name__ == "__main__":
    main()
