#!/usr/bin/env python3
"""Delete old package versions from a Cloudsmith repository.

For every (package name, format) the newest KEEP versions are kept, with all
of their files (every architecture); every older version is deleted. Versions
are ordered by their numeric parts (0.1.39 > 0.1.8), then by upload time.

    CLOUDSMITH_API_KEY=... cloudsmith_cleanup.py caprica-llc/binaric --keep 5 [--dry-run]

Standard library only. Exits non-zero if listing fails or any delete fails.
"""

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request

API = "https://api.cloudsmith.io/v1"


def request(method, url, key):
    req = urllib.request.Request(url, method=method, headers={
        "X-Api-Key": key,
        "Accept": "application/json",
        "User-Agent": "binaric-ci-cloudsmith-cleanup",
    })
    with urllib.request.urlopen(req, timeout=60) as resp:
        body = resp.read()
        return json.loads(body) if body else None


def list_packages(repo, key):
    packages, page = [], 1
    while True:
        url = f"{API}/packages/{repo}/?page={page}&page_size=100"
        try:
            batch = request("GET", url, key)
        except urllib.error.HTTPError as e:
            if e.code == 404 and page > 1:  # past the last page
                break
            raise
        if not batch:
            break
        packages.extend(batch)
        if len(batch) < 100:
            break
        page += 1
    return packages


def version_key(version, uploaded_at):
    nums = tuple(int(n) for n in re.findall(r"\d+", version or ""))
    return (nums, uploaded_at or "")


def plan(packages, keep):
    """Returns (kept, doomed): lists of package dicts."""
    groups = {}
    for p in packages:
        groups.setdefault((p.get("name"), p.get("format")), []).append(p)
    kept, doomed = [], []
    for _, pkgs in sorted(groups.items(), key=lambda kv: (str(kv[0][0]), str(kv[0][1]))):
        newest = {}
        for p in pkgs:
            v = p.get("version") or ""
            k = version_key(v, p.get("uploaded_at"))
            newest[v] = max(newest.get(v, k), k)
        ordered = sorted(newest, key=lambda v: newest[v], reverse=True)
        keep_versions = set(ordered[:keep])
        for p in pkgs:
            (kept if (p.get("version") or "") in keep_versions else doomed).append(p)
    return kept, doomed


def describe(p):
    arch = ",".join(a.get("name", "?") for a in p.get("architectures") or []) or "-"
    return f"{p.get('format')} {p.get('name')} {p.get('version')} [{arch}] {p.get('filename')}"


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("repo", help="OWNER/REPO, e.g. caprica-llc/binaric")
    ap.add_argument("--keep", type=int, default=5, help="versions to keep per package (default 5)")
    ap.add_argument("--dry-run", action="store_true", help="only print what would be deleted")
    args = ap.parse_args()
    if args.keep < 1:
        ap.error("--keep must be at least 1")
    key = os.environ.get("CLOUDSMITH_API_KEY", "")
    if not key:
        print("error: CLOUDSMITH_API_KEY is not set", file=sys.stderr)
        return 1

    packages = list_packages(args.repo, key)
    kept, doomed = plan(packages, args.keep)
    print(f"{args.repo}: {len(packages)} files, keeping {len(kept)}, "
          f"{'would delete' if args.dry_run else 'deleting'} {len(doomed)} "
          f"(newest {args.keep} versions per package)")
    failures = 0
    for p in doomed:
        print(("  would delete " if args.dry_run else "  delete ") + describe(p))
        if args.dry_run:
            continue
        try:
            request("DELETE", f"{API}/packages/{args.repo}/{p['slug_perm']}/", key)
        except urllib.error.HTTPError as e:
            failures += 1
            print(f"    failed: HTTP {e.code} {e.reason}", file=sys.stderr)
    if failures:
        print(f"error: {failures} delete(s) failed", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
