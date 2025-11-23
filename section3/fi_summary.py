#!/usr/bin/env python3
"""
fi_summary.py

Quick parser for safe_fileincl_tests.sh output.

Given an fi_results_* directory, it scans each file for:
- HTTP status code
- Request metadata (METHOD, URL, PARAM)
- include()/require() errors, path issues

It prints a Markdown-style summary table.

Usage:
    python3 fi_summary.py fi_results_20251121_123456

If no directory is provided, it picks the latest "fi_results_*" directory.
"""

import os
import re
import sys
from glob import glob

FI_PATTERNS = [
    r"include\(",
    r"require\(",
    r"Failed opening",
    r"failed to open stream",
    r"No such file or directory",
    r"Warning: include",
    r"Warning: require",
    r"open_basedir restriction",
    r"realpath",
    r"file_exists\(",
]

FI_REGEXES = [re.compile(pat, re.IGNORECASE) for pat in FI_PATTERNS]

def find_latest_results_dir(prefix="fi_results_"):
    candidates = [d for d in glob(prefix + "*") if os.path.isdir(d)]
    if not candidates:
        return None
    candidates.sort(key=lambda d: os.path.getmtime(d), reverse=True)
    return candidates[0]

def parse_file(path):
    method = url = param = None
    status_code = None
    hits = set()

    with open(path, "r", encoding="utf-8", errors="replace") as f:
      lines = f.readlines()

    # Request metadata
    for line in lines:
        if line.startswith("METHOD:"):
            method = line.split(":", 1)[1].strip()
        elif line.startswith("URL:"):
            url = line.split(":", 1)[1].strip()
        elif line.startswith("PARAM:"):
            param = line.split(":", 1)[1].strip()
        if line.strip() == "### RESPONSE ###":
            break

    # Status code
    for line in lines:
        if line.startswith("HTTP/"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                status_code = int(parts[1])
                break

    body_text = "".join(lines)
    for rx in FI_REGEXES:
        if rx.search(body_text):
            hits.add(rx.pattern)

    return {
        "filename": os.path.basename(path),
        "method": method or "?",
        "url": url or "?",
        "param": param or "?",
        "status": status_code if status_code is not None else "?",
        "fi_hits": sorted(hits),
    }

def trunc(s, n=50):
    return (s[:n] + "…") if len(s) > n else s

def main():
    if len(sys.argv) > 1:
        results_dir = sys.argv[1]
    else:
        results_dir = find_latest_results_dir()
        if not results_dir:
            print("[-] No fi_results_* directory found and none specified.", file=sys.stderr)
            sys.exit(1)

    if not os.path.isdir(results_dir):
        print(f"[-] Not a directory: {results_dir}", file=sys.stderr)
        sys.exit(1)

    print(f"[*] Scanning directory: {results_dir}\n")

    files = sorted(
        os.path.join(results_dir, f)
        for f in os.listdir(results_dir)
        if os.path.isfile(os.path.join(results_dir, f))
    )
    if not files:
        print("[-] No files found in directory.")
        return

    print("| File | Status | Method | URL (truncated) | Param (payload) | File-Inclusion Clues? |")
    print("|------|--------|--------|-----------------|------------------|------------------------|")

    for path in files:
        info = parse_file(path)
        shell_flag = "YES" if info["fi_hits"] else "no"
        print(
            f"| {info['filename']} | {info['status']} | {info['method']} | "
            f"{trunc(info['url'])} | {trunc(info['param'])} | {shell_flag} |"
        )

    print("\n[*] Any row with `File-Inclusion Clues? = YES` deserves deeper manual review.")
    print("    Look for include/require warnings, path leaks, and behavior changes for traversal payloads.")

if __name__ == "__main__":
    main()

