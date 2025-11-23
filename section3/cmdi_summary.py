#!/usr/bin/env python3
"""
cmdi_summary.py

Quick-and-dirty parser for safe_cmdi_tests.sh output.

Given a cmdi_results_* directory, it scans each file for:
- HTTP status code
- Request metadata (METHOD, URL, PARAM)
- Shell / subprocess error indicators

It prints a summary table you can use to spot suspicious behavior.

Usage:
    python3 cmdi_summary.py cmdi_results_20251121_123456

If no directory is given, it will look for the latest "cmdi_results_*" directory
in the current working directory.
"""

import os
import re
import sys
from glob import glob
from datetime import datetime

# Patterns that often indicate shell/command execution issues
SHELL_ERROR_PATTERNS = [
    r"\bsh:\b",
    r"\bbash:\b",
    r"/bin/sh",
    r"/bin/bash",
    r"\bcmd\.exe\b",
    r"syntax error near unexpected token",
    r"cannot execute",
    r"failed to execute",
    r"popen\(",
    r"system\(",
    r"execve\(",
    r"subprocess",
    r"command not found",
]

# Compile regexes once
SHELL_ERROR_REGEXES = [re.compile(pat, re.IGNORECASE) for pat in SHELL_ERROR_PATTERNS]

def find_latest_results_dir(prefix="cmdi_results_"):
    candidates = [d for d in glob(prefix + "*") if os.path.isdir(d)]
    if not candidates:
        return None
    # Sort by mtime
    candidates.sort(key=lambda d: os.path.getmtime(d), reverse=True)
    return candidates[0]

def parse_file(path):
    """
    Parse a single result file and return a dict with:
      - filename
      - method
      - url
      - param
      - status_code
      - shell_hits (list of matched patterns)
    """
    method = url = param = None
    status_code = None
    shell_hits = set()

    with open(path, "r", encoding="utf-8", errors="replace") as f:
        lines = f.readlines()

    # Extract request metadata from "### REQUEST ###" block
    for line in lines:
        if line.startswith("METHOD:"):
            method = line.split(":", 1)[1].strip()
        elif line.startswith("URL:"):
            url = line.split(":", 1)[1].strip()
        elif line.startswith("PARAM:"):
            param = line.split(":", 1)[1].strip()
        # Stop early once we reach response marker
        if line.strip() == "### RESPONSE ###":
            break

    # Find first HTTP status line in response
    for line in lines:
        if line.startswith("HTTP/"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                status_code = int(parts[1])
                break

    # Scan entire file for shell error patterns
    full_text = "".join(lines)
    for regex in SHELL_ERROR_REGEXES:
        if regex.search(full_text):
            shell_hits.add(regex.pattern)

    return {
        "filename": os.path.basename(path),
        "method": method,
        "url": url,
        "param": param,
        "status_code": status_code,
        "shell_hits": sorted(shell_hits),
    }

def main():
    if len(sys.argv) > 1:
        results_dir = sys.argv[1]
    else:
        results_dir = find_latest_results_dir()
        if not results_dir:
            print("[-] No cmdi_results_* directory found and none provided.", file=sys.stderr)
            sys.exit(1)

    if not os.path.isdir(results_dir):
        print(f"[-] Not a directory: {results_dir}", file=sys.stderr)
        sys.exit(1)

    print(f"[*] Scanning directory: {results_dir}\n")

    files = sorted(
        [os.path.join(results_dir, f) for f in os.listdir(results_dir) if os.path.isfile(os.path.join(results_dir, f))]
    )

    if not files:
        print("[-] No files found in directory.")
        return

    # Print header
    print("| File | Status | Method | URL (truncated) | Payload (PARAM) | Shell-like Errors? |")
    print("|------|--------|--------|-----------------|------------------|--------------------|")

    for path in files:
        info = parse_file(path)
        fname = info["filename"]
        status = info["status_code"] if info["status_code"] is not None else "?"
        method = info["method"] or "?"
        url = info["url"] or "?"
        param = info["param"] or "?"

        # Truncate URL and param for readability
        max_len = 40
        def trunc(s):
            return (s[:max_len] + "…") if len(s) > max_len else s

        url_short = trunc(url)
        param_short = trunc(param)

        shell_flag = "YES" if info["shell_hits"] else "no"
        print(f"| {fname} | {status} | {method} | {url_short} | {param_short} | {shell_flag} |")

    print("\n[*] Hint: Any row with `Shell-like Errors? = YES` deserves deeper manual review.")
    print("         Also compare 200 vs 500 responses and look at body contents for stack traces.")

if __name__ == "__main__":
    main()
