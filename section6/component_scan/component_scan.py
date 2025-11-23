#!/usr/bin/env python3
"""
component_scan.py

Vulnerable and Outdated Components detection module.
Scans for JavaScript libraries, package.json, and version information.
"""

import os
import sys
import json
import re
import requests
from bs4 import BeautifulSoup
from datetime import datetime
from urllib.parse import urljoin

def ensure_dir(path):
    if not os.path.exists(path):
        os.makedirs(path, exist_ok=True)

def find_js_libraries(html_content, base_url):
    """Extract JavaScript library information from HTML."""
    libraries = []
    soup = BeautifulSoup(html_content, 'html.parser')
    
    # Find script tags
    for script in soup.find_all('script'):
        src = script.get('src')
        if src:
            full_url = urljoin(base_url, src)
            # Extract library name and version from URL
            # Common patterns: jquery-3.6.0.min.js, angular-1.8.0.js, etc.
            match = re.search(r'([a-z]+)[-_]?(\d+\.\d+\.\d+)', src.lower())
            if match:
                lib_name, version = match.groups()
                libraries.append({
                    'name': lib_name,
                    'version': version,
                    'source': full_url,
                    'type': 'javascript'
                })
    
    # Also check for inline script content that might reveal libraries
    for script in soup.find_all('script'):
        if script.string:
            # Look for common library identifiers
            if 'jquery' in script.string.lower():
                version_match = re.search(r'jquery[.\s]+(\d+\.\d+\.\d+)', script.string, re.I)
                if version_match:
                    libraries.append({
                        'name': 'jquery',
                        'version': version_match.group(1),
                        'source': 'inline',
                        'type': 'javascript'
                    })
    
    return libraries

def find_package_json(base_url, session):
    """Try to find and parse package.json."""
    package_paths = ['/package.json', '/package-lock.json', '/yarn.lock']
    found_packages = []
    
    for path in package_paths:
        try:
            url = urljoin(base_url, path)
            resp = session.get(url, timeout=5, verify=False)
            if resp.status_code == 200:
                try:
                    pkg_data = resp.json()
                    found_packages.append({
                        'path': path,
                        'data': pkg_data
                    })
                except:
                    pass
        except:
            pass
    
    return found_packages

def main():
    if len(sys.argv) < 2:
        print("Usage: python3 component_scan.py <BASE_URL>")
        sys.exit(1)
    
    base_url = sys.argv[1]
    if not base_url.startswith('http'):
        base_url = f"http://{base_url}"
    
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    results_dir = f"component_scan_results_{timestamp}"
    ensure_dir(results_dir)
    
    print("=" * 60)
    print("Vulnerable Components Scan")
    print("=" * 60)
    print(f"Target: {base_url}\n")
    
    session = requests.Session()
    session.headers.update({
        'User-Agent': 'ComponentScanner/1.0',
        'X-Candidate-Email': os.environ.get('EMAIL', 'test@example.com')
    })
    
    try:
        resp = session.get(base_url, timeout=10, verify=False)
        html_content = resp.text
    except Exception as e:
        print(f"[!] Error fetching page: {e}")
        html_content = ""
    
    results = {
        'base_url': base_url,
        'timestamp': timestamp,
        'javascript_libraries': find_js_libraries(html_content, base_url),
        'package_files': find_package_json(base_url, session)
    }
    
    # Save results
    summary_path = os.path.join(results_dir, "component_scan_summary.json")
    with open(summary_path, 'w') as f:
        json.dump(results, f, indent=2)
    
    print(f"[*] Results saved to: {summary_path}")
    
    # Print summary
    js_count = len(results['javascript_libraries'])
    pkg_count = len(results['package_files'])
    
    print(f"\n[*] Found {js_count} JavaScript library(ies) and {pkg_count} package file(s)")
    if js_count > 0:
        print("\nJavaScript Libraries:")
        for lib in results['javascript_libraries']:
            print(f"  - {lib['name']} {lib.get('version', 'unknown')}")

if __name__ == "__main__":
    main()

