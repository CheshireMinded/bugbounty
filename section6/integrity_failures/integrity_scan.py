#!/usr/bin/env python3
"""
integrity_scan.py

Software & Data Integrity Failures detection module.
Tests for unsigned scripts, insecure file uploads, etc.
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

def check_script_integrity(html_content, base_url):
    """Check for Subresource Integrity (SRI) on scripts."""
    results = {
        'scripts_with_sri': [],
        'scripts_without_sri': [],
        'issues': []
    }
    
    soup = BeautifulSoup(html_content, 'html.parser')
    
    for script in soup.find_all('script'):
        src = script.get('src')
        if src:
            has_integrity = script.get('integrity') is not None
            has_crossorigin = script.get('crossorigin') is not None
            
            script_info = {
                'src': urljoin(base_url, src),
                'has_integrity': has_integrity,
                'has_crossorigin': has_crossorigin
            }
            
            if has_integrity:
                results['scripts_with_sri'].append(script_info)
            else:
                results['scripts_without_sri'].append(script_info)
                # Check if it's an external script
                if src.startswith('http') or src.startswith('//'):
                    results['issues'].append(f"External script without SRI: {src}")
    
    return results

def check_file_upload_endpoints(base_url, session):
    """Check for file upload endpoints."""
    upload_paths = ['/upload', '/api/upload', '/file/upload', '/upload/image']
    results = {
        'upload_endpoints': [],
        'issues': []
    }
    
    for path in upload_paths:
        try:
            url = urljoin(base_url, path)
            resp = session.get(url, timeout=5, verify=False)
            if resp.status_code == 200:
                results['upload_endpoints'].append({
                    'path': path,
                    'status': resp.status_code
                })
                # Check if there are any file type restrictions mentioned
                if 'accept' not in resp.text.lower() and 'file type' not in resp.text.lower():
                    results['issues'].append(f"Upload endpoint {path} may lack file type validation")
        except:
            pass
    
    return results

def main():
    if len(sys.argv) < 2:
        print("Usage: python3 integrity_scan.py <BASE_URL>")
        sys.exit(1)
    
    base_url = sys.argv[1]
    if not base_url.startswith('http'):
        base_url = f"http://{base_url}"
    
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    results_dir = f"integrity_failures_results_{timestamp}"
    ensure_dir(results_dir)
    
    print("=" * 60)
    print("Data Integrity Failures Scan")
    print("=" * 60)
    print(f"Target: {base_url}\n")
    
    session = requests.Session()
    session.headers.update({
        'User-Agent': 'IntegrityScanner/1.0',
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
        'script_integrity': check_script_integrity(html_content, base_url),
        'file_upload': check_file_upload_endpoints(base_url, session)
    }
    
    # Save results
    summary_path = os.path.join(results_dir, "integrity_failures_summary.json")
    with open(summary_path, 'w') as f:
        json.dump(results, f, indent=2)
    
    print(f"[*] Results saved to: {summary_path}")
    
    # Print summary
    total_issues = (len(results['script_integrity'].get('issues', [])) +
                   len(results['file_upload'].get('issues', [])))
    
    if total_issues > 0:
        print(f"\n[!] Found {total_issues} integrity issue(s)")
    else:
        print("\n[✓] No integrity issues detected")

if __name__ == "__main__":
    main()

