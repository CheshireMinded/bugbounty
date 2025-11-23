#!/usr/bin/env python3
"""
js_recon.py

Enhanced JavaScript reconnaissance - extracts endpoints, tokens, and secrets.
Manual, non-automated approach.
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

def extract_js_files(html_content, base_url):
    """Extract JavaScript file URLs from HTML."""
    js_files = []
    soup = BeautifulSoup(html_content, 'html.parser')
    
    # External JS files
    for script in soup.find_all('script', src=True):
        js_url = urljoin(base_url, script['src'])
        js_files.append({
            'url': js_url,
            'type': 'external',
            'async': script.get('async') is not None,
            'defer': script.get('defer') is not None
        })
    
    # Inline scripts
    for i, script in enumerate(soup.find_all('script')):
        if script.string and len(script.string.strip()) > 0:
            js_files.append({
                'url': f'inline_{i}',
                'type': 'inline',
                'content_length': len(script.string)
            })
    
    return js_files

def analyze_js_content(js_content, base_url):
    """Analyze JavaScript content for endpoints, tokens, secrets."""
    findings = {
        'endpoints': [],
        'tokens': [],
        'api_keys': [],
        'secrets': [],
        'domains': []
    }
    
    # Extract API endpoints
    endpoint_patterns = [
        r'["\'](/api/[^"\']+)["\']',
        r'["\'](/rest/[^"\']+)["\']',
        r'["\'](/v\d+/[^"\']+)["\']',
        r'fetch\(["\']([^"\']+)["\']',
        r'\.get\(["\']([^"\']+)["\']',
        r'\.post\(["\']([^"\']+)["\']',
        r'\.put\(["\']([^"\']+)["\']',
        r'\.delete\(["\']([^"\']+)["\']',
        r'url:\s*["\']([^"\']+)["\']',
        r'endpoint:\s*["\']([^"\']+)["\']'
    ]
    
    for pattern in endpoint_patterns:
        matches = re.findall(pattern, js_content, re.IGNORECASE)
        for match in matches:
            if match.startswith('/'):
                full_url = urljoin(base_url, match)
                if full_url not in findings['endpoints']:
                    findings['endpoints'].append(full_url)
    
    # Extract potential tokens/API keys
    token_patterns = [
        r'(api[_-]?key)\s*[:=]\s*["\']([^"\']+)["\']',
        r'(token)\s*[:=]\s*["\']([^"\']{20,})["\']',
        r'(secret)\s*[:=]\s*["\']([^"\']+)["\']',
        r'(password)\s*[:=]\s*["\']([^"\']+)["\']',
        r'["\']([a-zA-Z0-9]{32,})["\']',  # Long alphanumeric strings
    ]
    
    for pattern in token_patterns:
        matches = re.findall(pattern, js_content, re.IGNORECASE)
        for match in matches:
            if isinstance(match, tuple):
                key_name, value = match
                findings['tokens'].append({
                    'type': key_name,
                    'value_preview': value[:20] + '...' if len(value) > 20 else value
                })
            elif len(match) >= 32:
                findings['tokens'].append({
                    'type': 'potential_token',
                    'value_preview': match[:20] + '...'
                })
    
    # Extract domains
    domain_pattern = r'https?://([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})'
    matches = re.findall(domain_pattern, js_content)
    for match in matches:
        if match not in findings['domains']:
            findings['domains'].append(match)
    
    # Look for common secret patterns
    secret_patterns = [
        r'(aws[_-]?access[_-]?key)',
        r'(aws[_-]?secret[_-]?key)',
        r'(github[_-]?token)',
        r'(private[_-]?key)',
        r'(bearer[_-]?token)'
    ]
    
    for pattern in secret_patterns:
        if re.search(pattern, js_content, re.IGNORECASE):
            findings['secrets'].append({
                'pattern': pattern,
                'found': True
            })
    
    return findings

def download_and_analyze_js(url, session, base_url):
    """Download and analyze a JavaScript file."""
    try:
        resp = session.get(url, timeout=10, verify=False)
        if resp.status_code == 200:
            return analyze_js_content(resp.text, base_url)
    except:
        pass
    return None

def main():
    if len(sys.argv) < 2:
        print("Usage: python3 js_recon.py <BASE_URL>")
        sys.exit(1)
    
    base_url = sys.argv[1]
    if not base_url.startswith('http'):
        base_url = f"http://{base_url}"
    
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    results_dir = f"js_recon_results_{timestamp}"
    ensure_dir(results_dir)
    
    print("=" * 60)
    print("JavaScript Reconnaissance")
    print("=" * 60)
    print(f"Target: {base_url}\n")
    
    session = requests.Session()
    session.headers.update({
        'User-Agent': 'JSRecon/1.0',
        'X-Candidate-Email': os.environ.get('EMAIL', 'test@example.com')
    })
    
    try:
        resp = session.get(base_url, timeout=10, verify=False)
        html_content = resp.text
    except Exception as e:
        print(f"[!] Error fetching page: {e}")
        html_content = ""
    
    js_files = extract_js_files(html_content, base_url)
    
    all_findings = {
        'base_url': base_url,
        'timestamp': timestamp,
        'js_files': js_files,
        'findings': {}
    }
    
    # Analyze each JS file
    print(f"[*] Found {len(js_files)} JavaScript file(s)")
    for js_file in js_files[:10]:  # Limit to first 10 for safety
        if js_file['type'] == 'external':
            print(f"  → Analyzing: {js_file['url']}")
            findings = download_and_analyze_js(js_file['url'], session, base_url)
            if findings:
                all_findings['findings'][js_file['url']] = findings
        elif js_file['type'] == 'inline':
            # Analyze inline script
            soup = BeautifulSoup(html_content, 'html.parser')
            inline_scripts = [s for s in soup.find_all('script') if s.string]
            if inline_scripts:
                idx = int(js_file['url'].split('_')[1])
                if idx < len(inline_scripts):
                    findings = analyze_js_content(inline_scripts[idx].string, base_url)
                    all_findings['findings'][js_file['url']] = findings
    
    # Save results
    summary_path = os.path.join(results_dir, "js_recon_summary.json")
    with open(summary_path, 'w') as f:
        json.dump(all_findings, f, indent=2)
    
    print(f"\n[*] Results saved to: {summary_path}")
    
    # Print summary
    total_endpoints = sum(len(f.get('endpoints', [])) for f in all_findings['findings'].values())
    total_tokens = sum(len(f.get('tokens', [])) for f in all_findings['findings'].values())
    
    print(f"\n[*] Summary:")
    print(f"  - {total_endpoints} endpoint(s) found")
    print(f"  - {total_tokens} potential token(s) found")

if __name__ == "__main__":
    main()

