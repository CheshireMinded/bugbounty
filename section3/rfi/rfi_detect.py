#!/usr/bin/env python3
"""
rfi_detect.py

Remote File Inclusion (RFI) Detection Module
Phase 1: Manual Identification and Parameter Discovery

Based on Bug Bounty Bootcamp principles:
- Manual endpoint mapping
- Parameter discovery
- Safe, non-intrusive enumeration
- No automated scanners
"""

import os
import sys
import json
import time
import requests
from urllib.parse import urlparse, urljoin, parse_qs
from bs4 import BeautifulSoup
import re
from datetime import datetime

def ensure_dir(path):
    if not os.path.exists(path):
        os.makedirs(path, exist_ok=True)

# RFI-related parameter names (common patterns)
# Based on professional pentesting methodology - Phase 1: Manual Identification
RFI_PARAM_PATTERNS = [
    'file', 'page', 'template', 'include', 'view', 'lang', 'path',
    'doc', 'document', 'load', 'show', 'display', 'content', 'url',
    'src', 'source', 'fetch', 'get', 'read', 'open', 'import',
    'component',  # Additional pattern from methodology
]

# File extension patterns that might indicate inclusion
FILE_EXTENSIONS = [
    '.php', '.html', '.htm', '.txt', '.js', '.css', '.xml',
    '.inc', '.tpl', '.template', '.view', '.page'
]

def extract_parameters_from_html(html_content, base_url):
    """Extract potential RFI parameters from HTML forms and links."""
    params = set()
    soup = BeautifulSoup(html_content, 'html.parser')
    
    # Extract from forms
    for form in soup.find_all('form'):
        action = form.get('action', '')
        if action:
            # Parse query string from action
            if '?' in action:
                query = action.split('?', 1)[1]
                for param in query.split('&'):
                    if '=' in param:
                        params.add(param.split('=')[0])
        
        # Extract from form inputs
        for input_tag in form.find_all('input'):
            name = input_tag.get('name', '')
            if name and any(pattern in name.lower() for pattern in RFI_PARAM_PATTERNS):
                params.add(name)
    
    # Extract from links with query strings
    for link in soup.find_all('a', href=True):
        href = link['href']
        if '?' in href:
            query = href.split('?', 1)[1]
            for param in query.split('&'):
                if '=' in param:
                    param_name = param.split('=')[0]
                    if any(pattern in param_name.lower() for pattern in RFI_PARAM_PATTERNS):
                        params.add(param_name)
    
    return list(params)

def extract_parameters_from_js(js_content):
    """Extract potential RFI parameters from JavaScript code."""
    params = set()
    
    # Look for common patterns: getParameter, getQueryParam, etc.
    patterns = [
        r'["\']([^"\']*(?:file|page|template|include|view|lang)["\']?\s*[:=])',
        r'getParameter\(["\']([^"\']+)["\']\)',
        r'getQueryParam\(["\']([^"\']+)["\']\)',
        r'["\']([^"\']*(?:file|page|template|include))["\']',
    ]
    
    for pattern in patterns:
        matches = re.findall(pattern, js_content, re.IGNORECASE)
        for match in matches:
            if isinstance(match, tuple):
                match = match[0] if match else ''
            if match and any(p in match.lower() for p in RFI_PARAM_PATTERNS):
                params.add(match.strip('"\'=: '))
    
    return list(params)

def map_endpoints(base_url, session):
    """Map endpoints that might handle file inclusion."""
    endpoints = []
    
    try:
        resp = session.get(base_url, timeout=10, verify=False)
        if resp.status_code == 200:
            soup = BeautifulSoup(resp.text, 'html.parser')
            
            # Extract all links
            for link in soup.find_all('a', href=True):
                href = link['href']
                full_url = urljoin(base_url, href)
                parsed = urlparse(full_url)
                
                # Check if URL has file-like patterns
                path = parsed.path.lower()
                if any(ext in path for ext in FILE_EXTENSIONS):
                    endpoints.append({
                        'url': full_url,
                        'path': parsed.path,
                        'params': parse_qs(parsed.query),
                        'source': 'html_link'
                    })
            
            # Extract from JavaScript
            for script in soup.find_all('script', src=True):
                src = script['src']
                full_url = urljoin(base_url, src)
                parsed = urlparse(full_url)
                if any(ext in parsed.path.lower() for ext in ['.js']):
                    endpoints.append({
                        'url': full_url,
                        'path': parsed.path,
                        'params': {},
                        'source': 'script_src'
                    })
    
    except Exception as e:
        print(f"[!] Error mapping endpoints: {e}")
    
    return endpoints

def discover_rfi_parameters(base_url, session):
    """
    Discover potential RFI parameters across the application.
    
    PHASE 1 - Manual Identification Methodology:
    - Locate file-handling input points
    - Look for parameters suggestive of dynamic inclusion
    - Map endpoints ending in .php, .jsp, .twig, .html, etc.
    - Identify API endpoints that return HTML snippets
    - Manual approach: Walk application without abnormal traffic
    """
    discovered = {
        'endpoints': [],
        'parameters': [],
        'file_handling_endpoints': [],
        'api_endpoints': [],
        'timestamp': datetime.now().strftime("%Y%m%d_%H%M%S")
    }
    
    print("[*] PHASE 1: Manual RFI Parameter Discovery")
    print("    Methodology: Safe enumeration, no attack traffic")
    print("")
    
    # Map endpoints
    endpoints = map_endpoints(base_url, session)
    discovered['endpoints'] = endpoints
    
    # Categorize endpoints
    for endpoint in endpoints:
        path = endpoint.get('path', '').lower()
        if any(ext in path for ext in ['.php', '.jsp', '.twig', '.html', '.htm', '.tpl']):
            discovered['file_handling_endpoints'].append(endpoint)
        elif '/api/' in path or path.startswith('/api'):
            discovered['api_endpoints'].append(endpoint)
    
    print(f"  → Found {len(endpoints)} total endpoints")
    print(f"  → File-handling endpoints: {len(discovered['file_handling_endpoints'])}")
    print(f"  → API endpoints: {len(discovered['api_endpoints'])}")
    
    # Discover parameters from homepage
    try:
        resp = session.get(base_url, timeout=10, verify=False)
        if resp.status_code == 200:
            # Extract from HTML
            html_params = extract_parameters_from_html(resp.text, base_url)
            discovered['parameters'].extend([{'name': p, 'source': 'html_form'} for p in html_params])
            
            # Extract from inline JavaScript
            soup = BeautifulSoup(resp.text, 'html.parser')
            for script in soup.find_all('script'):
                if script.string:
                    js_params = extract_parameters_from_js(script.string)
                    discovered['parameters'].extend([{'name': p, 'source': 'javascript'} for p in js_params])
            
            print(f"  → Discovered {len(discovered['parameters'])} potential RFI parameters")
    except Exception as e:
        print(f"[!] Error discovering parameters: {e}")
    
    # Deduplicate parameters
    seen = set()
    unique_params = []
    for p in discovered['parameters']:
        if p['name'] not in seen:
            seen.add(p['name'])
            unique_params.append(p)
    discovered['parameters'] = unique_params
    
    return discovered

def main():
    if len(sys.argv) < 2:
        print("Usage: python3 rfi_detect.py <BASE_URL>")
        sys.exit(1)
    
    base_url = sys.argv[1]
    if not base_url.startswith('http'):
        base_url = f"http://{base_url}"
    
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    results_dir = f"rfi_detect_results_{timestamp}"
    ensure_dir(results_dir)
    
    print("=" * 60)
    print("RFI Detection - Phase 1: Parameter Discovery")
    print("=" * 60)
    print(f"Target: {base_url}\n")
    
    session = requests.Session()
    session.headers.update({
        'User-Agent': 'RFIDetector/1.0',
        'X-Candidate-Email': os.environ.get('EMAIL', 'test@example.com')
    })
    
    # Discover RFI parameters
    discovery = discover_rfi_parameters(base_url, session)
    
    # Save results
    summary_path = os.path.join(results_dir, 'rfi_discovery.json')
    with open(summary_path, 'w') as f:
        json.dump({
            'base_url': base_url,
            'timestamp': timestamp,
            'discovery': discovery
        }, f, indent=2)
    
    print(f"\n[*] Results saved to: {summary_path}")
    print(f"\nSummary:")
    print(f"  Endpoints mapped: {len(discovery['endpoints'])}")
    print(f"  Parameters discovered: {len(discovery['parameters'])}")
    
    if discovery['parameters']:
        print("\n  Potential RFI parameters:")
        for p in discovery['parameters'][:10]:  # Show first 10
            print(f"    - {p['name']} (from {p['source']})")

if __name__ == "__main__":
    main()

