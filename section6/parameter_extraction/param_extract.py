#!/usr/bin/env python3
"""
param_extract.py

Enhanced parameter extraction from HTML, JavaScript, and API responses.
Manual, non-automated approach.
"""

import os
import sys
import json
import re
import requests
from bs4 import BeautifulSoup
from datetime import datetime
from urllib.parse import urljoin, urlparse, parse_qs

def ensure_dir(path):
    if not os.path.exists(path):
        os.makedirs(path, exist_ok=True)

def extract_params_from_html(html_content, base_url):
    """Extract parameters from HTML forms and links."""
    params = {
        'form_params': [],
        'url_params': [],
        'hidden_inputs': []
    }
    
    soup = BeautifulSoup(html_content, 'html.parser')
    
    # Extract from forms
    for form in soup.find_all('form'):
        form_action = form.get('action', '')
        form_method = form.get('method', 'GET').upper()
        
        form_params = []
        for input_tag in form.find_all(['input', 'select', 'textarea']):
            param_name = input_tag.get('name')
            param_type = input_tag.get('type', 'text')
            if param_name:
                form_params.append({
                    'name': param_name,
                    'type': param_type,
                    'value': input_tag.get('value', '')
                })
                if param_type == 'hidden':
                    params['hidden_inputs'].append(param_name)
        
        if form_params:
            params['form_params'].append({
                'action': urljoin(base_url, form_action),
                'method': form_method,
                'params': form_params
            })
    
    # Extract from links
    for link in soup.find_all('a', href=True):
        href = link['href']
        full_url = urljoin(base_url, href)
        parsed = urlparse(full_url)
        if parsed.query:
            query_params = parse_qs(parsed.query)
            for param_name in query_params.keys():
                if param_name not in [p['name'] for p in params['url_params']]:
                    params['url_params'].append({
                        'name': param_name,
                        'source': 'link',
                        'url': full_url
                    })
    
    return params

def extract_params_from_js(html_content, base_url):
    """Extract potential parameters from JavaScript code."""
    params = {
        'js_params': [],
        'api_endpoints': []
    }
    
    # Find script tags
    soup = BeautifulSoup(html_content, 'html.parser')
    
    for script in soup.find_all('script'):
        if script.string:
            js_content = script.string
            
            # Look for common parameter patterns
            # URL parameters: ?param= or &param=
            param_pattern = r'[?&]([a-zA-Z_][a-zA-Z0-9_]*)\s*[=:]'
            matches = re.findall(param_pattern, js_content)
            for match in matches:
                if match not in [p['name'] for p in params['js_params']]:
                    params['js_params'].append({
                        'name': match,
                        'source': 'javascript'
                    })
            
            # Look for API endpoints
            api_patterns = [
                r'["\'](/api/[^"\']+)["\']',
                r'["\'](/rest/[^"\']+)["\']',
                r'fetch\(["\']([^"\']+)["\']',
                r'\.get\(["\']([^"\']+)["\']',
                r'\.post\(["\']([^"\']+)["\']'
            ]
            
            for pattern in api_patterns:
                matches = re.findall(pattern, js_content)
                for match in matches:
                    if match.startswith('/'):
                        full_url = urljoin(base_url, match)
                        if full_url not in params['api_endpoints']:
                            params['api_endpoints'].append(full_url)
    
    return params

def extract_from_response_headers(resp):
    """Extract information from response headers."""
    info = {
        'headers': dict(resp.headers),
        'cookies': [],
        'potential_params': []
    }
    
    # Extract cookies
    for cookie in resp.cookies:
        info['cookies'].append({
            'name': cookie.name,
            'domain': cookie.domain,
            'path': cookie.path
        })
    
    # Look for parameter hints in headers
    location = resp.headers.get('Location', '')
    if location and '?' in location:
        parsed = urlparse(location)
        if parsed.query:
            query_params = parse_qs(parsed.query)
            for param_name in query_params.keys():
                info['potential_params'].append({
                    'name': param_name,
                    'source': 'Location header'
                })
    
    return info

def main():
    if len(sys.argv) < 2:
        print("Usage: python3 param_extract.py <BASE_URL>")
        sys.exit(1)
    
    base_url = sys.argv[1]
    if not base_url.startswith('http'):
        base_url = f"http://{base_url}"
    
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    results_dir = f"param_extraction_results_{timestamp}"
    ensure_dir(results_dir)
    
    print("=" * 60)
    print("Parameter Extraction (Manual)")
    print("=" * 60)
    print(f"Target: {base_url}\n")
    
    session = requests.Session()
    session.headers.update({
        'User-Agent': 'ParamExtractor/1.0',
        'X-Candidate-Email': os.environ.get('EMAIL', 'test@example.com')
    })
    
    try:
        resp = session.get(base_url, timeout=10, verify=False)
        html_content = resp.text
    except Exception as e:
        print(f"[!] Error fetching page: {e}")
        html_content = ""
        resp = None
    
    results = {
        'base_url': base_url,
        'timestamp': timestamp,
        'html_params': extract_params_from_html(html_content, base_url) if html_content else {},
        'js_params': extract_params_from_js(html_content, base_url) if html_content else {},
        'header_info': extract_from_response_headers(resp) if resp else {}
    }
    
    # Save results
    summary_path = os.path.join(results_dir, "param_extraction_summary.json")
    with open(summary_path, 'w') as f:
        json.dump(results, f, indent=2)
    
    print(f"[*] Results saved to: {summary_path}")
    
    # Print summary
    form_count = len(results['html_params'].get('form_params', []))
    url_count = len(results['html_params'].get('url_params', []))
    js_count = len(results['js_params'].get('js_params', []))
    api_count = len(results['js_params'].get('api_endpoints', []))
    
    print(f"\n[*] Found:")
    print(f"  - {form_count} form(s) with parameters")
    print(f"  - {url_count} URL parameter(s) in links")
    print(f"  - {js_count} JavaScript parameter(s)")
    print(f"  - {api_count} API endpoint(s) in JavaScript")
    
    if form_count > 0:
        print("\nForm Parameters:")
        for form in results['html_params'].get('form_params', []):
            print(f"  {form['method']} {form['action']}")
            for param in form['params']:
                print(f"    - {param['name']} ({param['type']})")

if __name__ == "__main__":
    main()

