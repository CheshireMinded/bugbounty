#!/usr/bin/env python3
"""
ssrf_scan.py

Server-Side Request Forgery (SSRF) detection module.
Tests for SSRF vulnerabilities by attempting to fetch internal URLs.
"""

import os
import sys
import json
import requests
from datetime import datetime
from urllib.parse import urljoin

def ensure_dir(path):
    if not os.path.exists(path):
        os.makedirs(path, exist_ok=True)

def test_ssrf_endpoints(base_url, session):
    """Test common endpoints that might be vulnerable to SSRF."""
    # Common SSRF endpoints
    test_endpoints = [
        '/api/fetch',
        '/api/proxy',
        '/api/url',
        '/api/request',
        '/webhook',
        '/callback',
        '/download',
        '/fetch',
        '/proxy'
    ]
    
    # Test payloads (safe, non-exploitative)
    test_urls = [
        'http://127.0.0.1',
        'http://localhost',
        'http://169.254.169.254',  # AWS metadata
        'http://192.168.1.1',
        'file:///etc/passwd'
    ]
    
    results = {
        'tested_endpoints': [],
        'potential_ssrf': []
    }
    
    for endpoint in test_endpoints:
        url = urljoin(base_url, endpoint)
        endpoint_results = {
            'endpoint': endpoint,
            'exists': False,
            'responses': []
        }
        
        # Try GET first
        try:
            resp = session.get(url, timeout=5, verify=False)
            if resp.status_code != 404:
                endpoint_results['exists'] = True
                endpoint_results['method'] = 'GET'
                endpoint_results['status'] = resp.status_code
                
                # Test with URL parameter
                for test_url in test_urls[:2]:  # Only test first 2 for safety
                    try:
                        test_resp = session.get(url, params={'url': test_url}, timeout=3, verify=False)
                        if test_resp.status_code in [200, 500, 502, 503]:
                            endpoint_results['responses'].append({
                                'test_url': test_url,
                                'status': test_resp.status_code,
                                'potential_ssrf': True
                            })
                            results['potential_ssrf'].append({
                                'endpoint': endpoint,
                                'test_url': test_url,
                                'status': test_resp.status_code
                            })
                    except:
                        pass
        except:
            pass
        
        if endpoint_results['exists']:
            results['tested_endpoints'].append(endpoint_results)
    
    return results

def main():
    if len(sys.argv) < 2:
        print("Usage: python3 ssrf_scan.py <BASE_URL>")
        sys.exit(1)
    
    base_url = sys.argv[1]
    if not base_url.startswith('http'):
        base_url = f"http://{base_url}"
    
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    results_dir = f"ssrf_results_{timestamp}"
    ensure_dir(results_dir)
    
    print("=" * 60)
    print("SSRF Scan")
    print("=" * 60)
    print(f"Target: {base_url}\n")
    
    session = requests.Session()
    session.headers.update({
        'User-Agent': 'SSRFScanner/1.0',
        'X-Candidate-Email': os.environ.get('EMAIL', 'test@example.com')
    })
    
    results = {
        'base_url': base_url,
        'timestamp': timestamp,
        'ssrf_tests': test_ssrf_endpoints(base_url, session)
    }
    
    # Save results
    summary_path = os.path.join(results_dir, "ssrf_summary.json")
    with open(summary_path, 'w') as f:
        json.dump(results, f, indent=2)
    
    print(f"[*] Results saved to: {summary_path}")
    
    # Print summary
    potential = len(results['ssrf_tests'].get('potential_ssrf', []))
    if potential > 0:
        print(f"\n[!] Found {potential} potential SSRF vulnerability(ies)")
    else:
        print("\n[✓] No obvious SSRF vulnerabilities detected")

if __name__ == "__main__":
    main()

