#!/usr/bin/env python3
"""
security_headers_scan.py

Security Misconfiguration detection module.
Tests for missing security headers, CORS misconfiguration, etc.
"""

import os
import sys
import json
import requests
from datetime import datetime

def ensure_dir(path):
    if not os.path.exists(path):
        os.makedirs(path, exist_ok=True)

def scan_security_headers(base_url, session):
    """Scan for security headers."""
    required_headers = {
        'X-Content-Type-Options': 'nosniff',
        'X-Frame-Options': ['DENY', 'SAMEORIGIN'],
        'X-XSS-Protection': '1',
        'Strict-Transport-Security': None,  # Any value is good
        'Content-Security-Policy': None,
        'Referrer-Policy': None,
        'Permissions-Policy': None
    }
    
    results = {
        'headers_present': {},
        'headers_missing': [],
        'headers_weak': [],
        'cors_config': {}
    }
    
    try:
        resp = session.get(base_url, timeout=10, verify=False)
        headers = resp.headers
        
        # Check required headers
        for header, expected_value in required_headers.items():
            if header in headers:
                value = headers[header]
                results['headers_present'][header] = value
                
                if expected_value:
                    if isinstance(expected_value, list):
                        if value not in expected_value:
                            results['headers_weak'].append(f"{header}: {value} (expected one of {expected_value})")
                    elif value != expected_value:
                        results['headers_weak'].append(f"{header}: {value} (expected {expected_value})")
            else:
                results['headers_missing'].append(header)
        
        # Check CORS
        if 'Access-Control-Allow-Origin' in headers:
            cors_origin = headers['Access-Control-Allow-Origin']
            results['cors_config']['allow_origin'] = cors_origin
            
            if cors_origin == '*':
                results['headers_weak'].append("CORS: Access-Control-Allow-Origin is '*' (allows any origin)")
            
            if 'Access-Control-Allow-Credentials' in headers and cors_origin == '*':
                results['headers_weak'].append("CORS: Credentials allowed with wildcard origin (security risk)")
        
    except Exception as e:
        results['error'] = str(e)
    
    return results

def main():
    if len(sys.argv) < 2:
        print("Usage: python3 security_headers_scan.py <BASE_URL>")
        sys.exit(1)
    
    base_url = sys.argv[1]
    if not base_url.startswith('http'):
        base_url = f"http://{base_url}"
    
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    results_dir = f"security_config_results_{timestamp}"
    ensure_dir(results_dir)
    
    print("=" * 60)
    print("Security Misconfiguration Scan")
    print("=" * 60)
    print(f"Target: {base_url}\n")
    
    session = requests.Session()
    session.headers.update({
        'User-Agent': 'SecurityHeadersScanner/1.0',
        'X-Candidate-Email': os.environ.get('EMAIL', 'test@example.com')
    })
    
    results = {
        'base_url': base_url,
        'timestamp': timestamp,
        'security_headers': scan_security_headers(base_url, session)
    }
    
    # Save results
    summary_path = os.path.join(results_dir, "security_config_summary.json")
    with open(summary_path, 'w') as f:
        json.dump(results, f, indent=2)
    
    print(f"[*] Results saved to: {summary_path}")
    
    # Print summary
    missing = len(results['security_headers'].get('headers_missing', []))
    weak = len(results['security_headers'].get('headers_weak', []))
    
    if missing > 0 or weak > 0:
        print(f"\n[!] Found {missing} missing header(s) and {weak} weak configuration(s)")
    else:
        print("\n[✓] Security headers properly configured")

if __name__ == "__main__":
    main()

