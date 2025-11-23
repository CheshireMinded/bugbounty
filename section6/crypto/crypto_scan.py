#!/usr/bin/env python3
"""
crypto_scan.py

Cryptographic Failures detection module.
Tests for TLS configuration, cookie security, encryption issues.
"""

import os
import sys
import json
import time
import requests
import ssl
import socket
from urllib.parse import urlparse
from datetime import datetime

def ensure_dir(path):
    if not os.path.exists(path):
        os.makedirs(path, exist_ok=True)

def test_tls_config(url):
    """Test TLS/SSL configuration."""
    parsed = urlparse(url)
    hostname = parsed.hostname
    port = parsed.port or (443 if parsed.scheme == 'https' else 80)
    
    if port == 80:
        return {'status': 'http_only', 'issues': ['Site uses HTTP instead of HTTPS']}
    
    results = {
        'hostname': hostname,
        'port': port,
        'issues': [],
        'warnings': []
    }
    
    try:
        context = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                cipher = ssock.cipher()
                
                results['protocol'] = ssock.version()
                results['cipher'] = cipher[0] if cipher else 'unknown'
                
                # Check for weak protocols
                if ssock.version() in ['TLSv1', 'TLSv1.1']:
                    results['issues'].append(f'Weak TLS version: {ssock.version()}')
                
                # Check certificate
                if cert:
                    # Check expiration
                    import datetime as dt
                    not_after = cert.get('notAfter')
                    if not_after:
                        expire_date = dt.datetime.strptime(not_after, '%b %d %H:%M:%S %Y %Z')
                        days_left = (expire_date - dt.datetime.now()).days
                        if days_left < 30:
                            results['warnings'].append(f'Certificate expires in {days_left} days')
                
    except Exception as e:
        results['issues'].append(f'TLS connection failed: {str(e)}')
    
    return results

def test_cookie_security(base_url, session):
    """Test cookie security attributes."""
    results = {
        'cookies': [],
        'issues': []
    }
    
    try:
        resp = session.get(base_url, timeout=10, verify=False)
        for cookie in session.cookies:
            cookie_info = {
                'name': cookie.name,
                'domain': cookie.domain,
                'secure': cookie.secure,
                'httponly': getattr(cookie, 'has_nonstandard_attr', lambda x: False)('HttpOnly') or False
            }
            results['cookies'].append(cookie_info)
            
            if not cookie.secure and base_url.startswith('https'):
                results['issues'].append(f'Cookie {cookie.name} missing Secure flag')
            if not cookie_info['httponly']:
                results['issues'].append(f'Cookie {cookie.name} missing HttpOnly flag')
    except Exception as e:
        results['issues'].append(f'Error testing cookies: {str(e)}')
    
    return results

def test_encryption_in_transit(base_url, session):
    """Test if sensitive data is encrypted in transit."""
    results = {
        'uses_https': base_url.startswith('https'),
        'issues': []
    }
    
    if not results['uses_https']:
        results['issues'].append('Site does not use HTTPS')
    
    # Check for mixed content
    try:
        resp = session.get(base_url, timeout=10, verify=False)
        if 'http://' in resp.text and base_url.startswith('https'):
            results['issues'].append('Mixed content detected (HTTP resources on HTTPS page)')
    except:
        pass
    
    return results

def main():
    if len(sys.argv) < 2:
        print("Usage: python3 crypto_scan.py <BASE_URL>")
        sys.exit(1)
    
    base_url = sys.argv[1]
    if not base_url.startswith('http'):
        base_url = f"http://{base_url}"
    
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    results_dir = f"crypto_results_{timestamp}"
    ensure_dir(results_dir)
    
    print("=" * 60)
    print("Cryptographic Failures Scan")
    print("=" * 60)
    print(f"Target: {base_url}\n")
    
    session = requests.Session()
    session.headers.update({
        'User-Agent': 'CryptoScanner/1.0',
        'X-Candidate-Email': os.environ.get('EMAIL', 'test@example.com')
    })
    
    all_results = {
        'base_url': base_url,
        'timestamp': timestamp,
        'tls_config': test_tls_config(base_url),
        'cookie_security': test_cookie_security(base_url, session),
        'encryption': test_encryption_in_transit(base_url, session)
    }
    
    # Save results
    summary_path = os.path.join(results_dir, "crypto_summary.json")
    with open(summary_path, 'w') as f:
        json.dump(all_results, f, indent=2)
    
    print(f"[*] Results saved to: {summary_path}")
    
    # Print summary
    total_issues = (len(all_results['tls_config'].get('issues', [])) +
                   len(all_results['cookie_security'].get('issues', [])) +
                   len(all_results['encryption'].get('issues', [])))
    
    if total_issues > 0:
        print(f"\n[!] Found {total_issues} cryptographic issue(s)")
    else:
        print("\n[✓] No cryptographic issues detected")

if __name__ == "__main__":
    main()

