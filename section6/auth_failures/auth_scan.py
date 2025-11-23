#!/usr/bin/env python3
"""
auth_scan.py

Identification & Authentication Failures detection module.
Tests for weak authentication, session management issues, etc.
"""

import os
import sys
import json
import requests
from datetime import datetime

def ensure_dir(path):
    if not os.path.exists(path):
        os.makedirs(path, exist_ok=True)

def test_login_endpoints(base_url, session):
    """Test login endpoints for common issues."""
    login_paths = ['/login', '/signin', '/auth/login', '/api/login']
    results = {
        'login_endpoints': [],
        'issues': []
    }
    
    for path in login_paths:
        try:
            url = f"{base_url}{path}"
            resp = session.get(url, timeout=5, verify=False)
            if resp.status_code == 200:
                results['login_endpoints'].append({
                    'path': path,
                    'status': resp.status_code,
                    'has_csrf_token': 'csrf' in resp.text.lower() or 'token' in resp.text.lower(),
                    'uses_https': url.startswith('https')
                })
                
                if not url.startswith('https'):
                    results['issues'].append(f"Login endpoint {path} not using HTTPS")
                if 'csrf' not in resp.text.lower() and 'token' not in resp.text.lower():
                    results['issues'].append(f"Login endpoint {path} may lack CSRF protection")
        except:
            pass
    
    return results

def test_session_management(base_url, session):
    """Test session cookie attributes."""
    results = {
        'session_cookies': [],
        'issues': []
    }
    
    try:
        # Try to trigger a session
        resp = session.get(base_url, timeout=10, verify=False)
        for cookie in session.cookies:
            if 'session' in cookie.name.lower() or 'sid' in cookie.name.lower():
                cookie_info = {
                    'name': cookie.name,
                    'secure': cookie.secure,
                    'httponly': getattr(cookie, 'has_nonstandard_attr', lambda x: False)('HttpOnly') or False,
                    'samesite': getattr(cookie, 'has_nonstandard_attr', lambda x: None)('SameSite')
                }
                results['session_cookies'].append(cookie_info)
                
                if not cookie.secure:
                    results['issues'].append(f"Session cookie {cookie.name} missing Secure flag")
                if not cookie_info['httponly']:
                    results['issues'].append(f"Session cookie {cookie.name} missing HttpOnly flag")
    except Exception as e:
        results['error'] = str(e)
    
    return results

def main():
    if len(sys.argv) < 2:
        print("Usage: python3 auth_scan.py <BASE_URL>")
        sys.exit(1)
    
    base_url = sys.argv[1]
    if not base_url.startswith('http'):
        base_url = f"http://{base_url}"
    
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    results_dir = f"auth_failures_results_{timestamp}"
    ensure_dir(results_dir)
    
    print("=" * 60)
    print("Authentication Failures Scan")
    print("=" * 60)
    print(f"Target: {base_url}\n")
    
    session = requests.Session()
    session.headers.update({
        'User-Agent': 'AuthScanner/1.0',
        'X-Candidate-Email': os.environ.get('EMAIL', 'test@example.com')
    })
    
    results = {
        'base_url': base_url,
        'timestamp': timestamp,
        'login_endpoints': test_login_endpoints(base_url, session),
        'session_management': test_session_management(base_url, session)
    }
    
    # Save results
    summary_path = os.path.join(results_dir, "auth_failures_summary.json")
    with open(summary_path, 'w') as f:
        json.dump(results, f, indent=2)
    
    print(f"[*] Results saved to: {summary_path}")
    
    # Print summary
    total_issues = (len(results['login_endpoints'].get('issues', [])) +
                   len(results['session_management'].get('issues', [])))
    
    if total_issues > 0:
        print(f"\n[!] Found {total_issues} authentication issue(s)")
    else:
        print("\n[✓] No authentication issues detected")

if __name__ == "__main__":
    main()

