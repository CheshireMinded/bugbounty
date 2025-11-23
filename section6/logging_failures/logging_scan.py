#!/usr/bin/env python3
"""
logging_scan.py

Security Logging & Monitoring Failures detection module.
Tests for logging and monitoring capabilities.
"""

import os
import sys
import json
import requests
from datetime import datetime

def ensure_dir(path):
    if not os.path.exists(path):
        os.makedirs(path, exist_ok=True)

def test_logging_response(base_url, session):
    """Test if application logs security events."""
    results = {
        'test_events': [],
        'issues': []
    }
    
    # Simulate various security events
    test_events = [
        {'name': 'failed_login', 'method': 'POST', 'path': '/login', 'data': {'username': 'test', 'password': 'wrong'}},
        {'name': 'sql_injection_attempt', 'method': 'GET', 'path': '/search', 'params': {'q': "' OR '1'='1"}},
        {'name': 'xss_attempt', 'method': 'GET', 'path': '/search', 'params': {'q': '<script>alert(1)</script>'}},
        {'name': 'path_traversal', 'method': 'GET', 'path': '/file', 'params': {'path': '../../../etc/passwd'}}
    ]
    
    for event in test_events:
        try:
            if event['method'] == 'GET':
                resp = session.get(
                    f"{base_url}{event['path']}",
                    params=event.get('params', {}),
                    timeout=5,
                    verify=False
                )
            else:
                resp = session.post(
                    f"{base_url}{event['path']}",
                    data=event.get('data', {}),
                    timeout=5,
                    verify=False
                )
            
            results['test_events'].append({
                'event': event['name'],
                'status': resp.status_code,
                'response_time': resp.elapsed.total_seconds()
            })
            
            # Check if there's any indication of logging
            # (This is a simplified check - real monitoring would check logs)
            if resp.status_code == 200 and 'error' not in resp.text.lower():
                results['issues'].append(f"Event {event['name']} returned 200 - may not be logged")
        except:
            pass
    
    return results

def check_error_disclosure(base_url, session):
    """Check if errors disclose sensitive information."""
    results = {
        'error_responses': [],
        'issues': []
    }
    
    # Try to trigger errors
    test_paths = ['/nonexistent', '/api/invalid', '/admin']
    
    for path in test_paths:
        try:
            resp = session.get(f"{base_url}{path}", timeout=5, verify=False)
            if resp.status_code >= 400:
                error_info = {
                    'path': path,
                    'status': resp.status_code,
                    'discloses_stack_trace': 'traceback' in resp.text.lower() or 'stack trace' in resp.text.lower(),
                    'discloses_paths': '/home/' in resp.text or '/var/' in resp.text or 'C:\\' in resp.text
                }
                results['error_responses'].append(error_info)
                
                if error_info['discloses_stack_trace']:
                    results['issues'].append(f"Error on {path} discloses stack trace")
                if error_info['discloses_paths']:
                    results['issues'].append(f"Error on {path} discloses file paths")
        except:
            pass
    
    return results

def main():
    if len(sys.argv) < 2:
        print("Usage: python3 logging_scan.py <BASE_URL>")
        sys.exit(1)
    
    base_url = sys.argv[1]
    if not base_url.startswith('http'):
        base_url = f"http://{base_url}"
    
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    results_dir = f"logging_failures_results_{timestamp}"
    ensure_dir(results_dir)
    
    print("=" * 60)
    print("Logging & Monitoring Failures Scan")
    print("=" * 60)
    print(f"Target: {base_url}\n")
    
    session = requests.Session()
    session.headers.update({
        'User-Agent': 'LoggingScanner/1.0',
        'X-Candidate-Email': os.environ.get('EMAIL', 'test@example.com')
    })
    
    results = {
        'base_url': base_url,
        'timestamp': timestamp,
        'logging_tests': test_logging_response(base_url, session),
        'error_disclosure': check_error_disclosure(base_url, session)
    }
    
    # Save results
    summary_path = os.path.join(results_dir, "logging_failures_summary.json")
    with open(summary_path, 'w') as f:
        json.dump(results, f, indent=2)
    
    print(f"[*] Results saved to: {summary_path}")
    
    # Print summary
    total_issues = (len(results['logging_tests'].get('issues', [])) +
                   len(results['error_disclosure'].get('issues', [])))
    
    if total_issues > 0:
        print(f"\n[!] Found {total_issues} logging/monitoring issue(s)")
    else:
        print("\n[✓] No logging/monitoring issues detected")

if __name__ == "__main__":
    main()

