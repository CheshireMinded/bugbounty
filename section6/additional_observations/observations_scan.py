#!/usr/bin/env python3
"""
Additional Observations Scanner
Tests for minor misconfigurations, missing headers, deprecated libraries, etc.
These do not rise to the level of formal vulnerabilities.
"""

import os
import sys
import json
import re
import requests
from urllib.parse import urljoin, urlparse
from datetime import datetime
from bs4 import BeautifulSoup

# Disable SSL warnings
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

def ensure_dir(path):
    """Ensure directory exists."""
    if not os.path.exists(path):
        os.makedirs(path, exist_ok=True)

def get_base_url():
    """Get BASE_URL from environment."""
    return os.environ.get("BASE_URL", "")

def get_email():
    """Get EMAIL from environment."""
    return os.environ.get("EMAIL", "test@example.com")

def test_minor_misconfigurations(base_url, email):
    """Test for minor misconfigurations."""
    observations = []
    
    headers = {
        'X-Candidate-Email': email,
        'User-Agent': 'ManualSecurityTest/1.0'
    }
    
    try:
        # Test 1: Check for duplicate headers
        resp = requests.head(base_url, headers=headers, verify=False, timeout=10, allow_redirects=True)
        
        # Check for duplicate headers
        header_counts = {}
        for key, value in resp.headers.items():
            key_lower = key.lower()
            if key_lower in header_counts:
                observations.append({
                    'type': 'duplicate_header',
                    'header': key,
                    'description': f'Duplicate header detected: {key}'
                })
            header_counts[key_lower] = header_counts.get(key_lower, 0) + 1
        
        # Test 2: Check for 200 on non-existent pages
        test_paths = ['/nonexistent12345', '/invalid-page-xyz', '/test-404-check']
        for path in test_paths:
            test_url = urljoin(base_url, path)
            resp = requests.head(test_url, headers=headers, verify=False, timeout=10, allow_redirects=False)
            if resp.status_code == 200:
                observations.append({
                    'type': '200_on_nonexistent',
                    'path': path,
                    'description': f'Server returns 200 OK for non-existent path: {path}'
                })
        
        # Test 3: Check cache behavior on sensitive pages
        sensitive_paths = ['/login', '/logout', '/profile', '/admin']
        cache_behaviors = {}
        for path in sensitive_paths:
            test_url = urljoin(base_url, path)
            try:
                resp = requests.head(test_url, headers=headers, verify=False, timeout=10, allow_redirects=False)
                cache_control = resp.headers.get('Cache-Control', 'not-set')
                cache_behaviors[path] = cache_control
            except:
                pass
        
        # Check for inconsistencies
        if len(set(cache_behaviors.values())) > 1:
            observations.append({
                'type': 'inconsistent_caching',
                'behaviors': cache_behaviors,
                'description': 'Inconsistent cache control headers across sensitive pages'
            })
        
    except Exception as e:
        print(f"  [!] Error testing misconfigurations: {e}")
    
    return observations

def test_missing_security_headers(base_url, email):
    """Test for missing recommended security headers."""
    observations = []
    
    headers = {
        'X-Candidate-Email': email,
        'User-Agent': 'ManualSecurityTest/1.0'
    }
    
    required_headers = {
        'Strict-Transport-Security': 'HSTS protection',
        'Content-Security-Policy': 'XSS protection',
        'X-Frame-Options': 'Clickjacking protection',
        'Referrer-Policy': 'Referrer leakage prevention',
        'Permissions-Policy': 'Browser API restrictions'
    }
    
    test_paths = ['/', '/login', '/profile']
    missing_headers = set(required_headers.keys())
    
    try:
        for path in test_paths:
            test_url = urljoin(base_url, path)
            resp = requests.head(test_url, headers=headers, verify=False, timeout=10, allow_redirects=True)
            
            # Check which headers are present
            present_headers = set(resp.headers.keys())
            for header in required_headers.keys():
                if header in present_headers:
                    missing_headers.discard(header)
        
        if missing_headers:
            observations.append({
                'type': 'missing_security_headers',
                'missing': list(missing_headers),
                'descriptions': {h: required_headers[h] for h in missing_headers},
                'description': f'Missing recommended security headers: {", ".join(missing_headers)}'
            })
    except Exception as e:
        print(f"  [!] Error testing security headers: {e}")
    
    return observations

def test_deprecated_libraries(base_url, email):
    """Test for deprecated client-side libraries."""
    observations = []
    
    headers = {
        'X-Candidate-Email': email,
        'User-Agent': 'ManualSecurityTest/1.0'
    }
    
    try:
        resp = requests.get(base_url, headers=headers, verify=False, timeout=10, allow_redirects=True)
        content = resp.text
        
        # Parse HTML
        soup = BeautifulSoup(content, 'html.parser')
        
        # Check for jQuery
        jquery_patterns = [
            (r'jquery[.-]?(\d+)\.(\d+)\.(\d+)', 'jQuery'),
            (r'jquery/(\d+)\.(\d+)\.(\d+)', 'jQuery'),
        ]
        
        for pattern, lib_name in jquery_patterns:
            matches = re.finditer(pattern, content, re.IGNORECASE)
            for match in matches:
                major, minor, patch = int(match.group(1)), int(match.group(2)), int(match.group(3))
                version = f"{major}.{minor}.{patch}"
                
                # jQuery 3.5+ is current, 2.x and 3.0-3.4 are deprecated
                if major < 3 or (major == 3 and minor < 5):
                    observations.append({
                        'type': 'deprecated_library',
                        'library': lib_name,
                        'version': version,
                        'description': f'{lib_name} {version} is deprecated (current: 3.5+)'
                    })
        
        # Check for AngularJS (deprecated)
        if re.search(r'angular\.js|angularjs|angular-1\.', content, re.IGNORECASE):
            observations.append({
                'type': 'deprecated_library',
                'library': 'AngularJS',
                'version': '1.x',
                'description': 'AngularJS 1.x is deprecated (use Angular 2+)'
            })
        
        # Check for Bootstrap v3
        bootstrap_match = re.search(r'bootstrap[.-]?(\d+)\.(\d+)', content, re.IGNORECASE)
        if bootstrap_match:
            major = int(bootstrap_match.group(1))
            if major < 4:
                version = bootstrap_match.group(0)
                observations.append({
                    'type': 'deprecated_library',
                    'library': 'Bootstrap',
                    'version': version,
                    'description': f'Bootstrap {version} is outdated (current: 5.x)'
                })
        
        # Check script tags for CDN links
        for script in soup.find_all('script', src=True):
            src = script.get('src', '')
            if 'cdn' in src.lower() or 'cdnjs' in src.lower() or 'unpkg' in src.lower():
                # Extract library name and version if possible
                lib_match = re.search(r'/([^/]+)/(\d+\.\d+\.\d+)/', src)
                if lib_match:
                    lib_name = lib_match.group(1)
                    version = lib_match.group(2)
                    # Check if it's a known deprecated version
                    if 'jquery' in lib_name.lower() and version.startswith('2.'):
                        observations.append({
                            'type': 'deprecated_library',
                            'library': 'jQuery',
                            'version': version,
                            'source': src,
                            'description': f'jQuery {version} loaded from CDN is deprecated'
                        })
    
    except Exception as e:
        print(f"  [!] Error testing deprecated libraries: {e}")
    
    return observations

def test_verbose_errors(base_url, email):
    """Test for verbose error messages."""
    observations = []
    
    headers = {
        'X-Candidate-Email': email,
        'User-Agent': 'ManualSecurityTest/1.0'
    }
    
    # Safe test inputs (non-malicious)
    safe_tests = [
        ('/nonexistent', 'GET', None),
        ('/profile', 'GET', {'id': 'abc'}),
        ('/search', 'GET', {'q': '999999'}),
        ('/file', 'GET', {'path': 'doesnotexist'}),
    ]
    
    verbose_indicators = [
        'stack trace', 'stacktrace', 'traceback',
        'express', 'django', 'spring boot', 'rails',
        'at ', 'line ', 'file:', 'path:',
        'error:', 'exception:', 'failed'
    ]
    
    try:
        for path, method, params in safe_tests:
            test_url = urljoin(base_url, path)
            
            if method == 'GET':
                resp = requests.get(test_url, headers=headers, params=params, verify=False, timeout=10, allow_redirects=False)
            else:
                resp = requests.post(test_url, headers=headers, data=params, verify=False, timeout=10, allow_redirects=False)
            
            # Check for verbose error indicators
            content_lower = resp.text.lower()
            found_indicators = [ind for ind in verbose_indicators if ind in content_lower]
            
            if found_indicators and resp.status_code >= 400:
                # Check if it's actually verbose (not just a simple error page)
                if len(resp.text) > 500:  # Verbose errors are usually longer
                    observations.append({
                        'type': 'verbose_error',
                        'path': path,
                        'status': resp.status_code,
                        'indicators': found_indicators[:3],
                        'description': f'Verbose error messages detected on {path} (status {resp.status_code})'
                    })
    
    except Exception as e:
        print(f"  [!] Error testing verbose errors: {e}")
    
    return observations

def test_inconsistent_input_handling(base_url, email):
    """Test for inconsistent input handling across endpoints."""
    observations = []
    
    headers = {
        'X-Candidate-Email': email,
        'User-Agent': 'ManualSecurityTest/1.0'
    }
    
    # Safe test inputs
    test_inputs = ['abc', '123', '%', '%20', '%2e%2e', '"', "'"]
    
    endpoints_to_test = [
        ('/search', 'q'),
        ('/profile', 'id'),
        ('/api/products', 'q'),
    ]
    
    behaviors = {}
    
    try:
        for endpoint, param in endpoints_to_test:
            test_url = urljoin(base_url, endpoint)
            endpoint_behaviors = []
            
            for test_input in test_inputs[:3]:  # Test first 3 to avoid too many requests
                try:
                    resp = requests.get(test_url, headers=headers, params={param: test_input}, 
                                      verify=False, timeout=10, allow_redirects=False)
                    
                    # Analyze behavior
                    behavior = {
                        'status': resp.status_code,
                        'content_type': resp.headers.get('Content-Type', ''),
                        'input_reflected': test_input in resp.text,
                        'encoded': test_input != resp.text if test_input in resp.text else None
                    }
                    endpoint_behaviors.append(behavior)
                except:
                    pass
            
            if endpoint_behaviors:
                behaviors[endpoint] = endpoint_behaviors
        
        # Check for inconsistencies
        if len(behaviors) > 1:
            # Compare behaviors across endpoints
            status_codes = [b[0]['status'] for b in behaviors.values() if b]
            content_types = [b[0]['content_type'] for b in behaviors.values() if b]
            
            if len(set(status_codes)) > 1 or len(set(content_types)) > 1:
                observations.append({
                    'type': 'inconsistent_input_handling',
                    'behaviors': behaviors,
                    'description': 'Input handling behavior varies across endpoints'
                })
    
    except Exception as e:
        print(f"  [!] Error testing input handling: {e}")
    
    return observations

def main():
    """Main function."""
    base_url = get_base_url()
    email = get_email()
    
    if not base_url:
        print("Error: BASE_URL not set in environment")
        return 1
    
    print("=" * 60)
    print("Additional Observations Scanner")
    print("=" * 60)
    print(f"Target: {base_url}")
    print(f"Email:  {email}")
    print()
    
    all_observations = {
        'base_url': base_url,
        'timestamp': datetime.now().strftime('%Y%m%d_%H%M%S'),
        'minor_misconfigurations': [],
        'missing_security_headers': [],
        'deprecated_libraries': [],
        'verbose_errors': [],
        'inconsistent_input_handling': []
    }
    
    # Run all tests
    print("Testing for minor misconfigurations...")
    all_observations['minor_misconfigurations'] = test_minor_misconfigurations(base_url, email)
    print(f"  Found {len(all_observations['minor_misconfigurations'])} observation(s)")
    
    print("Testing for missing security headers...")
    all_observations['missing_security_headers'] = test_missing_security_headers(base_url, email)
    print(f"  Found {len(all_observations['missing_security_headers'])} observation(s)")
    
    print("Testing for deprecated libraries...")
    all_observations['deprecated_libraries'] = test_deprecated_libraries(base_url, email)
    print(f"  Found {len(all_observations['deprecated_libraries'])} observation(s)")
    
    print("Testing for verbose error messages...")
    all_observations['verbose_errors'] = test_verbose_errors(base_url, email)
    print(f"  Found {len(all_observations['verbose_errors'])} observation(s)")
    
    print("Testing for inconsistent input handling...")
    all_observations['inconsistent_input_handling'] = test_inconsistent_input_handling(base_url, email)
    print(f"  Found {len(all_observations['inconsistent_input_handling'])} observation(s)")
    
    # Save results
    results_dir = f"observations_results_{all_observations['timestamp']}"
    ensure_dir(results_dir)
    
    summary_path = os.path.join(results_dir, "observations_summary.json")
    with open(summary_path, 'w') as f:
        json.dump(all_observations, f, indent=2)
    
    total = sum(len(v) for v in all_observations.values() if isinstance(v, list))
    print()
    print(f"✓ Total observations: {total}")
    print(f"✓ Results saved to: {summary_path}")
    
    return 0

if __name__ == "__main__":
    sys.exit(main())


