#!/usr/bin/env python3
"""
rfi_probing.py

Remote File Inclusion (RFI) Covert Probing Module
Phase 2: Stealthy Validation (No Attack Traffic)

Based on Bug Bounty Bootcamp principles and professional pentesting methodology:
- Covert, non-intrusive testing
- No malicious payloads
- No attack traffic
- Error signature analysis
- Timing-based detection
- Path disclosure detection
- Safe value testing only

PHASE 2 Methodology:
- Change inputs using only valid, safe values
- Observe how application reacts
- Look for server-side path characteristics
- Error fingerprinting without suspicious payloads
"""

import os
import sys
import json
import time
import requests
from urllib.parse import urlparse, urljoin
from datetime import datetime

def ensure_dir(path):
    if not os.path.exists(path):
        os.makedirs(path, exist_ok=True)

# PHASE 2 - Stealthy Validation: Safe, benign test values
# Methodology: No attack traffic, only valid/safe values to observe behavior
SAFE_PROBE_VALUES = [
    # Step 1: Request existing pages/templates (valid values)
    'help',
    'about',
    'index',
    'home',
    
    # Step 2: Change extensions (safe variation)
    'help.txt',
    'about.html',
    'index.tpl',
    
    # Step 3: Intentionally nonexistent but plausible filenames
    'nonexistent_file_12345.txt',
    'test_template_xyz.tpl',
    'missing_page_abc.html',
    'doesnotexist',
    'profile2',
    
    # Step 4: Different extensions (safe)
    'readme.txt',
    'index.html',
    'template.tpl',
    'config.ini',
    
    # Step 5: Null/empty/whitespace values (safe sanitization bypass tests)
    '',
    'null',
    'undefined',
    '%20',  # URL-encoded space
    '+',    # Plus sign
    
    # Step 6: Path-like but safe (no traversal)
    'subdir/file.txt',
    'templates/default.tpl',
    
    # Step 7: Case variations (safe)
    'HOME',
    'Home',
    'home',
]

# Error signatures that indicate file inclusion behavior
INCLUSION_ERROR_PATTERNS = [
    r'file.*not.*found',
    r'cannot.*open.*file',
    r'failed.*to.*open.*stream',
    r'no.*such.*file',
    r'include.*failed',
    r'require.*failed',
    r'failed.*opening.*required',
    r'failed.*to.*include',
    r'file.*does.*not.*exist',
    r'path.*not.*found',
    r'template.*not.*found',
    r'view.*not.*found',
    r'page.*not.*found',
]

def check_error_signature(response_text, response_status):
    """Check if response indicates file inclusion behavior."""
    text_lower = response_text.lower()
    
    matches = []
    for pattern in INCLUSION_ERROR_PATTERNS:
        if re.search(pattern, text_lower, re.IGNORECASE):
            matches.append(pattern)
    
    # Also check for HTTP 404/500 which might indicate inclusion attempts
    if response_status in [404, 500] and len(text_lower) < 5000:
        # Short error responses are more likely to be inclusion errors
        matches.append(f"HTTP_{response_status}")
    
    return matches

def probe_endpoint(endpoint_url, param_name, session):
    """
    Probe a single endpoint with safe values.
    
    PHASE 2 - Stealthy Validation Methodology:
    - Benign path deviation tests
    - Null/empty/whitespace values
    - Encoding/normalization checks
    - Timing and error fingerprinting
    - No malicious or attack-like content
    """
    results = []
    
    parsed = urlparse(endpoint_url)
    base_url = f"{parsed.scheme}://{parsed.netloc}"
    path = parsed.path
    
    # Use methodology-based probing: start with valid values, then safe variations
    probe_sequence = [
        # Step 1: Valid existing pages
        'help', 'about', 'index',
        # Step 2: Extension changes
        'help.txt', 'about.html',
        # Step 3: Nonexistent plausible files
        'doesnotexist', 'profile2',
        # Step 4: Empty/null values
        '', 'null',
        # Step 5: Case variations
        'HOME', 'home',
    ]
    
    for probe_value in probe_sequence[:8]:  # Limit to 8 probes per endpoint
        try:
            # Build URL with parameter
            if '?' in endpoint_url:
                test_url = f"{endpoint_url}&{param_name}={probe_value}"
            else:
                test_url = f"{endpoint_url}?{param_name}={probe_value}"
            
            # Measure response time (timing-based detection)
            start_time = time.time()
            resp = session.get(test_url, timeout=10, verify=False)
            elapsed = time.time() - start_time
            
            # Analyze response for RFI indicators
            error_signatures = check_error_signature(resp.text, resp.status_code)
            
            # Look for server-side path characteristics (Phase 1 methodology)
            path_disclosure = False
            include_references = False
            filesystem_paths = False
            
            response_lower = resp.text.lower()
            
            # Check for path disclosures
            if any(indicator in response_lower for indicator in ['/var/www/', 'c:\\inetpub\\', '/home/', 'c:\\windows\\']):
                path_disclosure = True
            
            # Check for include/require references
            if any(indicator in response_lower for indicator in ['include', 'require', 'template', 'view']):
                include_references = True
            
            # Check for filesystem paths in errors
            if re.search(r'[a-z]:\\[^\\s]+|/[a-z]+/[^\\s]+', resp.text, re.IGNORECASE):
                filesystem_paths = True
            
            result = {
                'url': test_url,
                'param': param_name,
                'probe_value': probe_value,
                'status_code': resp.status_code,
                'response_time': round(elapsed, 3),
                'response_length': len(resp.text),
                'error_signatures': error_signatures,
                'path_disclosure': path_disclosure,
                'include_references': include_references,
                'filesystem_paths': filesystem_paths,
                'suspicious': len(error_signatures) > 0 or resp.status_code in [404, 500] or path_disclosure or include_references
            }
            
            results.append(result)
            
            # Small delay to avoid rate limiting
            time.sleep(0.5)
            
        except Exception as e:
            result = {
                'url': test_url,
                'param': param_name,
                'probe_value': probe_value,
                'error': str(e),
                'suspicious': False
            }
            results.append(result)
    
    return results

def covert_probe(base_url, discovery_data, session):
    """
    Perform covert probing on discovered endpoints and parameters.
    
    PHASE 2 - Stealthy Validation (No Attack Traffic):
    - Change inputs using only valid, safe values
    - Observe how application reacts
    - Look for server-side path characteristics
    - Error fingerprinting without suspicious payloads
    """
    all_results = []
    
    endpoints = discovery_data.get('endpoints', [])
    parameters = discovery_data.get('parameters', [])
    
    print("[*] PHASE 2: Stealthy RFI Validation")
    print("    Methodology: Safe values only, no attack traffic")
    print("    Observing: File-not-found errors, path disclosures, stack traces")
    print("")
    
    # Probe endpoints with discovered parameters
    for endpoint in endpoints[:10]:  # Limit to first 10 endpoints
        endpoint_url = endpoint.get('url', '')
        if not endpoint_url:
            continue
        
        for param in parameters[:5]:  # Limit to first 5 parameters per endpoint
            param_name = param.get('name', '')
            if not param_name:
                continue
            
            print(f"  → Probing {endpoint_url} with param '{param_name}'")
            results = probe_endpoint(endpoint_url, param_name, session)
            
            for result in results:
                result['endpoint'] = endpoint_url
                all_results.append(result)
    
    # Also probe base URL with discovered parameters
    for param in parameters[:5]:
        param_name = param.get('name', '')
        if not param_name:
            continue
        
        print(f"  → Probing {base_url} with param '{param_name}'")
        results = probe_endpoint(base_url, param_name, session)
        
        for result in results:
            result['endpoint'] = base_url
            all_results.append(result)
    
    return all_results

def main():
    if len(sys.argv) < 2:
        print("Usage: python3 rfi_probing.py <BASE_URL> [discovery_json]")
        sys.exit(1)
    
    base_url = sys.argv[1]
    if not base_url.startswith('http'):
        base_url = f"http://{base_url}"
    
    # Load discovery data if provided
    discovery_data = {'endpoints': [], 'parameters': []}
    if len(sys.argv) >= 3:
        discovery_path = sys.argv[2]
        if os.path.exists(discovery_path):
            with open(discovery_path, 'r') as f:
                data = json.load(f)
                discovery_data = data.get('discovery', discovery_data)
    
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    results_dir = f"rfi_probe_results_{timestamp}"
    ensure_dir(results_dir)
    
    print("=" * 60)
    print("RFI Covert Probing - Phase 2: Safe Behavior Testing")
    print("=" * 60)
    print(f"Target: {base_url}\n")
    
    session = requests.Session()
    session.headers.update({
        'User-Agent': 'RFIProber/1.0',
        'X-Candidate-Email': os.environ.get('EMAIL', 'test@example.com')
    })
    
    # Perform covert probing
    probe_results = covert_probe(base_url, discovery_data, session)
    
    # Analyze results
    suspicious = [r for r in probe_results if r.get('suspicious', False)]
    
    # Save results
    summary_path = os.path.join(results_dir, 'rfi_probe_summary.json')
    with open(summary_path, 'w') as f:
        json.dump({
            'base_url': base_url,
            'timestamp': timestamp,
            'total_probes': len(probe_results),
            'suspicious_responses': len(suspicious),
            'probe_results': probe_results,
            'suspicious_findings': suspicious
        }, f, indent=2)
    
    print(f"\n[*] Results saved to: {summary_path}")
    print(f"\nSummary:")
    print(f"  Total probes: {len(probe_results)}")
    print(f"  Suspicious responses: {len(suspicious)}")
    
    if suspicious:
        print("\n  Suspicious findings:")
        for finding in suspicious[:5]:
            print(f"    - {finding.get('url', 'N/A')}")
            print(f"      Status: {finding.get('status_code')}, Errors: {len(finding.get('error_signatures', []))}")

if __name__ == "__main__":
    import re
    main()

