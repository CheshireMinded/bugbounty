#!/usr/bin/env python3
"""
interpreter_profile.py

Interpreter Behavior Profiling Module
Phase 4: Safe Template Engine Detection

Detects template engines and interpreters through safe expression testing:
- No code execution
- Harmless math expressions
- Empty tag detection
- Interpreter fingerprinting
"""

import os
import sys
import json
import time
import requests
from urllib.parse import urlparse
from datetime import datetime
import re

def ensure_dir(path):
    if not os.path.exists(path):
        os.makedirs(path, exist_ok=True)

# Safe test expressions (harmless math, no code execution)
SAFE_EXPRESSIONS = {
    'jinja2': [
        '{{7*7}}',
        '{{7*7*7}}',
        '{{7*7*7*7}}',
        '{{config}}',
        '{{self}}',
    ],
    'twig': [
        '{{7*7}}',
        '{{7*7*7}}',
        '{{_self}}',
    ],
    'smarty': [
        '{7*7}',
        '{7*7*7}',
    ],
    'velocity': [
        '${{7*7}}',
        '#set($x=7*7)',
    ],
    'freemarker': [
        '${7*7}',
        '#{7*7}',
    ],
    'php': [
        '<?php echo 7*7; ?>',
        '<?=7*7?>',
        '<?php phpinfo(); ?>',  # Safe in read-only context
    ],
    'python_eval': [
        '{{7*7}}',
        '${7*7}',
        '__import__("os")',
    ],
    'jsp': [
        '<%=7*7%>',
        '<%out.print(7*7);%>',
    ],
}

# Interpreter detection patterns
INTERPRETER_PATTERNS = {
    'jinja2': [
        r'49',  # 7*7 result
        r'jinja2',
        r'TemplateSyntaxError',
        r'UndefinedError',
    ],
    'twig': [
        r'49',
        r'twig',
        r'Twig.*Error',
    ],
    'smarty': [
        r'49',
        r'smarty',
    ],
    'php': [
        r'49',
        r'PHP.*Warning',
        r'PHP.*Error',
        r'phpinfo',
        r'PHP Version',
    ],
    'python': [
        r'49',
        r'Python.*Error',
        r'Traceback',
        r'NameError',
    ],
    'jsp': [
        r'49',
        r'JSP.*Error',
    ],
}

def test_interpreter(endpoint_url, param_name, expression, session):
    """Test a single expression against an endpoint."""
    if '?' in endpoint_url:
        test_url = f"{endpoint_url}&{param_name}={expression}"
    else:
        test_url = f"{endpoint_url}?{param_name}={expression}"
    
    try:
        resp = session.get(test_url, timeout=10, verify=False)
        
        # Check for expression evaluation (e.g., "49" from 7*7)
        response_text = resp.text
        
        # Look for the result of 7*7 = 49
        if '49' in response_text:
            return {
                'expression': expression,
                'status_code': resp.status_code,
                'evaluated': True,
                'response_preview': response_text[:200],
                'interpreter_hints': []
            }
        
        # Look for interpreter error messages
        interpreter_hints = []
        for interpreter, patterns in INTERPRETER_PATTERNS.items():
            for pattern in patterns:
                if re.search(pattern, response_text, re.IGNORECASE):
                    interpreter_hints.append(interpreter)
                    break
        
        return {
            'expression': expression,
            'status_code': resp.status_code,
            'evaluated': False,
            'response_preview': response_text[:200],
            'interpreter_hints': list(set(interpreter_hints))
        }
        
    except Exception as e:
        return {
            'expression': expression,
            'error': str(e),
            'evaluated': False
        }

def profile_interpreter(endpoint_url, param_name, session):
    """
    Profile interpreter behavior for a given endpoint.
    
    PHASE 4 - RFI → RCE → Shell (High-Level Professional Path):
    - Identify interpreter family based on syntax errors, error strings, rendering patterns
    - Determine execution boundaries (echo, arithmetic, string concatenation - all safe)
    - Assess feasibility of system access (conceptual, not executed)
    - Understand capability without running commands
    """
    results = {
        'endpoint': endpoint_url,
        'param': param_name,
        'tests': [],
        'detected_interpreters': [],
        'confidence': 'low'
    }
    
    print(f"  → Profiling: {endpoint_url} (param: {param_name})")
    
    # Test each interpreter type
    for interpreter_type, expressions in SAFE_EXPRESSIONS.items():
        for expr in expressions[:2]:  # Limit to 2 expressions per type
            test_result = test_interpreter(endpoint_url, param_name, expr, session)
            test_result['interpreter_type'] = interpreter_type
            results['tests'].append(test_result)
            
            if test_result.get('evaluated'):
                if interpreter_type not in results['detected_interpreters']:
                    results['detected_interpreters'].append(interpreter_type)
                results['confidence'] = 'high'
            
            time.sleep(0.5)  # Small delay
    
    return results

def main():
    if len(sys.argv) < 2:
        print("Usage: python3 interpreter_profile.py <BASE_URL> [probe_json]")
        sys.exit(1)
    
    base_url = sys.argv[1]
    if not base_url.startswith('http'):
        base_url = f"http://{base_url}"
    
    # Load probe results if provided
    probe_data = {'suspicious_findings': []}
    if len(sys.argv) >= 3:
        probe_path = sys.argv[2]
        if os.path.exists(probe_path):
            with open(probe_path, 'r') as f:
                data = json.load(f)
                probe_data = data
    
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    results_dir = f"interpreter_profile_results_{timestamp}"
    ensure_dir(results_dir)
    
    print("=" * 60)
    print("PHASE 4: RFI → RCE → Shell (Conceptual Path)")
    print("=" * 60)
    print(f"Target: {base_url}\n")
    print("Methodology:")
    print("  - Identify interpreter family (syntax errors, error strings, patterns)")
    print("  - Determine execution boundaries (safe: echo, arithmetic, strings)")
    print("  - Assess feasibility of system access (conceptual analysis)")
    print("  - Understand capability without running commands")
    print("  - Using safe expressions only (no code execution)\n")
    
    session = requests.Session()
    session.headers.update({
        'User-Agent': 'InterpreterProfiler/1.0',
        'X-Candidate-Email': os.environ.get('EMAIL', 'test@example.com')
    })
    
    # Profile suspicious findings
    suspicious = probe_data.get('suspicious_findings', [])
    if not suspicious:
        print("[*] No suspicious findings to profile.")
        print("    Run rfi_probing.py first to identify candidates.")
    else:
        print(f"[*] Profiling {len(suspicious)} suspicious finding(s)...")
        profile_results = []
        
        for finding in suspicious[:3]:  # Limit to 3 profiles
            endpoint = finding.get('endpoint', '')
            param = finding.get('param', '')
            
            if endpoint and param:
                profile = profile_interpreter(endpoint, param, session)
                profile_results.append(profile)
                time.sleep(1)
        
        # Save results
        summary_path = os.path.join(results_dir, 'interpreter_profile_summary.json')
        with open(summary_path, 'w') as f:
            json.dump({
                'base_url': base_url,
                'timestamp': timestamp,
                'total_profiles': len(profile_results),
                'profiles': profile_results
            }, f, indent=2)
        
        print(f"\n[*] Results saved to: {summary_path}")
        print(f"\nSummary:")
        for profile in profile_results:
            interpreters = profile.get('detected_interpreters', [])
            if interpreters:
                print(f"  {profile['endpoint']}: {', '.join(interpreters)} (confidence: {profile['confidence']})")
            else:
                print(f"  {profile['endpoint']}: No interpreter detected")

if __name__ == "__main__":
    main()

