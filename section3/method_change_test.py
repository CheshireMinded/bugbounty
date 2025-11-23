#!/usr/bin/env python3
"""
method_change_test.py

HTTP Method Change Testing Module
Tip #7: Change request method from POST to GET to improve CVSS score

When you have a form:
- Try changing request method from POST to GET
- Improves CVSS score
- Example: CSRF can be exploited with [img] tag instead of sending link
"""

import os
import sys
import json
import requests
from urllib.parse import urlparse, urljoin, parse_qs
from datetime import datetime
from bs4 import BeautifulSoup

def ensure_dir(path):
    if not os.path.exists(path):
        os.makedirs(path, exist_ok=True)

def find_forms(base_url, session):
    """Find all forms on the page."""
    forms = []
    
    try:
        resp = session.get(base_url, timeout=10, verify=False)
        if resp.status_code == 200:
            soup = BeautifulSoup(resp.text, 'html.parser')
            
            for form in soup.find_all('form'):
                action = form.get('action', '')
                method = form.get('method', 'POST').upper()
                form_id = form.get('id', '')
                form_class = form.get('class', [])
                
                # Extract form fields
                fields = []
                for input_tag in form.find_all(['input', 'textarea', 'select']):
                    field_name = input_tag.get('name', '')
                    field_type = input_tag.get('type', 'text')
                    if field_name:
                        fields.append({
                            'name': field_name,
                            'type': field_type
                        })
                
                if action or fields:
                    full_action = urljoin(base_url, action) if action else base_url
                    forms.append({
                        'action': full_action,
                        'method': method,
                        'fields': fields,
                        'form_id': form_id,
                        'form_class': form_class
                    })
    
    except Exception as e:
        print(f"[!] Error finding forms: {e}")
    
    return forms

def test_method_change(form, session):
    """
    Test if form works with different HTTP methods.
    
    Tip #7 Methodology:
    - Original form uses POST
    - Test if it also works with GET
    - If GET works, CVSS score can be improved
    - CSRF becomes easier to exploit (img tag vs link)
    """
    results = {
        'form_action': form['action'],
        'original_method': form['method'],
        'get_works': False,
        'post_works': False,
        'csrf_improvement': False,
        'test_results': []
    }
    
    # Build test data (safe values)
    test_data = {}
    for field in form['fields']:
        field_name = field['name']
        if field['type'] in ['text', 'email', 'password', 'hidden']:
            test_data[field_name] = 'test_value'
        elif field['type'] == 'checkbox':
            test_data[field_name] = 'on'
        elif field['type'] == 'radio':
            test_data[field_name] = '1'
    
    # Test original method
    try:
        if form['method'] == 'POST':
            resp = session.post(form['action'], data=test_data, timeout=10, verify=False, allow_redirects=False)
            results['post_works'] = resp.status_code in [200, 201, 302, 303, 307, 308]
        else:
            resp = session.get(form['action'], params=test_data, timeout=10, verify=False, allow_redirects=False)
            results['get_works'] = resp.status_code in [200, 201, 302, 303, 307, 308]
    except Exception as e:
        pass
    
    # Test method change (POST → GET or GET → POST)
    if form['method'] == 'POST':
        # Try GET instead
        try:
            resp = session.get(form['action'], params=test_data, timeout=10, verify=False, allow_redirects=False)
            if resp.status_code in [200, 201, 302, 303, 307, 308]:
                results['get_works'] = True
                results['csrf_improvement'] = True
                results['test_results'].append({
                    'method': 'GET',
                    'status': resp.status_code,
                    'works': True,
                    'note': 'POST form also works with GET - CVSS improvement possible'
                })
        except Exception as e:
            results['test_results'].append({
                'method': 'GET',
                'error': str(e)
            })
    else:
        # Try POST instead
        try:
            resp = session.post(form['action'], data=test_data, timeout=10, verify=False, allow_redirects=False)
            if resp.status_code in [200, 201, 302, 303, 307, 308]:
                results['post_works'] = True
        except Exception as e:
            pass
    
    return results

def main():
    if len(sys.argv) < 2:
        print("Usage: python3 method_change_test.py <BASE_URL>")
        sys.exit(1)
    
    base_url = sys.argv[1]
    if not base_url.startswith('http'):
        base_url = f"http://{base_url}"
    
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    results_dir = f"method_change_results_{timestamp}"
    ensure_dir(results_dir)
    
    print("=" * 60)
    print("HTTP Method Change Testing")
    print("=" * 60)
    print(f"Target: {base_url}\n")
    print("Tip #7: Change POST to GET to improve CVSS score")
    print("  - Test if forms work with different HTTP methods")
    print("  - POST → GET makes CSRF easier (img tag vs link)")
    print("  - Improves vulnerability severity score")
    print("")
    
    session = requests.Session()
    session.headers.update({
        'User-Agent': 'MethodChangeTest/1.0',
        'X-Candidate-Email': os.environ.get('EMAIL', 'test@example.com')
    })
    
    # Find forms
    forms = find_forms(base_url, session)
    
    print(f"[*] Found {len(forms)} form(s)")
    print("")
    
    all_results = []
    
    for form in forms:
        print(f"[*] Testing form: {form['action']} (method: {form['method']})")
        result = test_method_change(form, session)
        all_results.append(result)
        
        if result['csrf_improvement']:
            print(f"  [✓] POST form also works with GET - CVSS improvement possible!")
    
    # Save results
    summary_path = os.path.join(results_dir, 'method_change_summary.json')
    with open(summary_path, 'w') as f:
        json.dump({
            'base_url': base_url,
            'timestamp': timestamp,
            'forms_found': len(forms),
            'results': all_results
        }, f, indent=2)
    
    print(f"\n[*] Results saved to: {summary_path}")
    
    improvements = [r for r in all_results if r.get('csrf_improvement')]
    if improvements:
        print(f"\n  [✓] Found {len(improvements)} form(s) with method change improvement potential")

if __name__ == "__main__":
    main()




