#!/usr/bin/env python3
"""
gitlab_discovery.py

GitLab Instance Discovery Module
Tip #2: Look for GitLab instances and misconfigured /explore endpoints

When you find GitLab login panel:
- Navigate to /explore
- Misconfigured instances don't require authentication
- Use search function to find passwords, keys, etc.
"""

import os
import sys
import json
import requests
from urllib.parse import urlparse, urljoin
from datetime import datetime
import re

def ensure_dir(path):
    if not os.path.exists(path):
        os.makedirs(path, exist_ok=True)

def discover_gitlab_instances(base_url):
    """Discover GitLab instances on target domain."""
    instances = []
    
    # Common GitLab paths
    gitlab_paths = [
        '/',
        '/users/sign_in',
        '/explore',
        '/public',
        '/help',
    ]
    
    # GitLab indicators
    gitlab_indicators = [
        'GitLab',
        'gitlab',
        'Sign in to continue',
        'Explore projects',
        'gitlab-logo',
    ]
    
    session = requests.Session()
    session.headers.update({
        'User-Agent': 'GitLabDiscovery/1.0',
        'X-Candidate-Email': os.environ.get('EMAIL', 'test@example.com')
    })
    
    print("[*] Scanning for GitLab instances...")
    
    for path in gitlab_paths:
        test_url = urljoin(base_url, path)
        try:
            resp = session.get(test_url, timeout=10, verify=False, allow_redirects=True)
            
            # Check for GitLab indicators
            if any(indicator in resp.text for indicator in gitlab_indicators):
                instances.append({
                    'url': test_url,
                    'path': path,
                    'status': resp.status_code,
                    'is_gitlab': True,
                    'title': extract_title(resp.text)
                })
                print(f"  [✓] Potential GitLab instance: {test_url}")
        except Exception as e:
            pass
    
    return instances

def test_explore_endpoint(gitlab_url):
    """Test /explore endpoint for unauthenticated access."""
    explore_url = urljoin(gitlab_url.rstrip('/'), '/explore')
    
    session = requests.Session()
    session.headers.update({
        'User-Agent': 'GitLabDiscovery/1.0',
        'X-Candidate-Email': os.environ.get('EMAIL', 'test@example.com')
    })
    
    result = {
        'explore_url': explore_url,
        'accessible': False,
        'requires_auth': True,
        'projects_visible': False,
        'projects_count': 0,
        'error': None
    }
    
    try:
        resp = session.get(explore_url, timeout=10, verify=False, allow_redirects=True)
        
        if resp.status_code == 200:
            # Check if we're redirected to login
            if 'sign_in' in resp.url.lower() or 'login' in resp.url.lower():
                result['requires_auth'] = True
            else:
                result['accessible'] = True
                result['requires_auth'] = False
                
                # Check for project listings
                if 'project' in resp.text.lower() or 'repository' in resp.text.lower():
                    result['projects_visible'] = True
                    
                    # Try to count projects (rough estimate)
                    project_matches = re.findall(r'project[^>]*>', resp.text, re.IGNORECASE)
                    result['projects_count'] = len(project_matches)
                    
                    print(f"  [✓] /explore accessible without authentication!")
                    print(f"      Projects visible: {result['projects_visible']}")
        
    except Exception as e:
        result['error'] = str(e)
    
    return result

def search_gitlab_for_secrets(gitlab_url, search_terms=None):
    """Search GitLab for sensitive information (if accessible)."""
    if search_terms is None:
        search_terms = ['password', 'api_key', 'secret', 'token', 'credential']
    
    results = {
        'searches_performed': [],
        'potential_findings': []
    }
    
    # Note: This would require authenticated access or misconfigured search
    # For safety, we only document the capability, not perform actual searches
    
    return results

def extract_title(html_content):
    """Extract page title from HTML."""
    title_match = re.search(r'<title[^>]*>([^<]+)</title>', html_content, re.IGNORECASE)
    if title_match:
        return title_match.group(1).strip()
    return None

def main():
    if len(sys.argv) < 2:
        print("Usage: python3 gitlab_discovery.py <BASE_URL>")
        sys.exit(1)
    
    base_url = sys.argv[1]
    if not base_url.startswith('http'):
        base_url = f"http://{base_url}"
    
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    results_dir = f"gitlab_discovery_results_{timestamp}"
    ensure_dir(results_dir)
    
    print("=" * 60)
    print("GitLab Instance Discovery")
    print("=" * 60)
    print(f"Target: {base_url}\n")
    print("Tip #2: Look for GitLab instances and /explore misconfigurations")
    print("  - Find GitLab login panels")
    print("  - Test /explore endpoint for unauthenticated access")
    print("  - Search for passwords, keys, etc. if accessible")
    print("")
    
    # Discover GitLab instances
    instances = discover_gitlab_instances(base_url)
    
    all_results = []
    
    if instances:
        print(f"[*] Found {len(instances)} potential GitLab instance(s)")
        print("")
        
        for instance in instances:
            gitlab_base = instance['url'].split('/explore')[0].split('/users')[0].rstrip('/')
            
            # Test /explore endpoint
            print(f"[*] Testing /explore on {gitlab_base}...")
            explore_result = test_explore_endpoint(gitlab_base)
            
            result = {
                'instance': instance,
                'explore_test': explore_result
            }
            
            all_results.append(result)
    else:
        print("[*] No GitLab instances found")
    
    # Save results
    summary_path = os.path.join(results_dir, 'gitlab_discovery_summary.json')
    with open(summary_path, 'w') as f:
        json.dump({
            'base_url': base_url,
            'timestamp': timestamp,
            'instances_found': len(instances),
            'results': all_results
        }, f, indent=2)
    
    print(f"\n[*] Results saved to: {summary_path}")
    
    if all_results:
        print("\nSummary:")
        for result in all_results:
            explore = result.get('explore_test', {})
            if explore.get('accessible') and not explore.get('requires_auth'):
                print(f"  [CRITICAL] Misconfigured GitLab /explore endpoint found!")
                print(f"    URL: {explore['explore_url']}")
                print(f"    Projects visible: {explore['projects_visible']}")
                print(f"    Projects count: {explore['projects_count']}")

if __name__ == "__main__":
    main()



