#!/usr/bin/env python3
"""
hackathon_assets.py

Hackathon Asset Discovery Module
Tip #5: Look for hackathon-related assets

Companies sometimes run hackathons and provide:
- Special API endpoints
- Temporary credentials
- Git instances set up for hackathons
- Full of information for finding more issues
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

def discover_hackathon_assets(base_url):
    """Discover hackathon-related assets and endpoints."""
    assets = {
        'hackathon_pages': [],
        'api_endpoints': [],
        'git_repos': [],
        'documentation': [],
        'credentials': []
    }
    
    # Hackathon-related keywords
    hackathon_keywords = [
        'hackathon',
        'hack',
        'devpost',
        'mlh',
        'api-docs',
        'developer',
        'sandbox',
        'staging',
        'test-api',
    ]
    
    # Common hackathon paths
    hackathon_paths = [
        '/hackathon',
        '/hack',
        '/api-docs',
        '/developer',
        '/dev',
        '/sandbox',
        '/staging',
        '/test',
        '/hackathon-api',
        '/api/v1/hackathon',
    ]
    
    session = requests.Session()
    session.headers.update({
        'User-Agent': 'HackathonAssetDiscovery/1.0',
        'X-Candidate-Email': os.environ.get('EMAIL', 'test@example.com')
    })
    
    print("[*] Scanning for hackathon-related assets...")
    
    # Test common paths
    for path in hackathon_paths:
        test_url = urljoin(base_url, path)
        try:
            resp = session.get(test_url, timeout=10, verify=False, allow_redirects=True)
            
            if resp.status_code == 200:
                content_lower = resp.text.lower()
                
                # Check for hackathon indicators
                if any(keyword in content_lower for keyword in hackathon_keywords):
                    asset_type = 'unknown'
                    if 'api' in path.lower() or 'api' in content_lower:
                        asset_type = 'api_endpoint'
                    elif 'hackathon' in content_lower or 'hack' in content_lower:
                        asset_type = 'hackathon_page'
                    elif 'git' in content_lower or 'repository' in content_lower:
                        asset_type = 'git_repo'
                    elif 'doc' in content_lower or 'documentation' in content_lower:
                        asset_type = 'documentation'
                    
                    assets[asset_type if asset_type != 'unknown' else 'hackathon_pages'].append({
                        'url': test_url,
                        'path': path,
                        'status': resp.status_code,
                        'type': asset_type,
                        'keywords_found': [k for k in hackathon_keywords if k in content_lower]
                    })
                    print(f"  [✓] Found {asset_type}: {test_url}")
        
        except Exception as e:
            pass
    
    # Look for API documentation
    api_doc_paths = [
        '/api-docs',
        '/swagger',
        '/openapi',
        '/api/documentation',
        '/developer/docs',
    ]
    
    for path in api_doc_paths:
        test_url = urljoin(base_url, path)
        try:
            resp = session.get(test_url, timeout=10, verify=False)
            if resp.status_code == 200:
                if 'api' in resp.text.lower() or 'endpoint' in resp.text.lower():
                    assets['api_endpoints'].append({
                        'url': test_url,
                        'path': path,
                        'status': resp.status_code,
                        'type': 'api_documentation'
                    })
        except:
            pass
    
    # Search for credentials in discovered pages
    credential_patterns = [
        (r'api[_-]?key["\']?\s*[:=]\s*["\']([^"\']+)["\']', 'api_key'),
        (r'password["\']?\s*[:=]\s*["\']([^"\']+)["\']', 'password'),
        (r'token["\']?\s*[:=]\s*["\']([^"\']+)["\']', 'token'),
        (r'secret["\']?\s*[:=]\s*["\']([^"\']+)["\']', 'secret'),
    ]
    
    for asset_list in [assets['hackathon_pages'], assets['documentation']]:
        for asset in asset_list:
            try:
                resp = session.get(asset['url'], timeout=10, verify=False)
                for pattern, cred_type in credential_patterns:
                    matches = re.findall(pattern, resp.text, re.IGNORECASE)
                    if matches:
                        assets['credentials'].append({
                            'source_url': asset['url'],
                            'type': cred_type,
                            'matches_found': len(matches),
                            'pattern': pattern
                        })
            except:
                pass
    
    return assets

def main():
    if len(sys.argv) < 2:
        print("Usage: python3 hackathon_assets.py <BASE_URL>")
        sys.exit(1)
    
    base_url = sys.argv[1]
    if not base_url.startswith('http'):
        base_url = f"http://{base_url}"
    
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    results_dir = f"hackathon_assets_results_{timestamp}"
    ensure_dir(results_dir)
    
    print("=" * 60)
    print("Hackathon Asset Discovery")
    print("=" * 60)
    print(f"Target: {base_url}\n")
    print("Tip #5: Look for hackathon-related assets")
    print("  - Special API endpoints")
    print("  - Temporary credentials")
    print("  - Git instances for hackathons")
    print("  - Documentation with sensitive info")
    print("")
    
    # Discover hackathon assets
    assets = discover_hackathon_assets(base_url)
    
    # Save results
    summary_path = os.path.join(results_dir, 'hackathon_assets_summary.json')
    with open(summary_path, 'w') as f:
        json.dump({
            'base_url': base_url,
            'timestamp': timestamp,
            'assets': assets,
            'summary': {
                'hackathon_pages': len(assets['hackathon_pages']),
                'api_endpoints': len(assets['api_endpoints']),
                'git_repos': len(assets['git_repos']),
                'documentation': len(assets['documentation']),
                'credentials_found': len(assets['credentials'])
            }
        }, f, indent=2)
    
    print(f"[*] Results saved to: {summary_path}")
    print(f"\nSummary:")
    print(f"  Hackathon pages: {len(assets['hackathon_pages'])}")
    print(f"  API endpoints: {len(assets['api_endpoints'])}")
    print(f"  Git repositories: {len(assets['git_repos'])}")
    print(f"  Documentation: {len(assets['documentation'])}")
    print(f"  Potential credentials: {len(assets['credentials'])}")
    
    if assets['credentials']:
        print("\n  [⚠] Potential credentials found in hackathon assets!")
        for cred in assets['credentials'][:5]:
            print(f"    - {cred['type']} in {cred['source_url']}")

if __name__ == "__main__":
    main()




