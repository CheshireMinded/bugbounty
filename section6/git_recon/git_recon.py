#!/usr/bin/env python3
"""
git_recon.py

Git Repository Reconnaissance Module
Tip #1: Use GIT as a recon tool

Find target's Git repositories, clone them, and check logs for:
- Team information
- Developer assignments
- Project structure
- Historical commits
- Sensitive information in commit history
"""

import os
import sys
import json
import subprocess
import requests
from urllib.parse import urlparse, urljoin
from datetime import datetime
import re

def ensure_dir(path):
    if not os.path.exists(path):
        os.makedirs(path, exist_ok=True)

def find_git_repos(base_url):
    """Discover Git repositories on the target."""
    repos = []
    
    # Common Git repository paths
    git_paths = [
        '/.git',
        '/.git/config',
        '/.git/HEAD',
        '/git',
        '/.git/',
        '/repository.git',
        '/repo.git',
        '/source.git',
        '/code.git',
    ]
    
    session = requests.Session()
    session.headers.update({
        'User-Agent': 'GitRecon/1.0',
        'X-Candidate-Email': os.environ.get('EMAIL', 'test@example.com')
    })
    
    print("[*] Scanning for exposed Git repositories...")
    
    for path in git_paths:
        test_url = urljoin(base_url, path)
        try:
            resp = session.get(test_url, timeout=5, verify=False, allow_redirects=False)
            if resp.status_code == 200:
                # Check if it looks like a Git repository
                if '.git' in resp.text or 'refs/heads' in resp.text or '[core]' in resp.text:
                    repos.append({
                        'url': test_url,
                        'path': path,
                        'status': resp.status_code,
                        'type': 'exposed_git'
                    })
                    print(f"  [✓] Found exposed Git: {test_url}")
        except:
            pass
    
    # Also check for common Git hosting patterns
    git_hosting_patterns = [
        '/.git/config',
        '/.git/HEAD',
        '/.git/logs/HEAD',
    ]
    
    for pattern in git_hosting_patterns:
        test_url = urljoin(base_url, pattern)
        try:
            resp = session.get(test_url, timeout=5, verify=False)
            if resp.status_code == 200:
                repos.append({
                    'url': test_url,
                    'path': pattern,
                    'status': resp.status_code,
                    'type': 'git_file'
                })
        except:
            pass
    
    return repos

def clone_and_analyze_git(repo_url, output_dir):
    """Clone a Git repository and analyze it."""
    results = {
        'repo_url': repo_url,
        'clone_success': False,
        'commits': [],
        'developers': {},
        'sensitive_info': [],
        'error': None
    }
    
    repo_name = os.path.basename(repo_url.rstrip('/')).replace('.git', '')
    clone_dir = os.path.join(output_dir, repo_name)
    
    try:
        # Check if git is available
        subprocess.run(['git', '--version'], check=True, capture_output=True)
        
        # Clone repository
        print(f"  → Cloning {repo_url}...")
        result = subprocess.run(
            ['git', 'clone', '--depth', '50', repo_url, clone_dir],
            capture_output=True,
            text=True,
            timeout=60
        )
        
        if result.returncode == 0:
            results['clone_success'] = True
            
            # Analyze Git log
            log_result = subprocess.run(
                ['git', 'log', '--pretty=format:%H|%an|%ae|%ad|%s', '--date=iso'],
                cwd=clone_dir,
                capture_output=True,
                text=True,
                timeout=30
            )
            
            if log_result.returncode == 0:
                developers = {}
                for line in log_result.stdout.split('\n'):
                    if '|' in line:
                        parts = line.split('|')
                        if len(parts) >= 3:
                            author_email = parts[2] if len(parts) > 2 else ''
                            author_name = parts[1] if len(parts) > 1 else ''
                            
                            if author_email:
                                if author_email not in developers:
                                    developers[author_email] = {
                                        'name': author_name,
                                        'commits': 0,
                                        'projects': set()
                                    }
                                developers[author_email]['commits'] += 1
                                developers[author_email]['projects'].add(repo_name)
                
                results['developers'] = {
                    email: {
                        'name': info['name'],
                        'commits': info['commits'],
                        'projects': list(info['projects'])
                    }
                    for email, info in developers.items()
                }
                
                results['commits'] = log_result.stdout.split('\n')[:20]  # First 20 commits
            
            # Search for sensitive information in commit history
            sensitive_patterns = [
                (r'password\s*[:=]\s*["\']([^"\']+)["\']', 'password'),
                (r'api[_-]?key\s*[:=]\s*["\']([^"\']+)["\']', 'api_key'),
                (r'secret\s*[:=]\s*["\']([^"\']+)["\']', 'secret'),
                (r'aws[_-]?access[_-]?key', 'aws_key'),
                (r'private[_-]?key', 'private_key'),
            ]
            
            # Check recent commits for sensitive data
            for pattern, label in sensitive_patterns:
                grep_result = subprocess.run(
                    ['git', 'log', '-p', '--all', '-S', pattern.split('(')[0], '--', '.'],
                    cwd=clone_dir,
                    capture_output=True,
                    text=True,
                    timeout=30
                )
                
                if grep_result.returncode == 0 and grep_result.stdout:
                    matches = re.findall(pattern, grep_result.stdout, re.IGNORECASE)
                    if matches:
                        results['sensitive_info'].append({
                            'type': label,
                            'matches': len(matches),
                            'pattern': pattern
                        })
        
    except subprocess.TimeoutExpired:
        results['error'] = 'Clone timeout'
    except subprocess.CalledProcessError as e:
        results['error'] = f'Git command failed: {e}'
    except FileNotFoundError:
        results['error'] = 'Git not installed'
    except Exception as e:
        results['error'] = str(e)
    
    return results

def main():
    if len(sys.argv) < 2:
        print("Usage: python3 git_recon.py <BASE_URL>")
        sys.exit(1)
    
    base_url = sys.argv[1]
    if not base_url.startswith('http'):
        base_url = f"http://{base_url}"
    
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    results_dir = f"git_recon_results_{timestamp}"
    ensure_dir(results_dir)
    
    print("=" * 60)
    print("Git Repository Reconnaissance")
    print("=" * 60)
    print(f"Target: {base_url}\n")
    print("Tip #1: Use GIT as a recon tool")
    print("  - Find Git repositories")
    print("  - Clone and analyze")
    print("  - Extract team/developer information")
    print("  - Check commit history for sensitive data")
    print("")
    
    # Find Git repositories
    repos = find_git_repos(base_url)
    
    all_results = []
    
    if repos:
        print(f"[*] Found {len(repos)} potential Git repository(ies)")
        print("")
        
        for repo in repos[:3]:  # Limit to 3 repos
            repo_url = repo['url']
            if repo['type'] == 'exposed_git':
                # Try to construct clone URL
                if repo_url.endswith('/.git'):
                    clone_url = repo_url
                elif repo_url.endswith('/.git/'):
                    clone_url = repo_url.rstrip('/')
                else:
                    clone_url = repo_url + '.git'
                
                analysis = clone_and_analyze_git(clone_url, results_dir)
                analysis['discovery'] = repo
                all_results.append(analysis)
    else:
        print("[*] No exposed Git repositories found")
    
    # Save results
    summary_path = os.path.join(results_dir, 'git_recon_summary.json')
    with open(summary_path, 'w') as f:
        json.dump({
            'base_url': base_url,
            'timestamp': timestamp,
            'repos_found': len(repos),
            'repos_analyzed': len(all_results),
            'repositories': repos,
            'analysis_results': all_results
        }, f, indent=2)
    
    print(f"\n[*] Results saved to: {summary_path}")
    
    if all_results:
        print("\nSummary:")
        for result in all_results:
            if result.get('clone_success'):
                devs = result.get('developers', {})
                print(f"  Repository: {result['repo_url']}")
                print(f"    Developers found: {len(devs)}")
                if devs:
                    for email, info in list(devs.items())[:3]:
                        print(f"      - {info['name']} ({email}): {info['commits']} commits")
                if result.get('sensitive_info'):
                    print(f"    Sensitive info patterns: {len(result['sensitive_info'])}")

if __name__ == "__main__":
    main()



