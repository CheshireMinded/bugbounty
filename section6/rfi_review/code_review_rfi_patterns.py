#!/usr/bin/env python3
"""
code_review_rfi_patterns.py

RFI-Specific Code Review Pattern Detection
Static analysis for dangerous file inclusion patterns

Based on Bug Bounty Bootcamp Chapter 22 principles:
- Manual code review
- Pattern-based detection
- Language-specific analysis
"""

import os
import sys
import json
import re
from datetime import datetime
from pathlib import Path

def ensure_dir(path):
    if not os.path.exists(path):
        os.makedirs(path, exist_ok=True)

# Dangerous patterns by language
DANGEROUS_PATTERNS = {
    'php': [
        (r'include\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)', 'include($_GET[]) - Direct user input in include'),
        (r'require\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)', 'require($_GET[]) - Direct user input in require'),
        (r'include_once\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)', 'include_once($_GET[]) - Direct user input'),
        (r'require_once\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)', 'require_once($_GET[]) - Direct user input'),
        (r'eval\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)', 'eval($_GET[]) - Code execution risk'),
        (r'file_get_contents\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)', 'file_get_contents($_GET[]) - File access risk'),
    ],
    'python': [
        (r'open\s*\(\s*[^)]*input\s*\(', 'open(user_input) - Direct file access'),
        (r'__import__\s*\(\s*[^)]*input\s*\(', '__import__(user_input) - Dynamic import risk'),
        (r'eval\s*\(\s*[^)]*input\s*\(', 'eval(user_input) - Code execution risk'),
        (r'exec\s*\(\s*[^)]*input\s*\(', 'exec(user_input) - Code execution risk'),
        (r'compile\s*\(\s*[^)]*input\s*\(', 'compile(user_input) - Code execution risk'),
    ],
    'javascript': [
        (r'require\s*\(\s*[^)]*req\.(?:query|params|body)', 'require(user_input) - Module loading risk'),
        (r'import\s*\([^)]*req\.(?:query|params|body)', 'import(user_input) - Dynamic import risk'),
        (r'eval\s*\(\s*[^)]*req\.(?:query|params|body)', 'eval(user_input) - Code execution risk'),
        (r'child_process\.exec\s*\(\s*[^)]*req\.', 'child_process.exec(user_input) - Command execution risk'),
        (r'fs\.readFile\s*\(\s*[^)]*req\.(?:query|params|body)', 'fs.readFile(user_input) - File access risk'),
    ],
    'java': [
        (r'Runtime\.getRuntime\(\)\.exec\s*\(\s*[^)]*request\.getParameter', 'Runtime.exec(user_input) - Command execution'),
        (r'new\s+FileInputStream\s*\(\s*[^)]*request\.getParameter', 'FileInputStream(user_input) - File access risk'),
        (r'Class\.forName\s*\(\s*[^)]*request\.getParameter', 'Class.forName(user_input) - Dynamic class loading'),
    ],
}

# Missing protection patterns
MISSING_PROTECTION_PATTERNS = [
    (r'include.*\$_GET.*(?!realpath)', 'Missing realpath() canonicalization'),
    (r'include.*\$_GET.*(?!basename)', 'Missing basename() path validation'),
    (r'include.*\$_GET.*(?!whitelist)', 'Missing whitelist validation'),
    (r'include.*\$_GET.*(?!\.\.)', 'No path traversal protection visible'),
]

def detect_language(file_path):
    """Detect programming language from file extension."""
    ext = Path(file_path).suffix.lower()
    lang_map = {
        '.php': 'php',
        '.py': 'python',
        '.js': 'javascript',
        '.jsx': 'javascript',
        '.java': 'java',
        '.jsp': 'java',
    }
    return lang_map.get(ext, 'unknown')

def scan_file(file_path):
    """
    Scan a single file for RFI patterns.
    
    PHASE 5 - Manual Source Code Review (No Tools):
    - Direct use of user input in file paths
    - Dangerous functions (file open/read/include, template renderers, eval-like)
    - Missing validation (filename, extension, canonical path, base directory, whitelists)
    - Framework misconfigurations (PHP allow_url_fopen, Jinja2 sandbox, etc.)
    """
    findings = []
    
    try:
        with open(file_path, 'r', errors='ignore') as f:
            content = f.read()
            lines = content.split('\n')
        
        language = detect_language(file_path)
        
        # Check language-specific patterns
        if language in DANGEROUS_PATTERNS:
            for pattern, description in DANGEROUS_PATTERNS[language]:
                matches = re.finditer(pattern, content, re.IGNORECASE | re.MULTILINE)
                for match in matches:
                    line_num = content[:match.start()].count('\n') + 1
                    line_content = lines[line_num - 1].strip() if line_num <= len(lines) else ''
                    
                    findings.append({
                        'file': file_path,
                        'line': line_num,
                        'pattern': pattern,
                        'description': description,
                        'severity': 'high',
                        'language': language,
                        'line_content': line_content[:100]
                    })
        
        # Check for missing protections
        for pattern, description in MISSING_PROTECTION_PATTERNS:
            if re.search(pattern, content, re.IGNORECASE):
                findings.append({
                    'file': file_path,
                    'pattern': pattern,
                    'description': description,
                    'severity': 'medium',
                    'language': language,
                    'type': 'missing_protection'
                })
    
    except Exception as e:
        print(f"[!] Error scanning {file_path}: {e}")
    
    return findings

def scan_directory(directory, extensions=None):
    """Recursively scan directory for code files."""
    if extensions is None:
        extensions = ['.php', '.py', '.js', '.java', '.jsp']
    
    findings = []
    scanned_files = []
    
    for root, dirs, files in os.walk(directory):
        # Skip common directories
        dirs[:] = [d for d in dirs if d not in ['.git', 'node_modules', 'venv', '__pycache__']]
        
        for file in files:
            if any(file.endswith(ext) for ext in extensions):
                file_path = os.path.join(root, file)
                scanned_files.append(file_path)
                
                file_findings = scan_file(file_path)
                findings.extend(file_findings)
    
    return findings, scanned_files

def main():
    if len(sys.argv) < 2:
        print("Usage: python3 code_review_rfi_patterns.py <SOURCE_DIRECTORY>")
        sys.exit(1)
    
    source_dir = sys.argv[1]
    if not os.path.isdir(source_dir):
        print(f"[!] Error: {source_dir} is not a directory")
        sys.exit(1)
    
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    results_dir = f"rfi_code_review_results_{timestamp}"
    ensure_dir(results_dir)
    
    print("=" * 60)
    print("PHASE 5: Manual Source Code Review (No Tools)")
    print("=" * 60)
    print(f"Scanning: {source_dir}\n")
    print("Methodology:")
    print("  - Direct use of user input in file paths")
    print("  - Dangerous functions (include, require, eval, dynamic imports)")
    print("  - Missing validation (filename, extension, canonical path, whitelists)")
    print("  - Framework misconfigurations")
    print("")
    
    # Scan directory
    findings, scanned_files = scan_directory(source_dir)
    
    # Group by severity
    high_severity = [f for f in findings if f.get('severity') == 'high']
    medium_severity = [f for f in findings if f.get('severity') == 'medium']
    
    # Save results
    summary_path = os.path.join(results_dir, 'rfi_code_review_summary.json')
    with open(summary_path, 'w') as f:
        json.dump({
            'source_directory': source_dir,
            'timestamp': timestamp,
            'files_scanned': len(scanned_files),
            'total_findings': len(findings),
            'high_severity': len(high_severity),
            'medium_severity': len(medium_severity),
            'findings': findings,
            'scanned_files': scanned_files
        }, f, indent=2)
    
    print(f"[*] Results saved to: {summary_path}")
    print(f"\nSummary:")
    print(f"  Files scanned: {len(scanned_files)}")
    print(f"  Total findings: {len(findings)}")
    print(f"    High severity: {len(high_severity)}")
    print(f"    Medium severity: {len(medium_severity)}")
    
    if high_severity:
        print(f"\n  High severity findings:")
        for finding in high_severity[:5]:
            print(f"    - {finding['file']}:{finding.get('line', '?')} - {finding['description']}")

if __name__ == "__main__":
    main()

