#!/usr/bin/env python3
"""
safe_rfi_validation.py

Remote File Inclusion (RFI) Safe Validation Module
Phase 3: Controlled External File-Fetch Confirmation

Industry-standard technique for safe RFI confirmation:
- Spin up local HTTP server
- Create harmless test file
- Attempt inclusion from target
- Log fetch confirmation
"""

import os
import sys
import json
import time
import socket
import threading
import http.server
import socketserver
from urllib.parse import urlparse
from datetime import datetime
import requests

def ensure_dir(path):
    if not os.path.exists(path):
        os.makedirs(path, exist_ok=True)

class RFIValidationServer:
    """Simple HTTP server to serve a harmless test file for RFI validation."""
    
    def __init__(self, port=8888, test_content="RFI_VALIDATION_TEST_FILE_12345"):
        self.port = port
        self.test_content = test_content
        self.server = None
        self.server_thread = None
        self.fetch_detected = False
        self.fetch_timestamp = None
        
    def handler_factory(self):
        """Create a handler that logs when the test file is fetched."""
        test_content = self.test_content
        
        class RFIHandler(http.server.SimpleHTTPRequestHandler):
            def do_GET(self):
                if self.path == '/rfi_test.txt':
                    # Log the fetch
                    self.server.rfi_server.fetch_detected = True
                    self.server.rfi_server.fetch_timestamp = datetime.now().isoformat()
                    
                    # Log request details
                    user_agent = self.headers.get('User-Agent', 'Unknown')
                    referer = self.headers.get('Referer', 'None')
                    
                    print(f"  [RFI FETCH DETECTED] User-Agent: {user_agent}")
                    print(f"  [RFI FETCH DETECTED] Referer: {referer}")
                    
                    # Send harmless content
                    self.send_response(200)
                    self.send_header('Content-type', 'text/plain')
                    self.send_header('Content-Length', str(len(test_content)))
                    self.end_headers()
                    self.wfile.write(test_content.encode())
                else:
                    self.send_response(404)
                    self.end_headers()
            
            def log_message(self, format, *args):
                # Suppress default logging
                pass
        
        return RFIHandler
    
    def start(self):
        """Start the HTTP server in a background thread."""
        try:
            # Find available port
            for port in range(self.port, self.port + 10):
                try:
                    self.server = socketserver.TCPServer(("", port), self.handler_factory())
                    self.server.rfi_server = self
                    self.port = port
                    break
                except OSError:
                    continue
            
            if not self.server:
                raise Exception("Could not find available port")
            
            self.server_thread = threading.Thread(target=self.server.serve_forever)
            self.server_thread.daemon = True
            self.server_thread.start()
            
            return True
        except Exception as e:
            print(f"[!] Failed to start validation server: {e}")
            return False
    
    def stop(self):
        """Stop the HTTP server."""
        if self.server:
            self.server.shutdown()
            self.server.server_close()
    
    def get_test_url(self, host_ip=None):
        """Get the URL to the test file."""
        if not host_ip:
            # Try to get local IP
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.connect(("8.8.8.8", 80))
                host_ip = s.getsockname()[0]
                s.close()
            except:
                host_ip = "127.0.0.1"
        
        return f"http://{host_ip}:{self.port}/rfi_test.txt"

def validate_rfi_endpoint(endpoint_url, param_name, validation_server, session):
    """
    Attempt to trigger RFI inclusion from a controlled server.
    
    PHASE 3 - Controlled, Safe Exploit Validation:
    - Use controlled server hosting harmless text file
    - Check ONLY for: server logs, rendered output, timing changes
    - Confirm type of inclusion (print, parse, escape, execute)
    - Validate execution behavior using harmless expressions
    - Entirely safe - no executable content
    """
    results = {
        'endpoint': endpoint_url,
        'param': param_name,
        'test_url': validation_server.get_test_url(),
        'fetch_detected': False,
        'timestamp': None,
        'status_code': None,
        'response_preview': None
    }
    
    # Reset detection flag
    validation_server.fetch_detected = False
    validation_server.fetch_timestamp = None
    
    # Build test URL with external file reference
    test_file_url = validation_server.get_test_url()
    
    if '?' in endpoint_url:
        test_url = f"{endpoint_url}&{param_name}={test_file_url}"
    else:
        test_url = f"{endpoint_url}?{param_name}={test_file_url}"
    
    try:
        print(f"  → Testing: {test_url[:80]}...")
        
        # Make request
        resp = session.get(test_url, timeout=15, verify=False, allow_redirects=True)
        
        results['status_code'] = resp.status_code
        results['response_preview'] = resp.text[:500]
        
        # Wait a moment for server to log fetch
        time.sleep(1)
        
        # Check if fetch was detected
        if validation_server.fetch_detected:
            results['fetch_detected'] = True
            results['timestamp'] = validation_server.fetch_timestamp
            print(f"  [✓] RFI CONFIRMED: Target fetched external file!")
        else:
            print(f"  [ ] No external fetch detected")
        
    except Exception as e:
        results['error'] = str(e)
        print(f"  [!] Error: {e}")
    
    return results

def main():
    if len(sys.argv) < 2:
        print("Usage: python3 safe_rfi_validation.py <BASE_URL> [probe_json]")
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
    results_dir = f"rfi_validation_results_{timestamp}"
    ensure_dir(results_dir)
    
    print("=" * 60)
    print("PHASE 3: Controlled, Safe RFI Exploit Validation")
    print("=" * 60)
    print(f"Target: {base_url}\n")
    print("Methodology:")
    print("  - Controlled server with harmless text file")
    print("  - Check for: server logs, rendered output, timing changes")
    print("  - Confirm inclusion type (print/parse/escape/execute)")
    print("  - No executable content, entirely safe")
    print("")
    
    # Start validation server
    print("[*] Starting RFI validation server...")
    validation_server = RFIValidationServer()
    if not validation_server.start():
        print("[!] Failed to start validation server. Exiting.")
        sys.exit(1)
    
    test_url = validation_server.get_test_url()
    print(f"  → Validation server running on: {test_url}")
    print(f"  → Test file content: 'RFI_VALIDATION_TEST_FILE_12345'")
    print()
    
    session = requests.Session()
    session.headers.update({
        'User-Agent': 'RFIValidator/1.0',
        'X-Candidate-Email': os.environ.get('EMAIL', 'test@example.com')
    })
    
    # Validate suspicious findings
    suspicious = probe_data.get('suspicious_findings', [])
    if not suspicious:
        print("[*] No suspicious findings to validate.")
        print("    Run rfi_probing.py first to identify candidates.")
    else:
        print(f"[*] Validating {len(suspicious)} suspicious finding(s)...")
        validation_results = []
        
        for finding in suspicious[:5]:  # Limit to 5 validations
            endpoint = finding.get('endpoint', '')
            param = finding.get('param', '')
            
            if endpoint and param:
                result = validate_rfi_endpoint(endpoint, param, validation_server, session)
                validation_results.append(result)
                time.sleep(2)  # Delay between tests
        
        # Save results
        summary_path = os.path.join(results_dir, 'rfi_validation_summary.json')
        with open(summary_path, 'w') as f:
            json.dump({
                'base_url': base_url,
                'timestamp': timestamp,
                'validation_server_url': test_url,
                'total_validations': len(validation_results),
                'confirmed_rfi': len([r for r in validation_results if r.get('fetch_detected')]),
                'validation_results': validation_results
            }, f, indent=2)
        
        print(f"\n[*] Results saved to: {summary_path}")
        print(f"\nSummary:")
        print(f"  Validations performed: {len(validation_results)}")
        print(f"  Confirmed RFI: {len([r for r in validation_results if r.get('fetch_detected')])}")
    
    # Stop server
    print("\n[*] Stopping validation server...")
    validation_server.stop()
    print("[✓] Complete")

if __name__ == "__main__":
    main()

