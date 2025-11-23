# Manual Pentesting Methodology - Correct Order

## Overview

The testing harness now follows the **correct order for manual pentesting** (no scanners, real-world method):

**Recon → Service Mapping → URL/Param Mapping → Screenshots → Identify RFI Candidates → Manual Probing → Controlled Validation → Exploitation**

## Phase 1: Reconnaissance (MUST RUN FIRST)

This phase is **non-aggressive, high signal, and the most important**. All reconnaissance happens BEFORE any exploitation testing.

### 1.1 Host Alive Check
- `ping` (if allowed)
- `curl -I` (HEAD request)
- `curl -v` (verbose request)
- **Looking for:**
  - Redirects
  - Status codes
  - Server headers
  - WAF/CDN fingerprints (Cloudflare, Akamai)

### 1.2 Port & Service Discovery (Manual, Single-Port)
- **NOT** aggressive port scans (forbidden in hardened environments)
- **Manual, single-port testing:**
  - `curl -I target:80`
  - `curl -I target:443`
  - `curl -I target:8080`
  - `curl -I target:3000`
  - `openssl s_client -connect target:443`
- **Mapping:**
  - Which ports respond
  - TLS configuration
  - Which services host HTTP/HTTPS
  - Framework fingerprints

### 1.3 Manual Tech Fingerprinting
- **Passive techniques (all allowed):**
  - `curl -I` for headers
  - Check HTML comments: `curl -s https://target | grep -i "version"`
  - Check cookies: `curl -I | grep -i set-cookie`
  - Check JS files: `curl -s https://target/app.js`
- **Goal:** Know exactly what tech stack you're dealing with before touching parameters

### 1.4 Page / Parameter Mapping
- Browse the site AS A NORMAL USER
- **Collect:**
  - Every endpoint
  - Every parameter (`?file=`, `?page=`, `?view=`, etc.)
  - Every upload/import feature
  - Every "developer-looking" panel
  - Any 404/500 error pages with valuable details
- **Use:**
  - Browser
  - Burp proxy only in passive mode (no scanning)
  - Manual walking through the app

### 1.5 Screenshot Recon
- Screenshots identify:
  - Error pages
  - Admin panels
  - File management UIs
  - Template editors
  - Directories with interesting names
- Feed discovered URLs + guessed admin paths:
  - `/admin`
  - `/dev`
  - `/templates`
  - `/include`
  - `/views`
  - `/pages`

### 1.6 RFI Candidate Identification
- Look specifically for URLs with:
  - `?file=`
  - `?page=`
  - `?template=`
  - `?view=`
  - `?lang=`
  - `?module=`
  - File extensions in URL (`index.php?page=about`)
- 500 errors that mention:
  - "include"
  - "require"
  - "template not found"
  - filesystem paths

### 1.7 Additional Reconnaissance
- Git repository reconnaissance
- GitLab instance discovery
- Hackathon asset discovery
- Security headers analysis
- Component & dependency analysis

## Phase 2: Manual Probing (Safe Phase)

Only after recon + mapping is complete.

### 2.1 RFI Safe Probing
- Request valid filenames
- Request invalid filenames
- Check extension flexibility
- Check for canonical path behavior
- Check for error leakage
- Test harmless remote includes using your server

### 2.2 Controlled Validation
- Logic evaluation detection
- Template behavior detection
- Inclusion tests with harmless text files
- Minimal interpreter probing

### 2.3 Information Disclosure
- Safe error analysis
- Stack trace identification
- Path disclosure detection

## Phase 3: Vulnerability Testing

Based on findings from Phase 1 & 2.

### 3.1 Injection Testing
- SQL Injection
- Command Injection
- Template Injection
- XSS
- XXE
- CSV Injection
- CRLF Injection

### 3.2 File Inclusion Testing
- Local File Inclusion (LFI)
- Enhanced LFI techniques
- Remote File Inclusion (RFI) - controlled

### 3.3 Access Control Testing
- IDOR
- Privilege escalation
- Unauthenticated access

### 3.4 Advanced Testing
- Advanced XSS bypasses
- Advanced SSRF
- Advanced RCE (conceptual)
- Rails SQLi
- MS Access SQLi
- MySQL filter bypass

### 3.5 OWASP Top 10 Testing
- Cryptographic failures
- Authentication failures
- SSRF
- Data integrity failures
- Logging failures

## Phase 4: Report Generation

- Update LaTeX report from all findings
- Compile PDF report
- Generate automatic conclusion

## Why This Order Matters

This order is exactly what real pentesters do when:
- Scanners are forbidden
- WAFs are present
- SOC is monitoring traffic
- Audit logs are reviewed
- You're in a sensitive/production engagement

## Compliance

**100% Manual Testing:**
- No automated scanners
- No fuzzing tools
- Individual, controlled requests
- Handcrafted payloads
- Professional methodology

## Execution

Run the complete workflow:

```bash
./run_tests_and_update.sh
```

The script automatically follows this order:
1. **Phase 1: Reconnaissance** (runs first)
2. **Phase 2: Manual Probing** (safe validation)
3. **Phase 3: Vulnerability Testing** (based on recon)
4. **Phase 4: Report Generation** (automatic)

## Files

- `section2/recon_phase1.sh` - Phase 1 reconnaissance module
- `run_tests_and_update.sh` - Main script (follows correct order)
- `TESTING_METHODOLOGY.md` - This document

