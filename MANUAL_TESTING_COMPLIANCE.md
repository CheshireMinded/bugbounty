# Manual Testing Compliance Guide

## Core Principle

**ALL testing must be 100% manual - NO automated scanners, NO fuzzing tools, NO vulnerability scanners.**

## What is Manual Testing?

**ALLOWED:**
- `curl` commands with handcrafted payloads
- Manual browser inspection
- Single, controlled HTTP requests
- Manual analysis of responses
- Shell scripts that execute individual `curl` commands
- Python scripts that make individual HTTP requests (not scanners)

**FORBIDDEN:**
- Burp Suite Active Scanner
- Nikto
- SQLMap
- WPScan
- Acunetix
- Nmap vulnerability scripts
- FFUF / WFuzz (fuzzing)
- Nuclei
- Any tool that automatically discovers or exploits vulnerabilities

## Module Compliance Status

### Fully Compliant (Using curl/manual requests)
- `section3/safe_fileincl_tests.sh` - Uses curl
- `section3/safe_cmdi_tests.sh` - Uses curl
- `section3/safe_infodisclosure.sh` - Uses curl
- `section3/safe_injection_tests.sh` - Uses curl
- `section3/safe_acctest.sh` - Uses curl
- `section3/safe_xss_tests.sh` - Uses curl
- `section3/safe_redirect_tests.sh` - Uses curl
- `section3/safe_rfi_tests.sh` - Uses curl

### Python Modules (Need Manual Verification)
All Python modules use `requests` library which makes individual HTTP requests - this is acceptable as manual testing. However, shell script versions are being created for explicit compliance.

**Python modules using requests (manual HTTP requests - OK):**
- `section3/advanced_xss/advanced_xss_bypass.py`
- `section3/advanced_ssrf/advanced_ssrf_test.py`
- `section3/crlf_injection/crlf_injection_test.py`
- `section3/csv_injection/csv_injection_test.py`
- `section3/xxe/xxe_test.py`
- `section3/enhanced_lfi/enhanced_lfi_test.py`
- `section3/rce_advanced/rce_advanced_test.py`
- `section3/template_injection/template_injection_advanced.py`
- `section3/xslt_injection/xslt_injection_test.py`
- `section3/sqli_advanced/sqli_advanced_test.py`
- `section3/msaccess_sqli/msaccess_sqli_test.py`
- `section3/mysql_filter_bypass/mysql_filter_bypass_test.py`
- `section3/rails_sqli/rails_sqli_test.py`

### Documentation Only (Not Test Scripts)
- `section6/recon_automation/recon_tools_automation.md` - Reference documentation only
- `section6/recon_tools/recon_documentation.md` - Reference documentation only

## Creating Manual Shell Script Versions

All Python modules will have corresponding shell script versions that use `curl` for explicit manual testing compliance.

## Verification Checklist

Before running any test, verify:
- [ ] No automated vulnerability scanners
- [ ] No fuzzing tools
- [ ] No brute-forcing tools
- [ ] Only individual, controlled requests
- [ ] All payloads are handcrafted and safe
- [ ] Responses are manually analyzed
- [ ] No high-volume requests

## Example: Manual vs Automated

### AUTOMATED (FORBIDDEN):
```bash
sqlmap -u "http://target.com/page?id=1" --dbs
nikto -h http://target.com
nmap --script vuln target.com
```

### MANUAL (ALLOWED):
```bash
curl -k "http://target.com/page?id=1' OR 1=1--"
curl -k "http://target.com/page?id=1' AND 1=0--"
# Manually analyze responses
```

## Reporting

When documenting findings, always state:
- "Manual testing using curl"
- "No automated scanners were used"
- "Individual, controlled requests were made"
- "Responses were manually analyzed"



