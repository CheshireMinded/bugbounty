# How to Run the Bug Bounty Testing Harness

## Prerequisites

1. **Python 3** (with venv)
2. **LaTeX** (for PDF generation)
3. **Chromium browser** (for screenshots)
4. **curl** (for manual testing)

### Install Dependencies

```bash
# Install system dependencies
sudo apt update
sudo apt install -y python3 python3-venv chromium-browser texlive-latex-base texlive-latex-extra

# Create and activate virtual environment
python3 -m venv venv
source venv/bin/activate

# Install Python dependencies
pip install requests beautifulsoup4 pillow numpy scipy
```

## Configuration

### 1. Create `.env` File

Create a `.env` file in the project root:

```bash
EMAIL=your-email@example.com
BASE_URL=http://target.com:3000
```

**Important:**
- `BASE_URL` should NOT have a trailing slash
- Use `http://` or `https://` as appropriate
- Remove any `#/` fragments from the URL

### 2. Verify Configuration

```bash
# Check .env file
cat .env

# Should show:
# EMAIL=your-email@example.com
# BASE_URL=http://target.com:3000
```

## Running the Program

### Complete Workflow (Recommended)

Run all tests, update report, and compile PDF in one command:

```bash
./run_tests_and_update.sh
```

This will:
1. Load configuration from `.env`
2. Run all test modules
3. Parse test results
4. Update LaTeX report with findings
5. Capture screenshots automatically
6. Compile PDF report

### Step-by-Step Workflow

If you prefer to run steps individually:

#### Step 1: Run Tests Only

```bash
# Run all tests (without updating report)
./run_tests_and_update.sh
# Stop after tests complete (before report update)
```

#### Step 2: Update Report from Results

```bash
# Update LaTeX report from existing test results
python3 update_latex_from_tests.py
```

#### Step 3: Compile PDF

```bash
# Compile LaTeX to PDF
./compile_report_auto.sh
```

## Test Modules

The harness includes the following test modules:

### Core Tests (section3/)
- **File Inclusion** - `safe_fileincl_tests.sh`
- **Command Injection** - `safe_cmdi_tests.sh`
- **Information Disclosure** - `safe_infodisclosure.sh`
- **SQL Injection & SSTI** - `safe_injection_tests.sh`
- **Access Control / IDOR** - `safe_acctest.sh`
- **XSS** - `safe_xss_tests.sh`
- **Open Redirect** - `safe_redirect_tests.sh`
- **RFI** - `safe_rfi_tests.sh`

### Advanced Tests (section3/)
- **Advanced XSS Bypass** - `advanced_xss/manual_xss_bypass.sh`
- **Advanced SSRF** - `advanced_ssrf/manual_ssrf_test.sh`
- **CRLF Injection** - `crlf_injection/manual_crlf_test.sh`
- **CSV Injection** - `csv_injection/csv_injection_test.py`
- **XXE** - `xxe/xxe_test.py`
- **Enhanced LFI** - `enhanced_lfi/enhanced_lfi_test.py`
- **Advanced RCE** - `rce_advanced/rce_advanced_test.py`
- **Template Injection** - `template_injection/template_injection_advanced.py`
- **XSLT Injection** - `xslt_injection/xslt_injection_test.py`
- **Advanced SQLi** - `sqli_advanced/sqli_advanced_test.py`
- **MS Access SQLi** - `msaccess_sqli/msaccess_sqli_test.py`
- **MySQL Filter Bypass** - `mysql_filter_bypass/mysql_filter_bypass_test.py`
- **Rails SQLi** - `rails_sqli/manual_rails_sqli.sh`

### OWASP Top 10 Modules (section6/)
- **Cryptographic Failures** - `crypto/crypto_scan.py`
- **Security Misconfiguration** - `security_config/security_headers_scan.py`
- **Vulnerable Components** - `component_scan/component_scan.py`
- **Authentication Failures** - `auth_failures/auth_scan.py`
- **SSRF** - `ssrf/ssrf_scan.py`
- **Data Integrity Failures** - `integrity_failures/integrity_scan.py`
- **Logging Failures** - `logging_failures/logging_scan.py`

### Reconnaissance Modules (section6/)
- **Parameter Extraction** - `parameter_extraction/param_extract.py`
- **JavaScript Recon** - `js_recon/js_recon.py`
- **Git Recon** - `git_recon/git_recon.py`
- **GitLab Discovery** - `gitlab_discovery/gitlab_discovery.py`
- **Hackathon Assets** - `hackathon_assets/hackathon_assets.py`

### Special Modules
- **Steganography** - `section5/stego_scan.py`

## Output Files

### Test Results
- `section3/*_results_*/` - Test result directories
- `section6/*_results_*/` - OWASP module results
- `section5/results/` - Steganography results

### Report Files
- `Report_clean.tex` - LaTeX report (auto-updated)
- `Report_clean.pdf` - Compiled PDF report
- `screenshots/` - Automatic screenshots for findings

## Cleanup

### Remove Old Test Results

Keep only the latest result directory for each test type:

```bash
./cleanup_old_results.sh
```

### Remove Temporary Files

```bash
# Remove LaTeX auxiliary files
rm -f Report_clean.aux Report_clean.log Report_clean.out

# Remove Python cache
find . -type d -name __pycache__ -exec rm -r {} + 2>/dev/null || true
```

## Troubleshooting

### Tests Not Running

**Check .env file:**
```bash
cat .env
# Should have EMAIL and BASE_URL
```

**Check permissions:**
```bash
chmod +x run_tests_and_update.sh
chmod +x section3/*.sh
chmod +x section3/*/*.sh
```

### Screenshots Not Capturing

**Check Chromium installation:**
```bash
which chromium-browser || which chromium
```

**Install if missing:**
```bash
sudo apt install -y chromium-browser
```

### LaTeX Compilation Errors

**Check LaTeX installation:**
```bash
which pdflatex
```

**Install if missing:**
```bash
sudo apt install -y texlive-latex-base texlive-latex-extra
```

### Python Module Errors

**Activate virtual environment:**
```bash
source venv/bin/activate
```

**Install missing dependencies:**
```bash
pip install -r section5/requirements.txt
```

## Manual Testing Compliance

**All modules use manual testing only:**
- Shell scripts use `curl` for individual requests
- Python modules use `requests` for controlled HTTP requests
- No automated scanners (SQLMap, Burp Active Scanner, etc.)
- No fuzzing tools (FFUF, WFuzz, etc.)
- Handcrafted payloads only

See `MANUAL_TESTING_COMPLIANCE.md` for details.

## Example Run

```bash
# 1. Configure
echo "EMAIL=test@example.com" > .env
echo "BASE_URL=http://192.168.1.100:3000" >> .env

# 2. Run complete workflow
./run_tests_and_update.sh

# 3. Review results
ls -la section3/*_results_*/
cat Report_clean.tex | grep "Finding"

# 4. View PDF
xdg-open Report_clean.pdf

# 5. Cleanup old results
./cleanup_old_results.sh
```

## Next Steps

1. **Review Findings** - Check `Report_clean.tex` for auto-generated findings
2. **Customize Report** - Edit LaTeX file to add your analysis
3. **Verify Screenshots** - Check `screenshots/` directory
4. **Finalize PDF** - Recompile if needed: `./compile_report_auto.sh`



