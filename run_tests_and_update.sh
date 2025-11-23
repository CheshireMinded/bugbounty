#!/bin/bash
#
# run_tests_and_update.sh
# 
# Complete workflow: Run tests and automatically update LaTeX report
#
# Usage:
#   ./run_tests_and_update.sh
#   ./run_tests_and_update.sh "your-email@example.com"
#

set -e

# Error handling
error_exit() {
    echo "Error: $1" >&2
    exit 1
}

# Load .env variables with error checking
if [ -f ".env" ]; then
    # Safely load .env (handle spaces in values)
    set -a
    source .env 2>/dev/null || {
        # Fallback: parse manually
        export $(grep -v '^#' .env | grep -v '^$' | xargs)
    }
    set +a
else
    echo "Warning: .env file not found!" >&2
    echo "  Create it from .env.example: cp .env.example .env" >&2
    echo "  Or set BASE_URL and EMAIL environment variables" >&2
fi

# Validate required variables
EMAIL="${EMAIL:-}"
BASE_URL="${BASE_URL:-}"

if [ -z "$BASE_URL" ]; then
    error_exit "BASE_URL not set. Set it in .env file or environment variable."
fi

if [ -z "$EMAIL" ]; then
    error_exit "EMAIL not set. Set it in .env file or environment variable."
fi

# Validate BASE_URL format
if [[ ! "$BASE_URL" =~ ^https?:// ]]; then
    error_exit "BASE_URL must start with http:// or https://"
fi

echo "=========================================="
echo "Complete Test & Report Update Workflow"
echo "=========================================="
echo "Target: $BASE_URL"
echo "Email:  $EMAIL"
echo ""

cd "$(dirname "$0")"

# ============================================================================
# PHASE 1: RECONNAISSANCE (MUST RUN FIRST)
# ============================================================================
echo "[Phase 1] Reconnaissance (Manual, Non-Aggressive)"
echo "=========================================="
echo ""

# 1.1 Host Alive Check & Basic Recon
if [ -f "section2/recon_phase1.sh" ]; then
    echo "  → Phase 1.1: Host alive check, port discovery, tech fingerprinting..."
    cd section2
    ./recon_phase1.sh "$BASE_URL" "$EMAIL" 2>&1 | head -30
    cd ..
    echo ""
fi

# 1.2 Parameter Extraction (Page/Parameter Mapping)
if [ -f "section6/parameter_extraction/param_extract.py" ]; then
    echo "  → Phase 1.2: Parameter & endpoint mapping..."
    cd section6/parameter_extraction
    python3 param_extract.py "$BASE_URL" 2>&1 | head -20
    cd ../..
    echo ""
fi

# 1.3 JavaScript Reconnaissance (Tech Stack Analysis)
if [ -f "section6/js_recon/js_recon.py" ]; then
    echo "  → Phase 1.3: JavaScript analysis (tech stack, endpoints, tokens)..."
    cd section6/js_recon
    python3 js_recon.py "$BASE_URL" 2>&1 | head -20
    cd ../..
    echo ""
fi

# 1.4 Screenshot Recon (Visual Discovery)
# Note: Screenshots are captured automatically during testing
echo "  → Phase 1.4: Screenshot reconnaissance will be performed during testing"
echo ""

# 1.5 RFI Candidate Identification
if [ -f "section3/rfi/rfi_detect.py" ]; then
    echo "  → Phase 1.5: RFI candidate identification (file-handling endpoints)..."
    cd section3/rfi
    python3 rfi_detect.py "$BASE_URL" 2>&1 | head -20
    cd ../..
    echo ""
fi

# 1.6 Additional Reconnaissance
# Git Reconnaissance
# COMMENTED OUT: Git repository reconnaissance is potentially out of scope for "web application only" testing
# This tests for exposed .git directories and Git-related paths which may be considered
# infrastructure/service discovery rather than web application testing.
#
# if [ -f "section6/git_recon/git_recon.py" ]; then
#     echo "  → Phase 1.6: Git repository reconnaissance..."
#     cd section6/git_recon
#     python3 git_recon.py "$BASE_URL" 2>&1 | head -20
#     cd ../..
#     echo ""
# fi

echo "  → Phase 1.6: Git repository reconnaissance - SKIPPED (out of scope for web application only)"
echo ""

# GitLab Discovery
# COMMENTED OUT: GitLab instance discovery is potentially out of scope for "web application only" testing
# This scans for GitLab instances on the same domain which may be considered
# infrastructure/service discovery rather than web application testing.
#
# if [ -f "section6/gitlab_discovery/gitlab_discovery.py" ]; then
#     echo "  → Phase 1.7: GitLab instance discovery..."
#     cd section6/gitlab_discovery
#     python3 gitlab_discovery.py "$BASE_URL" 2>&1 | head -20
#     cd ../..
#     echo ""
# fi

echo "  → Phase 1.7: GitLab instance discovery - SKIPPED (out of scope for web application only)"
echo ""

# Hackathon Assets
if [ -f "section6/hackathon_assets/hackathon_assets.py" ]; then
    echo "  → Phase 1.8: Hackathon asset discovery..."
    cd section6/hackathon_assets
    python3 hackathon_assets.py "$BASE_URL" 2>&1 | head -20
    cd ../..
    echo ""
fi

# Security Headers & Configuration (Passive)
if [ -f "section6/security_config/security_headers_scan.py" ]; then
    echo "  → Phase 1.9: Security headers & configuration analysis..."
    cd section6/security_config
    python3 security_headers_scan.py "$BASE_URL" 2>&1 | head -20
    cd ../..
    echo ""
fi

# Component Scanning (Passive)
if [ -f "section6/component_scan/component_scan.py" ]; then
    echo "  → Phase 1.10: Component & dependency analysis..."
    cd section6/component_scan
    python3 component_scan.py "$BASE_URL" 2>&1 | head -20
    cd ../..
    echo ""
fi

echo "✓ Phase 1 Reconnaissance complete"
echo ""

# ============================================================================
# PHASE 2: MANUAL PROBING & VALIDATION (Safe Testing)
# ============================================================================
echo "[Phase 2] Manual Probing & Safe Validation"
echo "=========================================="
echo ""

# 2.1 RFI Probing (Safe Phase)
if [ -f "section3/rfi/rfi_probing.py" ]; then
    echo "  → Phase 2.1: RFI safe probing (benign path deviation, error fingerprinting)..."
    cd section3/rfi
    python3 rfi_probing.py "$BASE_URL" 2>&1 | head -20
    cd ../..
    echo ""
fi

# 2.2 RFI Controlled Validation
if [ -f "section3/rfi/safe_rfi_validation.py" ]; then
    echo "  → Phase 2.2: RFI controlled validation (harmless external fetch)..."
    cd section3/rfi
    python3 safe_rfi_validation.py "$BASE_URL" 2>&1 | head -20
    cd ../..
    echo ""
fi

# 2.3 Information Disclosure (Safe Error Analysis)
if [ -f "section3/safe_infodisclosure.sh" ]; then
    echo "  → Phase 2.3: Information disclosure testing (error analysis)..."
    cd section3
    ./safe_infodisclosure.sh "$BASE_URL" "$EMAIL" 2>&1 | head -20
    cd ..
    echo ""
fi

echo "✓ Phase 2 Manual Probing complete"
echo ""

# ============================================================================
# PHASE 3: VULNERABILITY TESTING (Based on Recon Findings)
# ============================================================================
echo "[Phase 3] Vulnerability Testing (Based on Recon Findings)"
echo "=========================================="
echo ""

# FILE INCLUSION
if [ -f "section3/safe_fileincl_tests.sh" ]; then
    echo "  → Testing file inclusion (Juice Shop /ftp)..."
    cd section3
    ./safe_fileincl_tests.sh "$BASE_URL/ftp" "GET" "file" "$EMAIL" 2>&1 | head -20
    cd ..
    echo ""
fi

# COMMAND INJECTION
if [ -f "section3/safe_cmdi_tests.sh" ]; then
    echo "  → Testing command injection (Juice Shop /rest/products/search)..."
    cd section3
    ./safe_cmdi_tests.sh "$BASE_URL/rest/products/search" "GET" "q" "$EMAIL" 2>&1 | head -20
    cd ..
    echo ""
fi

# INFORMATION DISCLOSURE
if [ -f "section3/safe_infodisclosure.sh" ]; then
    echo "  → Testing information disclosure..."
    cd section3
    ./safe_infodisclosure.sh "$BASE_URL" "$EMAIL" 2>&1 | head -20
    cd ..
    echo ""
fi

# SQL INJECTION & SSTI (via generic injection tests)
if [ -f "section3/safe_injection_tests.sh" ]; then
    echo "  → Testing SQL injection & SSTI (Juice Shop /rest/products/search)..."
    cd section3
    ./safe_injection_tests.sh "$BASE_URL/rest/products/search" "q" "$EMAIL" 2>&1 | head -30
    cd ..
    echo ""
fi

# ACCESS CONTROL / IDOR
if [ -f "section3/safe_acctest.sh" ]; then
    echo "  → Testing access control / IDOR..."
    cd section3
    ./safe_acctest.sh "$BASE_URL" "$EMAIL" 2>&1 | head -30
    cd ..
    echo ""
fi

# XSS TESTING
if [ -f "section3/safe_xss_tests.sh" ]; then
    echo "  → Testing XSS (Juice Shop /search)..."
    cd section3
    ./safe_xss_tests.sh "$BASE_URL/search" "GET" "q" "$EMAIL" 2>&1 | head -20
    cd ..
    echo ""
fi

# OPEN REDIRECT TESTING
if [ -f "section3/safe_redirect_tests.sh" ]; then
    echo "  → Testing open redirects (Juice Shop /login)..."
    cd section3
    ./safe_redirect_tests.sh "$BASE_URL/login" "GET" "redirect" "$EMAIL" 2>&1 | head -20
    cd ..
    echo ""
fi

# RFI TESTING (Remote File Inclusion)
if [ -f "section3/safe_rfi_tests.sh" ]; then
    echo "  → Testing Remote File Inclusion (RFI)..."
    cd section3
    ./safe_rfi_tests.sh "$BASE_URL" "$EMAIL" 2>&1 | head -30
    cd ..
    echo ""
fi

# STEGANOGRAPHY ANALYSIS
if [ -d "section5" ]; then
    echo "  → Running steganography scan..."
    cd section5
    python3 stego_scan.py "$BASE_URL" --max-images 30 --no-cnn 2>&1 | head -30
    cd ..
    echo ""
fi

# OWASP TOP 10 - ADDITIONAL MODULES (Passive/Configuration Testing)
echo "[*] Running OWASP Top 10 configuration & passive tests..."
echo ""

# Cryptographic Failures (Passive TLS/Config Analysis)
if [ -f "section6/crypto/crypto_scan.py" ]; then
    echo "  → Testing cryptographic failures (TLS/config analysis)..."
    cd section6/crypto
    python3 crypto_scan.py "$BASE_URL" 2>&1 | head -20
    cd ../..
    echo ""
fi

# Authentication Failures
if [ -f "section6/auth_failures/auth_scan.py" ]; then
    echo "  → Testing authentication failures..."
    cd section6/auth_failures
    python3 auth_scan.py "$BASE_URL" 2>&1 | head -20
    cd ../..
    echo ""
fi

# SSRF
if [ -f "section6/ssrf/ssrf_scan.py" ]; then
    echo "  → Testing for SSRF vulnerabilities..."
    cd section6/ssrf
    python3 ssrf_scan.py "$BASE_URL" 2>&1 | head -20
    cd ../..
    echo ""
fi

# Data Integrity Failures
if [ -f "section6/integrity_failures/integrity_scan.py" ]; then
    echo "  → Testing data integrity failures..."
    cd section6/integrity_failures
    python3 integrity_scan.py "$BASE_URL" 2>&1 | head -20
    cd ../..
    echo ""
fi

# Logging & Monitoring Failures
if [ -f "section6/logging_failures/logging_scan.py" ]; then
    echo "  → Testing logging & monitoring failures..."
    cd section6/logging_failures
    python3 logging_scan.py "$BASE_URL" 2>&1 | head -20
    cd ../..
    echo ""
fi


# ADVANCED TESTING MODULES (Manual Testing Only)
echo "[*] Running advanced manual testing modules..."
echo ""

# Advanced XSS Bypass Testing
if [ -f "section3/advanced_xss/manual_xss_bypass.sh" ]; then
    echo "  → Testing advanced XSS bypasses (manual)..."
    cd section3/advanced_xss
    ./manual_xss_bypass.sh "$BASE_URL" "/search" "q" 2>&1 | head -20
    cd ../..
    echo ""
fi

# Advanced SSRF Testing
if [ -f "section3/advanced_ssrf/manual_ssrf_test.sh" ]; then
    echo "  → Testing advanced SSRF techniques (manual)..."
    cd section3/advanced_ssrf
    ./manual_ssrf_test.sh "$BASE_URL" "/api/fetch" "url" 2>&1 | head -20
    cd ../..
    echo ""
fi

# CRLF Injection Testing
if [ -f "section3/crlf_injection/manual_crlf_test.sh" ]; then
    echo "  → Testing CRLF injection (manual)..."
    cd section3/crlf_injection
    ./manual_crlf_test.sh "$BASE_URL" "/redirect" "url" 2>&1 | head -20
    cd ../..
    echo ""
fi

# CSV Injection Testing
if [ -f "section3/csv_injection/csv_injection_test.py" ]; then
    echo "  → Testing CSV injection (manual)..."
    cd section3/csv_injection
    python3 csv_injection_test.py "$BASE_URL" "/export" "data" 2>&1 | head -20
    cd ../..
    echo ""
fi

# XXE Testing
if [ -f "section3/xxe/xxe_test.py" ]; then
    echo "  → Testing XXE vulnerabilities (manual)..."
    cd section3/xxe
    python3 xxe_test.py "$BASE_URL" "/api/xml" 2>&1 | head -20
    cd ../..
    echo ""
fi

# Enhanced LFI Testing
if [ -f "section3/enhanced_lfi/enhanced_lfi_test.py" ]; then
    echo "  → Testing enhanced LFI techniques (manual)..."
    cd section3/enhanced_lfi
    python3 enhanced_lfi_test.py "$BASE_URL" "/file" "file" 2>&1 | head -20
    cd ../..
    echo ""
fi

# Advanced RCE Testing
if [ -f "section3/rce_advanced/rce_advanced_test.py" ]; then
    echo "  → Testing advanced RCE techniques (manual)..."
    cd section3/rce_advanced
    python3 rce_advanced_test.py "$BASE_URL" "/exec" "cmd" 2>&1 | head -20
    cd ../..
    echo ""
fi

# Template Injection Testing
if [ -f "section3/template_injection/template_injection_advanced.py" ]; then
    echo "  → Testing template injection (manual)..."
    cd section3/template_injection
    python3 template_injection_advanced.py "$BASE_URL" "/render" "template" 2>&1 | head -20
    cd ../..
    echo ""
fi

# XSLT Injection Testing
if [ -f "section3/xslt_injection/xslt_injection_test.py" ]; then
    echo "  → Testing XSLT injection (manual)..."
    cd section3/xslt_injection
    python3 xslt_injection_test.py "$BASE_URL" "/transform" 2>&1 | head -20
    cd ../..
    echo ""
fi

# Advanced SQLi Testing
if [ -f "section3/sqli_advanced/sqli_advanced_test.py" ]; then
    echo "  → Testing advanced SQLi bypasses (manual)..."
    cd section3/sqli_advanced
    python3 sqli_advanced_test.py "$BASE_URL" "/search" "q" 2>&1 | head -20
    cd ../..
    echo ""
fi

# MS Access SQLi Testing
if [ -f "section3/msaccess_sqli/msaccess_sqli_test.py" ]; then
    echo "  → Testing MS Access SQLi (manual)..."
    cd section3/msaccess_sqli
    python3 msaccess_sqli_test.py "$BASE_URL" "/page.asp" "id" 2>&1 | head -20
    cd ../..
    echo ""
fi

# MySQL Filter Bypass Testing
if [ -f "section3/mysql_filter_bypass/mysql_filter_bypass_test.py" ]; then
    echo "  → Testing MySQL filter bypasses (manual)..."
    cd section3/mysql_filter_bypass
    python3 mysql_filter_bypass_test.py "$BASE_URL" "/page.php" "id" 2>&1 | head -20
    cd ../..
    echo ""
fi

# Rails SQLi Testing
if [ -f "section3/rails_sqli/manual_rails_sqli.sh" ]; then
    echo "  → Testing Rails SQLi (manual)..."
    cd section3/rails_sqli
    ./manual_rails_sqli.sh "$BASE_URL" "/api/v3/users" "sort" 2>&1 | head -20
    cd ../..
    echo ""
fi

# ============================================================================
# PHASE 4: ADDITIONAL OBSERVATIONS
# ============================================================================
echo "[Phase 4] Additional Observations (Section 4)"
echo "=========================================="
echo ""

# Scan for additional observations (minor misconfigurations, missing headers, etc.)
if [ -f "section6/additional_observations/observations_scan.py" ]; then
    echo "  → Scanning for additional observations..."
    cd section6/additional_observations
    python3 observations_scan.py 2>&1 | head -30
    cd ../..
    echo ""
fi

# ============================================================================
# PHASE 5: REPORT GENERATION
# ============================================================================
echo "[Phase 5] Report Generation"
echo "=========================================="
echo ""

# Step 1: Update LaTeX from test results
echo "[5.1] Updating LaTeX report from test results..."
python3 update_latex_from_tests.py

# Step 2: Compile LaTeX to PDF
echo ""
echo "[4.2] Compiling LaTeX to PDF..."
./compile_report_auto.sh

# Step 3: Summary
echo ""
echo "[4.3] Summary"
echo "=========================================="
echo "✓ Tests completed"
echo "✓ LaTeX report updated"
echo "✓ PDF generated"
echo ""
echo "Next steps:"
echo "  1. Review Report_clean.tex"
echo "  2. Review Report_clean.pdf"
echo "  3. Customize findings as needed"
echo "  4. Recompile if needed: ./compile_report.sh"
echo ""

