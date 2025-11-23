# Bug Bounty Testing Harness

**Complete manual testing framework for bug bounty assessments with automatic report generation.**

## Quick Start

### 1. Configure
Copy `.env.example` to `.env` and fill in your values:
```bash
cp .env.example .env
# Edit .env with your email and target URL
```

Or create `.env` file manually:
```bash
EMAIL=your-email@example.com
BASE_URL=http://target.com:3000
```

### 2. Run Complete Workflow
```bash
./run_tests_and_update.sh
```

This automatically:
- Runs all test modules (manual testing only)
- Parses results and detects findings
- Captures screenshots for vulnerabilities
- Updates LaTeX report with findings
- Compiles PDF report

### 3. Review Results
- **Report**: `Report_clean.pdf`
- **LaTeX Source**: `Report_clean.tex`
- **Screenshots**: `screenshots/`
- **Test Results**: `section3/*_results_*/`

## Full Documentation

See **[HOW_TO_RUN.md](HOW_TO_RUN.md)** for complete instructions.

## Manual Testing Compliance

**100% Manual Testing - No Automated Scanners**
- All tests use `curl` or controlled `requests` library calls
- Handcrafted payloads only
- No SQLMap, Burp Active Scanner, FFUF, or other automated tools
- Individual, controlled HTTP requests

See **[MANUAL_TESTING_COMPLIANCE.md](MANUAL_TESTING_COMPLIANCE.md)** for details.

## Essential Files

### Core Report
- `Report.odt` - Original ODT report template
- `Report_clean.tex` - Main LaTeX report (auto-updated)

### Main Scripts
- `update_latex_from_tests.py` - Auto-updates LaTeX from test results
- `compile_report.sh` - Compiles LaTeX to PDF (interactive)
- `compile_report_auto.sh` - Compiles LaTeX to PDF (non-interactive)
- `run_tests_and_update.sh` - Complete workflow (tests → update → compile)
- `cleanup.sh` - Removes temporary files
- `cleanup_old_results.sh` - Removes old test result directories
- `capture_screenshot.sh` - Screenshot capture helper
- `take_screenshot.sh` - Screenshot capture script

### Test Scripts (section3/)
- `safe_fileincl_tests.sh` - File inclusion testing
- `safe_cmdi_tests.sh` - Command injection testing
- `safe_infodisclosure.sh` - Information disclosure testing
- `safe_acctest.sh` - Access control testing
- `safe_injection_tests.sh` - General injection testing
- `*_summary.py` - Result analysis scripts

### Documentation
- `HOW_TO_RUN.md` - Complete setup and usage guide
- `WORKFLOW.md` - Detailed workflow documentation
- `MANUAL_TESTING_COMPLIANCE.md` - Manual testing requirements
- `TESTING_METHODOLOGY.md` - Testing methodology guide

## Workflow

1. **Run Tests**
   ```bash
   cd section3
   ./safe_fileincl_tests.sh "https://ctf.rsl.host/file" "GET" "path" "your-email@example.com"
   ```

2. **Update LaTeX Report**
   ```bash
   python3 update_latex_from_tests.py
   ```

3. **Review & Customize**
   - Edit `Report_clean.tex`
   - Add screenshots
   - Customize findings

4. **Compile to PDF**
   ```bash
   ./compile_report.sh
   ```

## Cleanup

### Switching to a New Target

When testing a different target, clean all old data first:
```bash
./cleanup_for_new_target.sh
```

This removes:
- All test result directories (contain old target URLs)
- All screenshots
- LaTeX auxiliary files
- Generated PDFs

**Important:** After cleanup, update your `.env` file with the new target URL before running tests.

### Regular Cleanup

Remove temporary files:
```bash
./cleanup.sh
```

This removes:
- LaTeX auxiliary files (.aux, .log, .out, .toc)
- Generated PDFs (regenerate with compile script)
- Lock files
- Old/replaced files

Remove old test results (keeps latest for each test type):
```bash
./cleanup_old_results.sh
```

## File Structure

```
bugbounty/
├── .env                          # Configuration (create from .env.example)
├── .env.example                  # Configuration template
├── Report_clean.tex              # Main LaTeX report (auto-updated)
├── update_latex_from_tests.py   # Report generator script
├── run_tests_and_update.sh       # Main workflow (runs everything)
├── compile_report.sh             # Compile LaTeX to PDF
├── compile_report_auto.sh        # Non-interactive PDF compilation
├── cleanup.sh                    # Clean temporary files
├── cleanup_old_results.sh        # Clean old test results
├── capture_screenshot.sh         # Screenshot helper
├── take_screenshot.sh            # Screenshot capture script
├── section2/                     # Reconnaissance scripts
├── section3/                    # Vulnerability testing scripts
├── section5/                    # Steganography analysis
├── section6/                    # Additional scans & observations
├── screenshots/                  # Captured screenshots
└── *.md                         # Documentation files
```

## Tips

- Always review auto-generated findings before finalizing
- Screenshots are automatically captured during testing
- Verify severity ratings are accurate
- Customize descriptions with your analysis
- Run `./cleanup_old_results.sh` periodically to remove old test results
- Run `./cleanup.sh` to remove LaTeX temporary files

## Features

- **Automatic Report Generation**: Findings are automatically detected, categorized, and added to the LaTeX report
- **Screenshot Capture**: Screenshots are automatically captured when vulnerabilities are detected
- **Executive Summary**: Automatically populated with vulnerability counts and risk ratings
- **Detailed Findings**: Each finding includes evidence, impact, recommendations, and references
- **Additional Observations**: Non-critical observations are automatically categorized
- **Conclusion**: Automatically generated with findings summary and recommendations

## Requirements

- Python 3.6+
- LaTeX (texlive-latex-base, texlive-latex-extra)
- Chromium browser (for screenshots)
- curl (for manual testing)
- bash 4.0+

## License

See [LICENSE](LICENSE) file for details.
