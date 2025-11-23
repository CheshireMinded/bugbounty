# Complete Workflow Guide

## Quick Workflow (Recommended)

The simplest way to run everything:

```bash
# 1. Set up .env file (one-time setup)
cp .env.example .env
# Edit .env with your actual values:
#   BASE_URL=http://your-target.com:3000
#   EMAIL=your-email@example.com

# 2. Clean up old results (optional, but recommended)
./cleanup_old_results.sh

# 3. Run complete workflow (runs tests + updates report + compiles PDF)
./run_tests_and_update.sh

# 4. View the PDF
evince Report_clean.pdf
```

That's it! The `run_tests_and_update.sh` script automatically:
- Runs all test modules
- Updates LaTeX report with findings
- Compiles PDF report

## Manual Step-by-Step Workflow

If you want more control over each step:

```bash
# 1. Set up .env file
cp .env.example .env
# Edit .env with your values

# 2. Clean up old results (optional)
./cleanup_old_results.sh

# 3. Run all tests (this generates test results)
./run_tests_and_update.sh
# OR run tests manually:
#   - ./section2/recon_phase1.sh
#   - ./section3/safe_*.sh scripts
#   - etc.

# 4. Update LaTeX report from test results
python3 update_latex_from_tests.py

# 5. Compile LaTeX to PDF
./compile_report.sh

# 6. View the PDF
evince Report_clean.pdf
```

## .env File Setup

Create a `.env` file in the project root with:

```bash
BASE_URL=http://192.168.89.133:3000
EMAIL=your-email@example.com
```

**Important:**
- `BASE_URL` is the target application URL
- `EMAIL` is used in the `X-Candidate-Email` header for all requests
- Both are required for the scripts to work properly

## Notes

- `run_tests_and_update.sh` already includes the LaTeX update and PDF compilation steps
- You don't need to run `python3 update_latex_from_tests.py` separately if you use `run_tests_and_update.sh`
- You don't need to run `./compile_report.sh` separately if you use `run_tests_and_update.sh`
- The cleanup step is optional but recommended to avoid confusion from old results

