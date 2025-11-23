# Steganography Detection Module

Complete steganography detection module for bug bounty testing harness.

## Structure

```
section5/
├── stego_scan.py          # Main entry point
├── core/
│   ├── __init__.py
│   ├── lsb.py            # LSB analysis
│   ├── chi_square.py     # Chi-square test
│   ├── rs_analysis.py    # RS analysis
│   ├── spa.py            # Sample Pair Analysis
│   ├── srm.py            # Mini-SRM extractor
│   └── cnn_wrappers.py   # CNN wrappers (XuNet/SRNet style)
├── results/              # Output directory (created at runtime)
└── requirements.txt      # Python dependencies
```

## Features

- **Image Crawling**: Automatically extracts images from HTML pages
- **Multiple Detection Methods**:
  - LSB Noise Analysis
  - Chi-Square Test
  - RS Analysis (Regular-Singular groups)
  - Sample Pair Analysis (SPA)
  - Mini-SRM (Spatial Rich Model) feature extraction
  - CNN-based detection (optional, with graceful fallback)
- **Automated Reporting**: Results automatically integrated into LaTeX report

## Installation

```bash
pip3 install -r section5/requirements.txt
```

For CNN support (optional):
```bash
pip3 install torch torchvision
```

## Usage

### Standalone
```bash
cd section5
python3 stego_scan.py http://192.168.89.133:3000 --max-images 30 --no-cnn
```

### Integrated (via main harness)
```bash
./run_tests_and_update.sh
```

The module is automatically called from `run_tests_and_update.sh`.

## Output

Results are saved in `section5/results/stego_results_YYYYMMDD_HHMMSS/`:
- `images/` - Downloaded images
- `stego_summary.json` - Complete analysis results for all images

## Detection Methods

### LSB Noise Analysis
Analyzes Least Significant Bit patterns for anomalies.

### Chi-Square Test
Tests for even/odd pixel value distribution anomalies.

### RS Analysis
Regular-Singular groups analysis for LSB-flip detection.

### Sample Pair Analysis (SPA)
Simplified SPA variant for detecting LSB steganography.

### Mini-SRM
Extracts residual features using high-pass filters (simplified SRM).

### CNN Wrappers
Optional CNN-based detection (XuNet/SRNet style) with graceful fallback if models are unavailable.

## Verdict Levels

- **likely_clean**: No anomalies detected
- **possibly_stego**: One detection method flagged anomaly (suspicious_score = 1)
- **likely_stego**: Multiple methods indicate steganography (suspicious_score >= 2)

## Integration

The module is fully integrated with:
- `run_tests_and_update.sh` - Automatically runs stego scan
- `update_latex_from_tests.py` - Automatically generates LaTeX findings

LaTeX findings include detailed detection tables with all method results.
