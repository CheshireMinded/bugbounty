#!/usr/bin/env python3
"""
stego_scan.py

Steganography scanning module for your bug-bounty harness.

Usage:
    python3 stego_scan.py http://target-site.com
    python3 stego_scan.py --images-dir ./downloaded_images
"""

import os
import sys
import json
import time
import argparse
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup
from PIL import Image
import numpy as np

from core.lsb import analyze_lsb
from core.chi_square import chi_square_test
from core.rs_analysis import rs_analysis
from core.spa import sample_pair_analysis
from core.srm import extract_mini_srm
from core.cnn_wrappers import StegoCNNWrapper


def ensure_dir(path: str):
    if not os.path.exists(path):
        os.makedirs(path, exist_ok=True)


def is_image_url(url: str) -> bool:
    lower = url.lower()
    return any(lower.endswith(ext) for ext in [".png", ".jpg", ".jpeg", ".bmp", ".gif", ".tiff", ".webp"])


def crawl_images_from_page(base_url: str, session: requests.Session, max_images: int = 100):
    """Fetch a single page and extract image URLs from <img> tags."""
    print(f"[*] Crawling images from: {base_url}")
    try:
        headers = {
            'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36',
            'X-Candidate-Email': os.environ.get('EMAIL', 'test@example.com')
        }
        resp = session.get(base_url, headers=headers, timeout=10, verify=False)
    except Exception as e:
        print(f"[!] Error fetching base URL: {e}")
        return []

    if resp.status_code != 200:
        print(f"[!] Non-200 response ({resp.status_code}) from base URL")
        return []

    soup = BeautifulSoup(resp.text, "html.parser")
    imgs = []
    for img in soup.find_all("img"):
        src = img.get("src")
        if not src:
            continue
        full_url = urljoin(base_url, src)
        if is_image_url(full_url):
            imgs.append(full_url)
        if len(imgs) >= max_images:
            break

    print(f"[*] Found {len(imgs)} candidate image URLs")
    return imgs


def download_image(url: str, out_dir: str, session: requests.Session):
    parsed = urlparse(url)
    filename = os.path.basename(parsed.path)
    if not filename:
        filename = "image.jpg"
    local_path = os.path.join(out_dir, filename)

    try:
        headers = {
            'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36',
            'X-Candidate-Email': os.environ.get('EMAIL', 'test@example.com')
        }
        resp = session.get(url, headers=headers, timeout=10, verify=False)
        if resp.status_code == 200 and resp.content:
            with open(local_path, "wb") as f:
                f.write(resp.content)
            return local_path
        else:
            print(f"[!] Failed to download {url} (status {resp.status_code})")
    except Exception as e:
        print(f"[!] Error downloading {url}: {e}")

    return None


def analyze_image(path: str, cnn_wrapper: StegoCNNWrapper | None = None):
    """Run all stego analyses on a single image and return a dict."""
    try:
        img = Image.open(path).convert("L")  # grayscale for analysis
    except Exception as e:
        print(f"[!] Could not open image {path}: {e}")
        return None

    arr = np.array(img, dtype=np.uint8)

    lsb_stats = analyze_lsb(arr)
    chi_stats = chi_square_test(arr)
    rs_stats = rs_analysis(arr)
    spa_stats = sample_pair_analysis(arr)
    srm_features = extract_mini_srm(arr)

    cnn_result = None
    if cnn_wrapper is not None:
        cnn_result = cnn_wrapper.predict(arr)

    result = {
        "image_path": path,
        "image_name": os.path.basename(path),
        "lsb": lsb_stats,
        "chi_square": chi_stats,
        "rs": rs_stats,
        "spa": spa_stats,
        "srm": {
            "feature_dim": len(srm_features),
            "l2_norm": float(np.linalg.norm(srm_features)),
            "mean": float(np.mean(srm_features)),
            "std": float(np.std(srm_features)),
        },
        "cnn": cnn_result,
    }

    # Simple heuristic verdict (you can tune this)
    suspicious_score = 0
    if chi_stats["p_value"] < 0.05:
        suspicious_score += 1
    if abs(rs_stats.get("rs_ratio", 1.0) - 1.0) > 0.2:
        suspicious_score += 1
    if spa_stats.get("imbalance", 0.0) > 0.1:
        suspicious_score += 1
    if cnn_result and cnn_result.get("p_stego", 0.0) > 0.7:
        suspicious_score += 1

    if suspicious_score >= 2:
        verdict = "likely_stego"
    elif suspicious_score == 1:
        verdict = "possibly_stego"
    else:
        verdict = "likely_clean"

    result["verdict"] = verdict
    result["suspicious_score"] = suspicious_score

    return result


def main():
    parser = argparse.ArgumentParser(description="Steganography scanner for web app images.")
    parser.add_argument("target", help="Base URL (http://...) OR path to local image directory")
    parser.add_argument("--max-images", type=int, default=50, help="Max number of images to fetch from web")
    parser.add_argument("--no-cnn", action="store_true", help="Disable CNN-based analysis")
    args = parser.parse_args()

    base = os.path.abspath(os.path.dirname(__file__))
    timestamp = time.strftime("%Y%m%d_%H%M%S")
    results_root = os.path.join(base, "results", f"stego_results_{timestamp}")
    images_dir = os.path.join(results_root, "images")
    ensure_dir(images_dir)

    print("============================================================")
    print("Steganography Scan")
    print("============================================================")
    print(f"Target:   {args.target}")
    print(f"Results:  {results_root}")
    print("")

    session = requests.Session()
    session.headers.update({"User-Agent": "StegoScanner/1.0"})

    cnn_wrapper = None
    if not args.no_cnn:
        cnn_wrapper = StegoCNNWrapper()  # will gracefully fall back if models are missing

    image_paths = []

    if args.target.startswith("http://") or args.target.startswith("https://"):
        # Web mode: crawl base page and download images
        img_urls = crawl_images_from_page(args.target, session, max_images=args.max_images)
        for url in img_urls:
            local = download_image(url, images_dir, session)
            if local:
                image_paths.append(local)
    else:
        # Directory mode: scan all images from a local directory
        img_dir = args.target
        for fname in os.listdir(img_dir):
            full = os.path.join(img_dir, fname)
            if os.path.isfile(full) and is_image_url(full):
                image_paths.append(full)

    if not image_paths:
        print("[!] No images to analyze. Exiting.")
        return

    print(f"[*] Analyzing {len(image_paths)} images...\n")

    all_results = []
    for img_path in image_paths:
        print(f"  → {os.path.basename(img_path)}")
        res = analyze_image(img_path, cnn_wrapper=cnn_wrapper)
        if res:
            all_results.append(res)

    # Save JSON summary
    summary_path = os.path.join(results_root, "stego_summary.json")
    with open(summary_path, "w") as f:
        json.dump(all_results, f, indent=2)

    print("")
    print("[*] Scan complete.")
    print(f"[*] Summary written to: {summary_path}")
    print("")
    print("Quick summary (image, verdict, suspicious_score):")
    for r in all_results:
        print(f"  - {os.path.basename(r['image_path'])}: {r['verdict']} (score={r['suspicious_score']})")


if __name__ == "__main__":
    main()
