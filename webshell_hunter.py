#!/usr/bin/env python3
"""Web Shell Hunter - score files in a web folder by how much they look like a web shell.

Reads PHP, JSP and ASP.NET files. Files are read as text and never executed.
"""
import argparse
import json
import math
import re
import sys
import time
from collections import Counter
from pathlib import Path

EXTENSIONS = {".php", ".phtml", ".phar", ".php5", ".jsp", ".jspx", ".aspx", ".ashx", ".asp"}
UPLOAD_DIRS = {"upload", "uploads", "images", "img", "media", "tmp", "cache", "files"}
INPUT = r"\$_(?:GET|POST|REQUEST|COOKIE|SERVER)\b"
RULES = [
    ("runs request input as code", 60, rf"\b(?:eval|assert)\s*\(\s*(?:\w+\s*\(\s*)*@?{INPUT}"),
    ("runs request input as a command", 60, rf"\b(?:system|exec|shell_exec|passthru|popen|proc_open)\s*\(\s*(?:\w+\s*\(\s*)*@?{INPUT}"),
    ("calls a function named by the request", 50, rf"{INPUT}\s*\[[^\]]+\]\s*\("),
    ("decodes and runs hidden code", 45, r"\b(?:eval|assert)\s*\(\s*(?:gzinflate|gzuncompress|base64_decode|str_rot13)\s*\("),
    ("JSP runs a request parameter", 60, r"getRuntime\(\)\s*\.\s*exec\s*\([^;]*getParameter"),
    ("ASP.NET runs request input", 60, r"\beval\s*\(\s*Request\b|Process\.Start\s*\([^;]*Request\b"),
    ("can run system commands", 15, r"\b(?:system|shell_exec|passthru|proc_open)\s*\(|getRuntime\(\)\s*\.\s*exec|Process\.Start"),
    ("very long encoded string", 15, r"[A-Za-z0-9+/]{500,}={0,2}"),
]
COMPILED = [(label, points, re.compile(rx, re.I)) for label, points, rx in RULES]


def entropy(text):
    counts = Counter(text)
    return -sum(n / len(text) * math.log2(n / len(text)) for n in counts.values()) if text else 0.0


def score_file(path, root, recent_days=7, now=None):
    text = path.read_text(encoding="utf-8", errors="replace")
    reasons = [(label, points) for label, points, rx in COMPILED if rx.search(text)]
    if len(text) > 500 and entropy(text) > 5.7:
        reasons.append(("text looks encrypted or encoded", 15))
    if UPLOAD_DIRS & {part.lower() for part in path.relative_to(root).parts[:-1]}:
        reasons.append(("script inside an upload or media folder", 20))
    if path.name.startswith("."):
        reasons.append(("hidden file", 15))
    if reasons and (now or time.time()) - path.stat().st_mtime < recent_days * 86400:
        reasons.append((f"changed in the last {recent_days} days", 5))
    score = min(100, sum(points for _, points in reasons))
    level = "high" if score >= 60 else "medium" if score >= 30 else "low"
    return {"file": str(path), "score": score, "level": level, "reasons": [label for label, _ in reasons]}


def scan(root, minimum=20, recent_days=7):
    root = Path(root)
    files = (p for p in root.rglob("*") if p.is_file() and p.suffix.lower() in EXTENSIONS)
    results = [score_file(p, root, recent_days) for p in files]
    return sorted((r for r in results if r["score"] >= minimum), key=lambda r: -r["score"])


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("folder")
    p.add_argument("--min-score", type=int, default=20)
    p.add_argument("--recent-days", type=int, default=7)
    p.add_argument("--json", action="store_true")
    a = p.parse_args()
    if not Path(a.folder).is_dir():
        p.error(f"{a.folder} is not a folder")
    results = scan(a.folder, a.min_score, a.recent_days)
    if a.json:
        print(json.dumps(results, indent=2))
    else:
        for r in results:
            print(f"[{r['level'].upper()}] {r['score']:>3}  {r['file']}\n          " + "; ".join(r["reasons"]))
        print(f"{len(results)} suspicious file(s)")
    sys.exit(1 if any(r["level"] == "high" for r in results) else 0)


if __name__ == "__main__":
    main()
