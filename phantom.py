#!/usr/bin/env python3
"""
Phantom Detect — Detection Engineering from Offensive Research
================================================================

Analyzes offensive tool source code, extracts behavioral indicators,
and generates YARA + Sigma detection signatures.

"I built the weapon, then I built the shield."

Usage:
    python3 phantom.py --target ~/Desktop/Specter-Research/BRIAR
    python3 phantom.py --target ~/Desktop/specter-local/projects/gauntlet --output ./sigs/
    python3 phantom.py --target ./malware_sample.py --format yara

Authors: Jaret Bottoms + Orion (Adversary Research Engineer)
"""

import argparse
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from analyzers.code_analyzer import CodeAnalyzer
from generators.yara_gen import YaraGenerator
from generators.sigma_gen import SigmaGenerator
from reports.generator import generate_html_report


BANNER = """
\033[1;35m██████╗ ██╗  ██╗ █████╗ ███╗   ██╗████████╗ ██████╗ ███╗   ███╗\033[0m
\033[1;35m██╔══██╗██║  ██║██╔══██╗████╗  ██║╚══██╔══╝██╔═══██╗████╗ ████║\033[0m
\033[1;34m██████╔╝███████║███████║██╔██╗ ██║   ██║   ██║   ██║██╔████╔██║\033[0m
\033[1;34m██╔═══╝ ██╔══██║██╔══██║██║╚██╗██║   ██║   ██║   ██║██║╚██╔╝██║\033[0m
\033[1;36m██║     ██║  ██║██║  ██║██║ ╚████║   ██║   ╚██████╔╝██║ ╚═╝ ██║\033[0m
\033[1;36m╚═╝     ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═══╝   ╚═╝    ╚═════╝ ╚═╝     ╚═╝\033[0m
\033[90m  Detection Engineering from Offensive Research v1.0.0\033[0m
\033[90m  "I built the weapon, then I built the shield."\033[0m
\033[90m  Jaret Bottoms + Orion | Adversary Research Engineer\033[0m
"""


def parse_args():
    parser = argparse.ArgumentParser(
        description="Phantom Detect — Detection Engineering from Offensive Research",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 phantom.py --target ~/Desktop/Specter-Research/BRIAR
  python3 phantom.py --target ./malware/ --format yara --output ./signatures/
  python3 phantom.py --target ./rat.py --format both --mode per_category
  python3 phantom.py --target ~/projects/ --report phantom_report.html
        """,
    )
    parser.add_argument("--target", "-t", required=True,
                        help="Target file or directory to analyze")
    parser.add_argument("--format", "-f", choices=["yara", "sigma", "both"], default="both",
                        help="Signature format to generate (default: both)")
    parser.add_argument("--mode", "-m", choices=["combined", "per_category"], default="per_category",
                        help="Rule generation mode (default: per_category)")
    parser.add_argument("--output", "-o", default="./signatures",
                        help="Output directory for signatures (default: ./signatures)")
    parser.add_argument("--report", "-r", default="",
                        help="Generate HTML report at this path")
    parser.add_argument("--quiet", "-q", action="store_true",
                        help="Suppress per-file output")
    parser.add_argument("--version", "-V", action="version", version="Phantom Detect v1.0.0")
    return parser.parse_args()


def main():
    args = parse_args()
    print(BANNER)

    target = os.path.expanduser(args.target)
    if not os.path.exists(target):
        print(f"  [!] Target not found: {target}")
        sys.exit(1)

    project_name = os.path.basename(target.rstrip('/'))

    # --- Analyze ---
    analyzer = CodeAnalyzer(verbose=not args.quiet)
    print(f"[*] Analyzing: {target}")
    
    if os.path.isfile(target):
        indicators = analyzer.analyze_file(target)
        analysis = {
            "project": project_name,
            "path": target,
            "total_indicators": len(indicators),
            "indicators": indicators,
            "by_category": {},
            "by_severity": {"critical": 0, "high": 0, "medium": 0, "low": 0},
            "mitre_techniques": [],
        }
        for ind in indicators:
            cat = ind.category.value
            if cat not in analysis["by_category"]:
                analysis["by_category"][cat] = []
            analysis["by_category"][cat].append(ind)
            analysis["by_severity"][ind.severity] += 1
        analysis["mitre_techniques"] = list(set(ind.mitre_id for ind in indicators if ind.mitre_id))
    else:
        analysis = analyzer.analyze_project(target)

    indicators = analysis["indicators"]
    total = analysis["total_indicators"]

    if total == 0:
        print(f"\n  [!] No behavioral indicators found in {target}")
        print(f"  [i] Supported extensions: .py, .c, .h, .cpp, .ps1, .sh, .bat")
        sys.exit(0)

    # Summary
    print(f"\n{'='*60}")
    print(f"  ANALYSIS RESULTS — {project_name}")
    print(f"{'='*60}")
    print(f"  Total Indicators: {total}")
    
    sev = analysis["by_severity"]
    print(f"  🔴 Critical:      {sev.get('critical', 0)}")
    print(f"  🟠 High:          {sev.get('high', 0)}")
    print(f"  🔵 Medium:        {sev.get('medium', 0)}")
    print(f"  ⚪ Low:           {sev.get('low', 0)}")
    
    mitre = analysis["mitre_techniques"]
    print(f"  MITRE Techniques: {len(mitre)}")
    for mid in sorted(mitre):
        print(f"    {mid}")

    # Categories
    print(f"\n  Categories:")
    for cat, cat_inds in sorted(analysis["by_category"].items()):
        print(f"    {cat:25s} {len(cat_inds)} indicators")

    print(f"{'='*60}\n")

    # --- Generate Signatures ---
    os.makedirs(args.output, exist_ok=True)
    yara_content = ""
    sigma_rules = []

    if args.format in ("yara", "both"):
        print(f"[*] Generating YARA rules...")
        yara_gen = YaraGenerator()
        yara_content = yara_gen.generate_ruleset(indicators, project_name, mode=args.mode)
        yara_path = os.path.join(args.output, f"{project_name}.yar")
        yara_gen.save_ruleset(yara_content, yara_path)
        rule_count = yara_content.count("rule ")
        print(f"  [+] {rule_count} YARA rule(s) → {yara_path}")

    if args.format in ("sigma", "both"):
        print(f"[*] Generating Sigma rules...")
        sigma_gen = SigmaGenerator()
        if args.mode == "per_category":
            sigma_rules = sigma_gen.generate_per_category(indicators, project_name)
        else:
            rule = sigma_gen.generate_rule(indicators, project_name)
            sigma_rules = [rule] if rule else []
        sigma_dir = os.path.join(args.output, "sigma")
        paths = sigma_gen.save_rules(sigma_rules, sigma_dir)
        print(f"  [+] {len(paths)} Sigma rule(s) → {sigma_dir}/")

    # --- Report ---
    if args.report:
        print(f"[*] Generating HTML report...")
        generate_html_report(analysis, yara_content, sigma_rules, args.report)
        print(f"  [+] Report → {args.report}")

    print(f"\n  Done. 👻\n")


if __name__ == "__main__":
    main()
