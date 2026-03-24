"""
Phantom Detect — HTML Report Generator
Produces a dark-themed detection engineering assessment report.
"""

import os
from datetime import datetime
from analyzers.code_analyzer import Indicator, ThreatCategory


def generate_html_report(analysis: dict, yara_rules: str, sigma_rules: list[str],
                          output_path: str = "phantom_report.html") -> str:
    """Generate an HTML report combining analysis + generated signatures."""

    project = analysis["project"]
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    total = analysis["total_indicators"]
    by_sev = analysis["by_severity"]
    mitre = analysis["mitre_techniques"]

    # Category breakdown
    cat_rows = ""
    for cat, indicators in sorted(analysis["by_category"].items()):
        count = len(indicators)
        severities = set(ind.severity for ind in indicators)
        max_sev = "critical" if "critical" in severities else "high" if "high" in severities else "medium"
        color = {"critical": "#ef4444", "high": "#f59e0b", "medium": "#3b82f6", "low": "#6b7280"}[max_sev]
        cat_rows += f"""
        <tr>
            <td>{cat.replace('_', ' ').title()}</td>
            <td>{count}</td>
            <td style="color: {color}; font-weight: bold;">{max_sev.upper()}</td>
            <td>{', '.join(set(ind.mitre_id for ind in indicators if ind.mitre_id))}</td>
        </tr>"""

    # Indicator detail rows
    indicator_rows = ""
    for ind in analysis["indicators"]:
        sev_color = {"critical": "#ef4444", "high": "#f59e0b", "medium": "#3b82f6", "low": "#6b7280"}[ind.severity]
        ctx = ind.source_context[:200].replace("<", "&lt;").replace(">", "&gt;") if ind.source_context else ""
        indicator_rows += f"""
        <tr>
            <td>{ind.name.replace('_', ' ').title()}</td>
            <td>{ind.category.value.replace('_', ' ').title()}</td>
            <td style="color: {sev_color};">{ind.severity.upper()}</td>
            <td><code>{ind.mitre_id}</code></td>
            <td class="path">{os.path.basename(ind.source_file)}:{ind.source_line}</td>
            <td class="preview"><code>{ctx}</code></td>
        </tr>"""

    yara_escaped = yara_rules.replace("<", "&lt;").replace(">", "&gt;") if yara_rules else "No rules generated"
    sigma_escaped = '\n---\n'.join(r.replace("<", "&lt;").replace(">", "&gt;") for r in sigma_rules) if sigma_rules else "No rules generated"

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Phantom Detect — {project}</title>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{
            font-family: 'Inter', -apple-system, sans-serif;
            background: #0a0a0f;
            color: #e0e0e8;
            padding: 2rem;
            line-height: 1.6;
        }}
        .header {{
            text-align: center;
            padding: 2rem 0;
            border-bottom: 1px solid #1a1a2e;
        }}
        .header h1 {{
            font-size: 2.5rem;
            background: linear-gradient(135deg, #6366f1, #8b5cf6, #a78bfa);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
        }}
        .header .tagline {{
            color: #6b7280;
            font-style: italic;
            margin-top: 0.5rem;
        }}
        .score-card {{
            display: flex;
            justify-content: center;
            gap: 2rem;
            margin: 2rem 0;
            flex-wrap: wrap;
        }}
        .score-item {{
            text-align: center;
            padding: 1.5rem;
            background: #111118;
            border-radius: 12px;
            border: 1px solid #1a1a2e;
            min-width: 140px;
        }}
        .score-item .value {{
            font-size: 2rem;
            font-weight: 800;
        }}
        .score-item .label {{
            color: #6b7280;
            font-size: 0.85rem;
        }}
        .section {{
            margin: 2rem 0;
            padding: 1.5rem;
            background: #111118;
            border-radius: 12px;
            border: 1px solid #1a1a2e;
        }}
        .section h2 {{
            font-size: 1.3rem;
            margin-bottom: 1rem;
            color: #a78bfa;
        }}
        table {{
            width: 100%;
            border-collapse: collapse;
            font-size: 0.85rem;
        }}
        th {{
            text-align: left;
            padding: 0.75rem;
            background: #0d0d14;
            color: #9ca3af;
            border-bottom: 1px solid #1a1a2e;
        }}
        td {{
            padding: 0.75rem;
            border-bottom: 1px solid #15151f;
            vertical-align: top;
        }}
        tr:hover td {{ background: #0d0d14; }}
        .path {{ color: #6b7280; font-size: 0.8rem; }}
        .preview {{ max-width: 300px; font-size: 0.75rem; color: #4b5563; word-break: break-all; }}
        pre {{
            background: #0d0d14;
            padding: 1rem;
            border-radius: 8px;
            overflow-x: auto;
            font-size: 0.8rem;
            max-height: 500px;
            overflow-y: auto;
        }}
        code {{ color: #a78bfa; }}
        .footer {{
            text-align: center;
            margin-top: 3rem;
            padding: 2rem;
            color: #4b5563;
            font-size: 0.8rem;
            border-top: 1px solid #1a1a2e;
        }}
    </style>
</head>
<body>
    <div class="header">
        <h1>👻 PHANTOM DETECT</h1>
        <div class="tagline">"I built the weapon, then I built the shield."</div>
        <div style="color: #6b7280; margin-top: 0.5rem; font-size: 0.9rem;">
            Project: <strong>{project}</strong> | Generated: {timestamp}
        </div>
    </div>

    <div class="score-card">
        <div class="score-item">
            <div class="value" style="color: #a78bfa;">{total}</div>
            <div class="label">Indicators Found</div>
        </div>
        <div class="score-item">
            <div class="value" style="color: #ef4444;">{by_sev.get('critical', 0)}</div>
            <div class="label">Critical</div>
        </div>
        <div class="score-item">
            <div class="value" style="color: #f59e0b;">{by_sev.get('high', 0)}</div>
            <div class="label">High</div>
        </div>
        <div class="score-item">
            <div class="value" style="color: #3b82f6;">{by_sev.get('medium', 0)}</div>
            <div class="label">Medium</div>
        </div>
        <div class="score-item">
            <div class="value">{len(mitre)}</div>
            <div class="label">MITRE Techniques</div>
        </div>
    </div>

    <div class="section">
        <h2>Category Breakdown</h2>
        <table>
            <thead><tr><th>Category</th><th>Indicators</th><th>Max Severity</th><th>MITRE IDs</th></tr></thead>
            <tbody>{cat_rows}</tbody>
        </table>
    </div>

    <div class="section">
        <h2>All Indicators</h2>
        <table>
            <thead><tr><th>Indicator</th><th>Category</th><th>Severity</th><th>MITRE</th><th>Source</th><th>Context</th></tr></thead>
            <tbody>{indicator_rows}</tbody>
        </table>
    </div>

    <div class="section">
        <h2>Generated YARA Rules</h2>
        <pre>{yara_escaped}</pre>
    </div>

    <div class="section">
        <h2>Generated Sigma Rules</h2>
        <pre>{sigma_escaped}</pre>
    </div>

    <div class="footer">
        <p>Generated by Phantom Detect v1.0.0 — Detection Engineering from Offensive Research</p>
        <p>Jaret Bottoms + Orion | Adversary Research Engineer 🔧</p>
    </div>
</body>
</html>"""

    with open(output_path, 'w') as f:
        f.write(html)
    return output_path
