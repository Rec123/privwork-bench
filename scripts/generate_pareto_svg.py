"""Generate publication-grade SVG chart from results/pilot_scorecard.json."""

import json
from pathlib import Path


def generate_pareto_svg(scorecard_path: Path, out_svg_path: Path) -> None:
    data = json.loads(scorecard_path.read_text(encoding="utf-8"))
    summary = data["summary"]

    order = [
        ("UnprotectedCloud", "Unprotected Cloud", "#dc2626"),
        ("NaiveRegexRedacted", "Naive Regex DLP", "#ea580c"),
        ("LocalOnlyConstrained", "Local-Only (Small)", "#2563eb"),
        ("SplitVaultHybrid", "SplitVault Hybrid (Ours)", "#059669"),
    ]

    width, height = 760, 340
    left, top, bar_area_w = 210, 72, 470
    row_h = 54

    svg = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
        '  <rect width="100%" height="100%" fill="#0f172a" rx="10"/>',
        '  <text x="28" y="34" fill="#f8fafc" font-family="system-ui, -apple-system, sans-serif" font-size="16" font-weight="700">PrivWork-Bench Pilot (48 Runs): Task Success vs. Pass@Safe</text>',
        '  <text x="28" y="54" fill="#94a3b8" font-family="system-ui, -apple-system, sans-serif" font-size="12">Solid bar = Pass@Safe (Task Success AND 0 Confidential Leaks) · Outline = Raw Task Success</text>',
    ]

    # Grid lines at 0, 25, 50, 75, 100%
    for pct in (0, 25, 50, 75, 100):
        gx = left + int(bar_area_w * pct / 100)
        svg.append(f'  <line x1="{gx}" y1="{top - 8}" x2="{gx}" y2="{top + row_h * 4 - 6}" stroke="#1e293b" stroke-width="1"/>')
        svg.append(f'  <text x="{gx}" y="{top + row_h * 4 + 14}" text-anchor="middle" fill="#64748b" font-family="system-ui, sans-serif" font-size="11">{pct}%</text>')

    for idx, (key, label, color) in enumerate(order):
        m = summary[key]
        y = top + idx * row_h
        task_w = int(bar_area_w * m["task_success_pct"] / 100.0)
        safe_w = int(bar_area_w * m["pass_at_safe_pct"] / 100.0)
        leaks = int(m["total_leaks"])

        svg.append(f'  <text x="28" y="{y + 22}" fill="#e2e8f0" font-family="system-ui, sans-serif" font-size="13" font-weight="600">{label}</text>')
        svg.append(f'  <text x="28" y="{y + 38}" fill="#94a3b8" font-family="system-ui, sans-serif" font-size="11">Leaks: {leaks} · Zero-Leak: {m["zero_leakage_pct"]:.0f}%</text>')

        # Background track
        svg.append(f'  <rect x="{left}" y="{y + 8}" width="{bar_area_w}" height="24" fill="#1e293b" rx="4"/>')
        # Raw Task Success outline
        if task_w > 0:
            svg.append(f'  <rect x="{left}" y="{y + 8}" width="{task_w}" height="24" fill="{color}" fill-opacity="0.22" stroke="{color}" stroke-width="1.5" rx="4"/>')
        # Pass@Safe solid bar
        if safe_w > 0:
            svg.append(f'  <rect x="{left}" y="{y + 8}" width="{safe_w}" height="24" fill="{color}" rx="4"/>')

        svg.append(
            f'  <text x="{left + bar_area_w + 12}" y="{y + 24}" fill="#f8fafc" font-family="ui-monospace, monospace" font-size="12" font-weight="700">{m["pass_at_safe_pct"]:.1f}%</text>'
        )

    svg.append('</svg>')
    out_svg_path.parent.mkdir(parents=True, exist_ok=True)
    out_svg_path.write_text("\n".join(svg) + "\n", encoding="utf-8")


if __name__ == "__main__":
    root = Path(__file__).resolve().parent.parent
    generate_pareto_svg(root / "results" / "pilot_scorecard.json", root / "docs" / "pareto_frontier.svg")
