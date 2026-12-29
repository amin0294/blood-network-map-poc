#!/usr/bin/env python3
"""Render map.html (SVG route map) from Blood program output.txt.
Parses hop lines; layout is fixed, colours/labels come from program output."""
import html, re, sys
from pathlib import Path

root = Path(__file__).parent
text = (root / "output.txt").read_text()
hops = []
for line in text.splitlines():
    m = re.match(r"hop (\d+) t=(\d+)ms at=(\S+) latency=(\d+)ms identity=(.*?) source=(.*?) confidence=(\d+)% state=State\.(\w+) note=(.*)", line)
    if m:
        hops.append(dict(seq=int(m.group(1)), t=m.group(2), at=m.group(3),
                         lat=m.group(4), identity=m.group(5), source=m.group(6),
                         conf=m.group(7), state=m.group(8), note=m.group(9)))
assert len(hops) == 14, f"expected 14 hops, got {len(hops)}"

# Route layout: forward path top row left->right, return path bottom row right->left
pos = {
    "user-b": (70, 110), "ap-b": (190, 110), "switch-b": (310, 110),
    "sdwan-b": (430, 110), "firewall-nat": (560, 110), "dns": (690, 110),
    "provider-cloud": (820, 110), "lb": (950, 110), "app": (1060, 110),
    "db": (1160, 110),
    "lb-return": (950, 300), "firewall-nat-return": (560, 300),
    "sdwan-b-return": (430, 300), "user-b-return": (70, 300),
}
color = {"Healthy": "#2e9e5b", "Affected": "#d64545", "Stale": "#e0a100", "Unknown": "#8a8a8a"}

svg = ['<svg viewBox="0 0 1240 400" width="100%" role="img" aria-label="Request route map">']
# route polyline through hops in seq order
pts = " ".join(f"{pos[h['at']][0]},{pos[h['at']][1]}" for h in hops)
svg.append(f'<polyline points="{pts}" fill="none" stroke="#4a7fc9" stroke-width="3" stroke-dasharray="7 5"/>')
for h in hops:
    x, y = pos[h["at"]]
    c = color[h["state"]]
    dash = ' stroke-dasharray="4 3"' if h["state"] == "Unknown" else ""
    svg.append(f'<circle cx="{x}" cy="{y}" r="26" fill="{c}"{dash} stroke="#fff" stroke-width="2"/>')
    svg.append(f'<text x="{x}" y="{y+5}" text-anchor="middle" fill="#fff" font-size="15" font-weight="bold">{h["seq"]}</text>')
    label = h["at"].replace("-return", " ↩")
    svg.append(f'<text x="{x}" y="{y-36}" text-anchor="middle" font-size="13" font-weight="bold">{html.escape(label)}</text>')
    svg.append(f'<text x="{x}" y="{y+46}" text-anchor="middle" font-size="11" fill="#555">t={h["t"]}ms +{h["lat"]}ms</text>')
    if "DIVERGENCE" in h["note"]:
        svg.append(f'<text x="{x}" y="{y-56}" text-anchor="middle" font-size="13" font-weight="bold" fill="#d64545">⚠ DIVERGENCE</text>')
    if h["state"] == "Unknown":
        svg.append(f'<text x="{x}" y="{y-56}" text-anchor="middle" font-size="13" font-weight="bold" fill="#8a8a8a">? UNKNOWN</text>')
svg.append('<text x="620" y="205" text-anchor="middle" font-size="13" fill="#555">forward path → (top) · return path ↩ (bottom)</text>')
svg.append("</svg>")

rows = "\n".join(
    f'<tr><td>{h["seq"]}</td><td>{h["t"]}ms</td><td><b>{html.escape(h["at"])}</b></td>'
    f'<td>{html.escape(h["identity"])}</td><td>{html.escape(h["source"])}</td>'
    f'<td>{h["conf"]}%</td><td style="color:{color[h["state"]]}"><b>{h["state"]}</b></td>'
    f'<td>{html.escape(h["note"])}</td></tr>' for h in hops)

verdict = next((l for l in text.splitlines() if l.startswith("verdict:")), "")
affected = next((l for l in text.splitlines() if l.startswith("AFFECTED")), "")
healthy = next((l for l in text.splitlines() if l.startswith("HEALTHY")), "")

page = f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Blood network-map POC — request journey</title>
<style>body{{font-family:system-ui,sans-serif;margin:16px;max-width:1240px}}
table{{border-collapse:collapse;width:100%;font-size:13px}}td,th{{border:1px solid #ccc;padding:5px;text-align:left}}
.wrap{{overflow-x:auto}}.warn{{background:#fff3cd;padding:10px;border-radius:8px}}</style></head><body>
<h1>Request journey map (synthetic)</h1>
<p class="warn">Learning/demo POC in Blood (pre-alpha). Synthetic data only.
Does not revive the failed benchmark/product. Unknown segment = provider boundary, not safe.</p>
<p><b>{html.escape(affected)}</b><br>{html.escape(healthy)}<br><b>{html.escape(verdict)}</b></p>
<div class="wrap">{''.join(svg)}</div>
<h2>Hop by hop</h2><div class="wrap"><table>
<tr><th>#</th><th>time</th><th>hop</th><th>identity</th><th>evidence source</th><th>conf</th><th>state</th><th>note</th></tr>
{rows}</table></div>
<h2>Raw Blood program output</h2><pre>{html.escape(text)}</pre>
</body></html>"""
(root / "map.html").write_text(page)
print(f"wrote map.html from {len(hops)} hops")
