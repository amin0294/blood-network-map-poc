#!/usr/bin/env python3
"""Render live-map.html from live-evidence.json + live-output.txt."""

from __future__ import annotations

import html
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
evidence = json.loads((ROOT / "live-evidence.json").read_text())
s = evidence["blood_summary"]
output = (ROOT / "live-output.txt").read_text()

nodes = [
    ("VM", f"{s['hostname']}\n{s['interface_name']} {s['ipv4']}", "#2563eb"),
    ("Gateway", f"{s['gateway4']}\nneighbors cached: {s['neighbor_count']}", "#059669"),
    ("DNS resolver", f"{s['resolver']}\ngithub.com -> {', '.join(s['dns_answers']) or 'unknown'}", "#059669"),
    ("Egress proxy", f"{s['https_connection_remote_ip']}:{s['https_connection_remote_port']}\nconnect {s['https_connect_ms']} ms", "#d97706"),
    ("Provider / NAT / LB", "UNKNOWN\ninternal hops invisible", "#6b7280"),
    ("github.com", f"HTTPS {s['https_status']}\nTLS {s['https_tls_ms']} ms · total {s['https_total_ms']} ms", "#2563eb"),
]

box_w, box_h, gap, top = 300, 76, 34, 24
height = top * 2 + len(nodes) * box_h + (len(nodes) - 1) * gap
parts = [
    f'<svg viewBox="0 0 360 {height}" role="img" aria-label="Live network route map" '
    'style="width:100%;height:auto;display:block">'
]
for i, (title, detail, color) in enumerate(nodes):
    y = top + i * (box_h + gap)
    if i:
        parts.append(
            f'<line x1="180" y1="{y-gap}" x2="180" y2="{y}" stroke="#94a3b8" '
            'stroke-width="3" marker-end="url(#arrow)"/>'
        )
    dash = ' stroke-dasharray="7 5"' if "UNKNOWN" in detail else ""
    parts.append(
        f'<rect x="30" y="{y}" width="{box_w}" height="{box_h}" rx="14" '
        f'fill="white" stroke="{color}" stroke-width="3"{dash}/>'
    )
    parts.append(
        f'<text x="180" y="{y+28}" text-anchor="middle" font-size="17" '
        f'font-weight="700" fill="#111827">{html.escape(title)}</text>'
    )
    for j, line in enumerate(detail.splitlines()):
        parts.append(
            f'<text x="180" y="{y+50+j*18}" text-anchor="middle" font-size="12.5" '
            f'fill="#374151">{html.escape(line)}</text>'
        )
parts.insert(
    1,
    '<defs><marker id="arrow" markerWidth="8" markerHeight="8" refX="4" refY="4" '
    'orient="auto"><path d="M0,0 L8,4 L0,8 z" fill="#94a3b8"/></marker></defs>',
)
parts.append("</svg>")
svg = "\n".join(parts)

unknown_items = "".join(f"<li>{html.escape(u)}</li>" for u in s["unknowns"])
page = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Live VM network map</title>
<style>
body{{font-family:system-ui,-apple-system,Segoe UI,sans-serif;margin:0;background:#f8fafc;color:#111827}}
main{{max-width:760px;margin:auto;padding:20px 16px 40px}}
.card{{background:white;border:1px solid #e5e7eb;border-radius:16px;padding:16px;margin:14px 0}}
pre{{white-space:pre-wrap;word-break:break-word;background:#0f172a;color:#e5e7eb;padding:14px;border-radius:12px;font-size:12.5px;line-height:1.45}}
.badge{{display:inline-block;background:#fef3c7;border:1px solid #f59e0b;border-radius:999px;padding:3px 10px;font-weight:650}}
</style></head><body><main>
<h1>Live VM network map</h1>
<p><span class="badge">Verdict: UnknownInsufficientEvidence</span></p>
<p>Collected {html.escape(s['collected_at'])} from this local VM only. Read-only local
evidence plus DNS/HTTPS to github.com. No host/subnet scan.</p>
<div class="card">{svg}</div>
<div class="card"><h2>What was tracked</h2>
<ul>
<li>Interface {html.escape(s['interface_name'])}: {html.escape(s['ipv4'])}, {html.escape(s['ipv6'])}, MAC {html.escape(s['interface_mac'])}</li>
<li>Gateway {html.escape(s['gateway4'])} / {html.escape(s['gateway6'])}; cached neighbors: {s['neighbor_count']}</li>
<li>DNS: {html.escape(', '.join(s['dns_answers']) or 'unknown')} in {s['dns_query_ms']} ms</li>
<li>HTTPS {s['https_status']}: DNS {s['https_dns_ms']} ms, connect {s['https_connect_ms']} ms,
TLS {s['https_tls_ms']} ms, first byte {s['https_first_byte_ms']} ms, total {s['https_total_ms']} ms</li>
<li>Sockets at collection instant: total {s['socket_total']}, established {s['socket_established']}, listening {s['socket_listening']}</li>
</ul></div>
<div class="card"><h2>Explicit unknowns</h2><ul>{unknown_items}</ul></div>
<div class="card"><h2>Blood live output</h2><pre>{html.escape(output)}</pre></div>
</main></body></html>
"""
(ROOT / "live-map.html").write_text(page)
print(f"wrote {ROOT / 'live-map.html'}")
