#!/usr/bin/env python3
"""Deterministic fluctuation simulation for monitor.py.

60 samples, 1 sample = 1 minute:
  0-19   normal baseline (DNS pool 10.0.1.10/10.0.1.11, RTT ~16ms)
  20-29  harmless: CDN answer rotation inside pool + latency jitter (no alert)
  30-44  fault: stale DNS answer 10.0.9.99, RTT/first-byte spike,
         retransmission + RST burst (alert; first divergence = sample 30)
  45-59  recovery: back to baseline (recovered event, then normal)

Writes simulation-output.txt / simulation-output.json with detection
latency, false alerts and missed faults. Synthetic data only.
"""
from __future__ import annotations

import json
from pathlib import Path

from monitor import Monitor, report_line

ROOT = Path(__file__).resolve().parent
EXPECTED_POOL = ["10.0.1.10", "10.0.1.11"]
FAULT_START, FAULT_END = 30, 44  # inclusive


def sample(i: int) -> dict:
    base = {
        "ts": f"sim+{i:02d}min", "dns_ms": 2, "https_status": 200,
        "first_byte_ms": 180 + (i % 5) * 10, "tls_ms": 90, "total_ms": 320,
        "gateway": "10.20.3.1", "resolver": "10.20.3.1", "proxy_present": False,
        "rtt_ms": 16 + (i % 3), "retrans": 0, "rst": 0, "source": "simulation",
        "dns_answers": [EXPECTED_POOL[i % 2]],
    }
    if 20 <= i <= 29:  # harmless CDN rotation + jitter
        base["dns_answers"] = [EXPECTED_POOL[(i + 1) % 2]]
        base["first_byte_ms"] += 120
        base["rtt_ms"] += 8
    if FAULT_START <= i <= FAULT_END:  # stale DNS cohort fault
        base.update(dns_answers=["10.0.9.99"], first_byte_ms=2400,
                    rtt_ms=210, retrans=6, rst=3, total_ms=3100)
    return base


def main() -> int:
    mon = Monitor(expected_dns=EXPECTED_POOL)
    events, lines = [], []
    for i in range(60):
        ev = mon.observe(sample(i))
        ev["sample_index"] = i
        events.append(ev)
        lines.append(f"sample {i:02d} " + report_line(ev))

    alerts = [e for e in events if e["kind"] == "alert"]
    false_alerts = [e for e in alerts if not (FAULT_START <= e["sample_index"] <= FAULT_END)]
    detected = [e for e in alerts if FAULT_START <= e["sample_index"] <= FAULT_END]
    recovered = [e for e in events if e["kind"] == "recovered"]
    summary = {
        "samples": 60,
        "fault_window": [FAULT_START, FAULT_END],
        "first_divergence_sample": detected[0]["sample_index"] if detected else None,
        "detection_latency_samples":
            detected[0]["sample_index"] - FAULT_START if detected else None,
        "alert_events": len(alerts),
        "false_alerts": len(false_alerts),
        "missed_fault": not detected,
        "recovered_at_sample": recovered[0]["sample_index"] if recovered else None,
        "alert_reasons": detected[0]["reasons"] if detected else [],
    }
    lines += ["", "SUMMARY " + json.dumps(summary)]
    (ROOT / "simulation-output.txt").write_text("\n".join(lines) + "\n")
    blood_summary = {
        "samples": summary["samples"],
        "first_divergence_sample": summary["first_divergence_sample"] or 0,
        "detection_latency_samples": summary["detection_latency_samples"] or 0,
        "alert_events": summary["alert_events"],
        "false_alerts": summary["false_alerts"],
        "recovered_at_sample": summary["recovered_at_sample"] or 0,
        "verdict": "FaultDetectedAndRecovered" if detected and recovered
                   else "UnknownInsufficientEvidence",
        "unknowns": ["simulation only: real capture point, NAT/provider/LB "
                     "and other cohorts remain unknown"],
    }
    (ROOT / "simulation-output.json").write_text(json.dumps(
        {"blood_summary": blood_summary, "summary": summary,
         "events": [{k: e[k] for k in ("sample_index", "kind", "ts", "reasons")}
                    for e in events]}, indent=2) + "\n")
    print("\n".join(lines[-12:]))
    ok = (summary["detection_latency_samples"] == 0 and summary["false_alerts"] == 0
          and not summary["missed_fault"] and summary["recovered_at_sample"] == FAULT_END + 1)
    print("SIMULATION", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
