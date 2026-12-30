#!/usr/bin/env python3
"""Continuous fluctuation monitor for the Blood network-map POC.

Samples evidence (live collector JSON and/or packet-adapter JSON), keeps a
rolling baseline (median of recent normal samples), and alerts only on
deviation: DNS answer outside the expected pool, HTTPS status change,
first-byte / RTT spike vs baseline, retransmission/RST burst, gateway or
resolver change, proxy appearing/disappearing.

State machine: normal -> alert (once per distinct reason set, deduplicated)
-> recovered (once, when samples clear again). Alerts append to a JSONL log
and print a human report. Metadata only: no payload, no secrets.

Usage:
  python3 monitor.py --once                 # one sample from evidence files
  python3 monitor.py --interval 60          # loop every 60s (Ctrl-C to stop)
  python3 monitor.py --interval 60 --collect  # re-run collect_live.py each cycle
  python3 monitor.py --once --expected-dns 10.0.1.10,10.0.1.11

Baseline/alert artifacts (monitor-baseline.json, monitor-alerts.jsonl,
monitor-report.txt) are git-ignored: they contain local network details.
"""
from __future__ import annotations

import argparse
import json
import statistics
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent

DEFAULT_THRESHOLDS = {
    "first_byte_factor": 3.0,      # alert if > factor * baseline median ...
    "first_byte_floor_ms": 500.0,  # ... and > median + floor
    "rtt_factor": 3.0,
    "rtt_floor_ms": 50.0,
    "retrans_max": 3,              # per sample window
    "rst_max": 2,
    "baseline_window": 30,         # rolling normal samples kept
    "min_baseline": 5,             # samples before spike checks arm
}

NUMERIC_FIELDS = ["dns_ms", "first_byte_ms", "tls_ms", "total_ms", "rtt_ms"]


def now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def sample_from_live(ev: dict) -> dict:
    s = ev.get("blood_summary", {}) or {}
    https = ev.get("https", {}) or {}
    return {
        "ts": ev.get("collected_at") or now(),
        "dns_answers": sorted(s.get("dns_answers") or []),
        "dns_ms": s.get("dns_query_ms"),
        "https_status": s.get("https_status") or https.get("status_code"),
        "first_byte_ms": s.get("https_first_byte_ms"),
        "tls_ms": s.get("https_tls_ms") or s.get("https_ssl_ms"),
        "total_ms": s.get("https_total_ms"),
        "gateway": s.get("gateway4"),
        "resolver": (ev.get("resolver_config", {}) or {}).get("nameservers", [None])[0]
        if (ev.get("resolver_config", {}) or {}).get("nameservers") else None,
        "proxy_present": bool((ev.get("egress_proxy", {}) or {}).get("configured")),
        "rtt_ms": None, "retrans": None, "rst": None,
        "source": "live-collector",
    }


def merge_packet(sample: dict, pkt: dict) -> dict:
    rtts = pkt.get("tcp_handshake_rtt_ms") or []
    if rtts:
        sample["rtt_ms"] = round(statistics.median(rtts), 3)
    sample["retrans"] = pkt.get("tcp_retransmissions")
    sample["rst"] = pkt.get("tcp_rst")
    answers = sorted({a for e in pkt.get("dns_events", []) if e.get("is_response")
                      for a in e.get("answers", [])})
    if answers and not sample["dns_answers"]:
        sample["dns_answers"] = answers
    sample["source"] += "+packet-adapter"
    return sample


def load_sample(live_path: Path, packet_path: Path) -> dict:
    sample = None
    if live_path.exists():
        sample = sample_from_live(json.loads(live_path.read_text()))
    # Packet evidence only counts while fresh (<10 min old); a stale capture
    # must not masquerade as current RTT/retransmission evidence.
    if packet_path.exists() and time.time() - packet_path.stat().st_mtime < 600:
        pkt = json.loads(packet_path.read_text())
        sample = merge_packet(sample or {
            "ts": now(), "dns_answers": [], "dns_ms": None, "https_status": None,
            "first_byte_ms": None, "tls_ms": None, "total_ms": None,
            "gateway": None, "resolver": None, "proxy_present": None,
            "rtt_ms": None, "retrans": None, "rst": None, "source": "packet-adapter",
        }, pkt)
    if sample is None:
        raise SystemExit("no evidence found: run collect_live.py or packet_adapter.py first")
    return sample


class Monitor:
    """Baseline + deviation detector with alert/recovery deduplication."""

    def __init__(self, thresholds=None, expected_dns=None, baseline=None):
        self.t = {**DEFAULT_THRESHOLDS, **(thresholds or {})}
        self.expected_dns = set(expected_dns) if expected_dns else None
        self.baseline = baseline or {"samples": [], "dns_pool": [], "gateway": None,
                                     "resolver": None, "proxy_present": None}
        self.state = "normal"
        self.active_reasons: frozenset = frozenset()

    def _median(self, field):
        vals = [s[field] for s in self.baseline["samples"] if s.get(field) is not None]
        return statistics.median(vals) if vals else None

    def evaluate(self, sample: dict) -> list[str]:
        """Return alert reasons for this sample (empty = normal)."""
        reasons = []
        armed = len(self.baseline["samples"]) >= self.t["min_baseline"]

        answers = set(sample.get("dns_answers") or [])
        if answers and self.expected_dns is not None:
            outside = answers - self.expected_dns
            if outside:
                reasons.append(f"dns answer outside expected pool: {sorted(outside)} "
                               f"(expected {sorted(self.expected_dns)})")
        elif answers and armed and self.baseline["dns_pool"]:
            new = answers - set(self.baseline["dns_pool"])
            # A single new answer can be CDN rotation; only flag when the
            # whole answer set is new (no overlap with known pool).
            if new and not (answers & set(self.baseline["dns_pool"])):
                reasons.append(f"dns answer set fully changed: {sorted(answers)} "
                               f"(known pool {sorted(self.baseline['dns_pool'])})")

        status = sample.get("https_status")
        if status is not None and status >= 400:
            reasons.append(f"https status {status}")

        if armed:
            for field, factor, floor in (
                ("first_byte_ms", self.t["first_byte_factor"], self.t["first_byte_floor_ms"]),
                ("rtt_ms", self.t["rtt_factor"], self.t["rtt_floor_ms"]),
            ):
                val, med = sample.get(field), self._median(field)
                if val is not None and med is not None and \
                        val > factor * med and val > med + floor:
                    reasons.append(f"{field} spike: {val}ms vs baseline median {med}ms")

        if (sample.get("retrans") or 0) >= self.t["retrans_max"]:
            reasons.append(f"tcp retransmissions {sample['retrans']} >= {self.t['retrans_max']}")
        if (sample.get("rst") or 0) >= self.t["rst_max"]:
            reasons.append(f"tcp RST {sample['rst']} >= {self.t['rst_max']}")

        if armed:
            for field in ("gateway", "resolver", "proxy_present"):
                base, val = self.baseline.get(field), sample.get(field)
                if base is not None and val is not None and val != base:
                    reasons.append(f"{field} changed: {base} -> {val}")
        return reasons

    def observe(self, sample: dict) -> dict:
        """Feed one sample; return event dict (kind: normal|alert|recovered)."""
        reasons = self.evaluate(sample)
        reason_set = frozenset(reasons)
        if reasons:
            kind = "alert" if reason_set != self.active_reasons else "alert-ongoing"
            self.state, self.active_reasons = "alert", reason_set
            return {"kind": kind, "ts": sample["ts"], "reasons": reasons, "sample": sample}
        was_alert = self.state == "alert"
        self.state, self.active_reasons = "normal", frozenset()
        self._learn(sample)
        return {"kind": "recovered" if was_alert else "normal",
                "ts": sample["ts"], "reasons": [], "sample": sample}

    def _learn(self, sample: dict) -> None:
        keep = {k: sample.get(k) for k in NUMERIC_FIELDS}
        self.baseline["samples"].append(keep)
        self.baseline["samples"] = self.baseline["samples"][-self.t["baseline_window"]:]
        pool = set(self.baseline["dns_pool"]) | set(sample.get("dns_answers") or [])
        self.baseline["dns_pool"] = sorted(pool)
        for field in ("gateway", "resolver", "proxy_present"):
            if sample.get(field) is not None:
                self.baseline[field] = sample[field]


def report_line(event: dict) -> str:
    if event["kind"] == "alert":
        return f"[{event['ts']}] ALERT: " + "; ".join(event["reasons"])
    if event["kind"] == "recovered":
        return f"[{event['ts']}] RECOVERED: samples back within baseline"
    if event["kind"] == "alert-ongoing":
        return f"[{event['ts']}] alert ongoing (deduplicated)"
    s = event["sample"]
    return (f"[{event['ts']}] normal dns={s.get('dns_answers')} "
            f"status={s.get('https_status')} first_byte={s.get('first_byte_ms')}ms "
            f"rtt={s.get('rtt_ms')}ms")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--once", action="store_true", help="single sample then exit")
    ap.add_argument("--interval", type=float, default=60.0, help="seconds between samples")
    ap.add_argument("--collect", action="store_true",
                    help="re-run collect_live.py before each sample")
    ap.add_argument("--expected-dns", default="",
                    help="comma-separated expected DNS answers (stale-answer detection)")
    ap.add_argument("--live", default=str(ROOT / "live-evidence.json"))
    ap.add_argument("--packet", default=str(ROOT / "packet-evidence.json"))
    ap.add_argument("--baseline", default=str(ROOT / "monitor-baseline.json"))
    ap.add_argument("--alerts", default=str(ROOT / "monitor-alerts.jsonl"))
    ap.add_argument("--report", default=str(ROOT / "monitor-report.txt"))
    args = ap.parse_args()

    baseline_path = Path(args.baseline)
    baseline = json.loads(baseline_path.read_text()) if baseline_path.exists() else None
    mon = Monitor(expected_dns=[x for x in args.expected_dns.split(",") if x] or None,
                  baseline=baseline)

    while True:
        if args.collect:
            subprocess.run([sys.executable, str(ROOT / "collect_live.py")],
                           check=False, capture_output=True)
        event = mon.observe(load_sample(Path(args.live), Path(args.packet)))
        line = report_line(event)
        print(line, flush=True)
        with open(args.report, "a") as fh:
            fh.write(line + "\n")
        if event["kind"] in ("alert", "recovered"):
            with open(args.alerts, "a") as fh:
                fh.write(json.dumps({k: event[k] for k in ("kind", "ts", "reasons")}) + "\n")
        baseline_path.write_text(json.dumps(mon.baseline, indent=2))
        if args.once:
            return 1 if event["kind"].startswith("alert") else 0
        time.sleep(args.interval)


if __name__ == "__main__":
    raise SystemExit(main())
