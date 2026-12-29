#!/usr/bin/env python3
"""Read-only live evidence collector for this VM only.

Scope guardrails:
- Reads this VM's interfaces/routes/neighbor cache/resolver config/socket counts.
- Sends one DNS lookup set and one HTTPS request to github.com.
- Does not scan hosts/subnets or enumerate other devices. The neighbor table is
  the kernel's existing cache only.
- Writes live-evidence.json beside this script. No secrets are collected.
"""

from __future__ import annotations

import json
import re
import os
import shutil
import socket
import subprocess
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "live-evidence.json"
TARGET = "github.com"


def now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def run(cmd: list[str], timeout: float = 10.0) -> dict:
    started = time.perf_counter()
    try:
        p = subprocess.run(cmd, text=True, capture_output=True, timeout=timeout, check=False)
        return {
            "cmd": cmd,
            "exit_code": p.returncode,
            "stdout": p.stdout.strip(),
            "stderr": p.stderr.strip(),
            "elapsed_ms": round((time.perf_counter() - started) * 1000, 3),
            "timestamp": now(),
        }
    except Exception as exc:  # collector must record failure as unknown evidence
        return {
            "cmd": cmd,
            "exit_code": None,
            "stdout": "",
            "stderr": f"{type(exc).__name__}: {exc}",
            "elapsed_ms": round((time.perf_counter() - started) * 1000, 3),
            "timestamp": now(),
        }


def parse_json_stdout(result: dict, default):
    try:
        return json.loads(result["stdout"]) if result["stdout"] else default
    except json.JSONDecodeError:
        return default


def evidence(source: str, confidence: int, coverage: str, state: str = "Healthy") -> dict:
    return {
        "source": source,
        "timestamp": now(),
        "confidence_pct": confidence,
        "coverage": coverage,
        "state": state,
    }


def main() -> None:
    collected_at = now()

    addr_r = run(["ip", "-json", "addr", "show"])
    link_r = run(["ip", "-json", "link", "show"])
    route4_r = run(["ip", "-json", "route", "show", "default"])
    route6_r = run(["ip", "-6", "-json", "route", "show", "default"])
    neigh_r = run(["ip", "-json", "neigh", "show"])

    addrs = parse_json_stdout(addr_r, [])
    links = parse_json_stdout(link_r, [])
    routes4 = parse_json_stdout(route4_r, [])
    routes6 = parse_json_stdout(route6_r, [])
    neighbors = parse_json_stdout(neigh_r, [])

    link_by_name = {x.get("ifname"): x for x in links if isinstance(x, dict)}
    interfaces = []
    for item in addrs:
        if not isinstance(item, dict):
            continue
        name = item.get("ifname", "unknown")
        link = link_by_name.get(name, {})
        addresses = []
        for a in item.get("addr_info", []):
            if isinstance(a, dict) and a.get("local"):
                addresses.append(
                    {
                        "family": a.get("family"),
                        "address": a.get("local"),
                        "prefixlen": a.get("prefixlen"),
                        "scope": a.get("scope"),
                    }
                )
        interfaces.append(
            {
                "name": name,
                "state": item.get("operstate") or link.get("operstate"),
                "mac": item.get("address") or link.get("address"),
                "mtu": item.get("mtu") or link.get("mtu"),
                "addresses": addresses,
                **evidence("ip -json addr/link show", 100, "this VM only"),
            }
        )

    default4 = routes4[0] if routes4 and isinstance(routes4[0], dict) else {}
    default6 = routes6[0] if routes6 and isinstance(routes6[0], dict) else {}
    gateway4 = default4.get("gateway", "unknown")
    gateway6 = default6.get("gateway", "unknown")
    egress_iface = default4.get("dev") or default6.get("dev") or "unknown"
    egress = next((x for x in interfaces if x["name"] == egress_iface), {})
    egress_ipv4 = next(
        (a["address"] for a in egress.get("addresses", []) if a.get("family") == "inet"),
        "unknown",
    )
    egress_ipv6 = next(
        (
            a["address"]
            for a in egress.get("addresses", [])
            if a.get("family") == "inet6" and a.get("scope") == "global"
        ),
        "unknown",
    )

    neighbor_rows = []
    for n in neighbors:
        if not isinstance(n, dict):
            continue
        neighbor_rows.append(
            {
                "address": n.get("dst"),
                "device": n.get("dev"),
                "mac": n.get("lladdr"),
                "neighbor_state": n.get("state"),
                **evidence(
                    "ip -json neigh show (existing kernel cache; no scan)",
                    80,
                    "cached neighbors only",
                ),
            }
        )

    resolv_path = Path("/etc/resolv.conf")
    nameservers: list[str] = []
    resolver_options: list[str] = []
    if resolv_path.exists():
        for raw in resolv_path.read_text(errors="replace").splitlines():
            line = raw.strip()
            if line.startswith("nameserver "):
                nameservers.append(line.split(maxsplit=1)[1])
            elif line.startswith("options "):
                resolver_options.append(line.split(maxsplit=1)[1])

    dns_results = {}
    for qtype in ("A", "AAAA"):
        r = run(
            ["dig", "+time=3", "+tries=1", TARGET, qtype],
            timeout=8,
        )
        answers = []
        query_ms = None
        server = None
        for line in r["stdout"].splitlines():
            if line.startswith(";; Query time:"):
                m = re.search(r"Query time:\s*(\d+)\s*msec", line)
                query_ms = int(m.group(1)) if m else None
            elif line.startswith(";; SERVER:"):
                server = line.split(":", 1)[1].strip()
            elif line and not line.startswith(";"):
                parts = line.split()
                if len(parts) >= 5 and parts[3] == qtype:
                    answers.append(
                        {"name": parts[0], "ttl": int(parts[1]), "type": parts[3], "value": parts[4]}
                    )
        dns_results[qtype] = {
            "answers": answers,
            "query_time_ms": query_ms,
            "server": server,
            "elapsed_ms": r["elapsed_ms"],
            "exit_code": r["exit_code"],
            "stderr": r["stderr"],
            **evidence(f"dig {TARGET} {qtype}", 95 if answers else 0, "configured resolver answer"),
            "state": "Healthy" if answers else "Unknown",
        }

    curl_format = json.dumps(
        {
            "http_code": "%{http_code}",
            "remote_ip": "%{remote_ip}",
            "remote_port": "%{remote_port}",
            "local_ip": "%{local_ip}",
            "local_port": "%{local_port}",
            "scheme": "%{scheme}",
            "http_version": "%{http_version}",
            "ssl_verify_result": "%{ssl_verify_result}",
            "time_namelookup_s": "%{time_namelookup}",
            "time_connect_s": "%{time_connect}",
            "time_appconnect_s": "%{time_appconnect}",
            "time_pretransfer_s": "%{time_pretransfer}",
            "time_starttransfer_s": "%{time_starttransfer}",
            "time_total_s": "%{time_total}",
            "size_download_bytes": "%{size_download}",
        }
    )
    proxy_env_name = next((k for k in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy") if os.environ.get(k)), None)
    proxy_url = urlparse(os.environ.get(proxy_env_name, "")) if proxy_env_name else None
    proxy = {
        "configured": bool(proxy_env_name),
        "env_var": proxy_env_name,
        "scheme": proxy_url.scheme if proxy_url else None,
        "host_present": bool(proxy_url and proxy_url.hostname),
        "port": proxy_url.port if proxy_url else None,
        "credentials_present": bool(proxy_url and (proxy_url.username or proxy_url.password)),
        "credentials_recorded": False,
        **evidence("proxy environment variable names/URL structure (credentials omitted)", 100, "local process environment"),
    }
    curl_r = run(
        [
            "curl",
            "--silent",
            "--show-error",
            "--location",
            "--max-redirs",
            "3",
            "--connect-timeout",
            "5",
            "--max-time",
            "12",
            "--output",
            "/dev/null",
            "--write-out",
            curl_format,
            f"https://{TARGET}/",
        ],
        timeout=15,
    )
    curl_raw = parse_json_stdout(curl_r, {})
    def as_float(v):
        try:
            return float(v)
        except (TypeError, ValueError):
            return None

    def as_int(v):
        try:
            return int(float(v))
        except (TypeError, ValueError):
            return None

    https = {
        "url": f"https://{TARGET}/",
        "status": as_int(curl_raw.get("http_code")),
        "connection_remote_ip": curl_raw.get("remote_ip") or "unknown",
        "connection_remote_role": "configured egress proxy endpoint" if proxy["configured"] else "target endpoint",
        "connection_remote_port": as_int(curl_raw.get("remote_port")),
        "local_ip": curl_raw.get("local_ip") or "unknown",
        "local_port": as_int(curl_raw.get("local_port")),
        "scheme": curl_raw.get("scheme"),
        "http_version": curl_raw.get("http_version"),
        "ssl_verify_result": as_int(curl_raw.get("ssl_verify_result")),
        "timing_ms": {
            "dns": round((as_float(curl_raw.get("time_namelookup_s")) or 0) * 1000, 3),
            "tcp_connect_cumulative": round((as_float(curl_raw.get("time_connect_s")) or 0) * 1000, 3),
            "tls_appconnect_cumulative": round(
                (as_float(curl_raw.get("time_appconnect_s")) or 0) * 1000, 3
            ),
            "pretransfer_cumulative": round(
                (as_float(curl_raw.get("time_pretransfer_s")) or 0) * 1000, 3
            ),
            "first_byte_cumulative": round(
                (as_float(curl_raw.get("time_starttransfer_s")) or 0) * 1000, 3
            ),
            "total": round((as_float(curl_raw.get("time_total_s")) or 0) * 1000, 3),
        },
        "size_download_bytes": as_int(curl_raw.get("size_download_bytes")),
        "exit_code": curl_r["exit_code"],
        "stderr": curl_r["stderr"],
        **evidence("curl timed HTTPS request", 95 if curl_r["exit_code"] == 0 else 0, "one request to github.com"),
        "state": "Healthy" if curl_r["exit_code"] == 0 and as_int(curl_raw.get("http_code")) else "Unknown",
    }

    traceroute_bin = shutil.which("traceroute") or shutil.which("mtr") or shutil.which("tracepath")
    if traceroute_bin:
        # Explicitly requested only when a tool exists. Short, bounded path probe.
        if Path(traceroute_bin).name == "mtr":
            cmd = [traceroute_bin, "--report", "--report-cycles", "1", "--max-ttl", "20", TARGET]
        elif Path(traceroute_bin).name == "tracepath":
            cmd = [traceroute_bin, "-m", "20", TARGET]
        else:
            cmd = [traceroute_bin, "-n", "-w", "1", "-q", "1", "-m", "20", TARGET]
        tr = run(cmd, timeout=25)
        traceroute = {
            "available": True,
            "tool": traceroute_bin,
            "exit_code": tr["exit_code"],
            "output": tr["stdout"],
            "stderr": tr["stderr"],
            "elapsed_ms": tr["elapsed_ms"],
            **evidence("traceroute/mtr bounded path probe", 60, "ICMP/UDP-visible hops only"),
            "state": "Healthy" if tr["stdout"] else "Unknown",
        }
    else:
        traceroute = {
            "available": False,
            "tool": None,
            "output": "",
            **evidence("tool availability check", 0, "none", "Unknown"),
            "state": "Unknown",
            "unknown_reason": "traceroute, mtr and tracepath are not installed; intermediate hops unknown",
        }

    ss_r = run(["ss", "-H", "-tun"], timeout=10)
    ss_summary_r = run(["ss", "-s"], timeout=10)
    socket_rows = [line.split() for line in ss_r["stdout"].splitlines() if line.strip()]
    by_protocol = Counter(row[0] for row in socket_rows if row)
    by_state = Counter(row[1] for row in socket_rows if len(row) > 1)
    sockets = {
        "total": len(socket_rows),
        "by_protocol": dict(sorted(by_protocol.items())),
        "by_state": dict(sorted(by_state.items())),
        "established": by_state.get("ESTAB", 0),
        "listening": by_state.get("LISTEN", 0),
        "udp_unconnected": by_state.get("UNCONN", 0),
        "summary_output": ss_summary_r["stdout"],
        "exit_code": ss_r["exit_code"],
        **evidence("ss -H -tun (counts only; endpoints/processes omitted)", 100, "this VM sockets"),
    }

    unknowns = [
        "NAT/proxy upstream translation after the egress proxy is unknown (no proxy/NAT log access)",
        "Provider/ISP/cloud internal hops are unknown",
        "GitHub load-balancer/backend selection is unknown",
        "Other devices on any upstream network are invisible; no scan was performed",
        "Return-path hops are not directly observed; only the completed HTTPS response is observed",
    ]
    if not traceroute["available"]:
        unknowns.append(traceroute["unknown_reason"])
    if not neighbor_rows:
        unknowns.append("Neighbor cache had no entries at collection time")

    dns_answers = [a["value"] for a in dns_results["A"]["answers"]]
    dns_answers += [a["value"] for a in dns_results["AAAA"]["answers"]]

    summary = {
        "collected_at": collected_at,
        "hostname": socket.gethostname(),
        "interface_name": egress_iface,
        "interface_mac": egress.get("mac") or "unknown",
        "ipv4": egress_ipv4,
        "ipv6": egress_ipv6,
        "gateway4": gateway4,
        "gateway6": gateway6,
        "resolver": nameservers[0] if nameservers else "unknown",
        "dns_answers": dns_answers,
        "dns_query_ms": dns_results["A"]["query_time_ms"] or 0,
        "https_status": https["status"] or 0,
        "https_connection_remote_ip": https["connection_remote_ip"],
        "https_connection_remote_port": https["connection_remote_port"] or 0,
        "proxy_configured": proxy["configured"],
        "https_local_ip": https["local_ip"],
        "https_local_port": https["local_port"] or 0,
        "https_dns_ms": round(https["timing_ms"]["dns"]),
        "https_connect_ms": round(https["timing_ms"]["tcp_connect_cumulative"]),
        "https_tls_ms": round(https["timing_ms"]["tls_appconnect_cumulative"]),
        "https_first_byte_ms": round(https["timing_ms"]["first_byte_cumulative"]),
        "https_total_ms": round(https["timing_ms"]["total"]),
        "socket_total": sockets["total"],
        "socket_established": sockets["established"],
        "socket_listening": sockets["listening"],
        "neighbor_count": len(neighbor_rows),
        "traceroute_state": "observed" if traceroute["available"] and traceroute["output"] else "unknown",
        "unknowns": unknowns,
    }

    document = {
        "schema": "blood-network-map-live-evidence/v1",
        "collected_at": collected_at,
        "scope": "local VM only; read-only local state plus DNS/HTTPS to github.com; no host/subnet scan",
        "hostname": socket.gethostname(),
        "interfaces": interfaces,
        "default_routes": {
            "ipv4": {**default4, **evidence("ip -json route show default", 100, "this VM routing table")},
            "ipv6": {**default6, **evidence("ip -json route show default v6", 100, "this VM routing table")},
        },
        "neighbors_cached_only": neighbor_rows,
        "resolver_config": {
            "nameservers": nameservers,
            "options": resolver_options,
            **evidence("/etc/resolv.conf", 100, "this VM resolver configuration"),
        },
        "dns": dns_results,
        "egress_proxy": proxy,
        "https": https,
        "traceroute": traceroute,
        "sockets": sockets,
        "unknowns": unknowns,
        "blood_summary": summary,
    }
    OUT.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")
    print(f"wrote {OUT}")
    print(json.dumps(summary, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
