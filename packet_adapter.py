#!/usr/bin/env python3
"""Packet-evidence adapter: tshark JSON/EK export OR raw pcap -> evidence JSON.

Metadata only: flows, DNS q/a, TLS SNI, HTTP Host, TCP handshake RTT,
retransmissions, RST. Payload bytes are never stored in output.
Pure stdlib. tshark itself is an external GPL tool invoked by the user;
this adapter only parses its exported JSON (see README licensing note).
"""
import json, struct, sys
from collections import defaultdict

def mac(b): return ":".join(f"{x:02x}" for x in b)
def ip(b): return ".".join(str(x) for x in b)

def parse_dns(p):
    if len(p) < 12: return None
    tid, flags, qd, an = struct.unpack(">HHHH", p[:8])
    off = 12; name = []
    while off < len(p) and p[off]:
        n = p[off]; name.append(p[off+1:off+1+n].decode(errors="replace")); off += n + 1
    off += 5  # root + qtype + qclass
    answers = []
    for _ in range(an):
        if off >= len(p): break
        if p[off] & 0xC0 == 0xC0: off += 2
        else:
            while off < len(p) and p[off]: off += p[off] + 1
            off += 1
        if off + 10 > len(p): break
        rtype, _cls, _ttl, rdlen = struct.unpack(">HHIH", p[off:off+10]); off += 10
        if rtype == 1 and rdlen == 4: answers.append(ip(p[off:off+4]))
        off += rdlen
    return {"txid": tid, "is_response": bool(flags & 0x8000),
            "query": ".".join(name), "answers": answers}

def parse_tls_sni(p):
    # TLS record -> ClientHello -> extensions -> server_name (type 0)
    try:
        if len(p) < 5 or p[0] != 22: return None
        off = 5
        if p[off] != 1: return None  # client_hello
        off += 4 + 2 + 32
        off += 1 + p[off]                      # session id
        off += 2 + struct.unpack(">H", p[off:off+2])[0]  # cipher suites
        off += 1 + p[off]                      # compression
        ext_len = struct.unpack(">H", p[off:off+2])[0]; off += 2
        end = off + ext_len
        while off + 4 <= end:
            etype, elen = struct.unpack(">HH", p[off:off+4]); off += 4
            if etype == 0:
                q = off + 2 + 1  # list len + name type
                nlen = struct.unpack(">H", p[q:q+2])[0]
                return p[q+2:q+2+nlen].decode(errors="replace")
            off += elen
    except Exception:
        return None
    return None

def parse_pcap(path):
    data = open(path, "rb").read()
    magic = data[:4]
    endian = "<" if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
    off, pkts = 24, []
    while off + 16 <= len(data):
        ts, us, caplen, _ = struct.unpack(endian + "IIII", data[off:off+16]); off += 16
        frame = data[off:off+caplen]; off += caplen
        if len(frame) < 14: continue
        pkt = {"ts": ts + us / 1e6, "eth_src": mac(frame[6:12]), "eth_dst": mac(frame[0:6])}
        if struct.unpack(">H", frame[12:14])[0] != 0x0800: pkts.append(pkt); continue
        iph = frame[14:]; ihl = (iph[0] & 0xF) * 4
        pkt.update(ip_src=ip(iph[12:16]), ip_dst=ip(iph[16:20]), proto=iph[9],
                   ttl=iph[8], length=struct.unpack(">H", iph[2:4])[0])
        body = iph[ihl:]
        if pkt["proto"] == 17 and len(body) >= 8:
            pkt.update(sport=struct.unpack(">H", body[0:2])[0],
                       dport=struct.unpack(">H", body[2:4])[0], l4="udp")
            if 53 in (pkt["sport"], pkt["dport"]): pkt["dns"] = parse_dns(body[8:])
        elif pkt["proto"] == 6 and len(body) >= 20:
            doff = (body[12] >> 4) * 4
            pkt.update(sport=struct.unpack(">H", body[0:2])[0],
                       dport=struct.unpack(">H", body[2:4])[0], l4="tcp",
                       seq=struct.unpack(">I", body[4:8])[0],
                       ack=struct.unpack(">I", body[8:12])[0], flags=body[13],
                       payload_len=len(body) - doff)
            payload = body[doff:]
            if payload:
                pkt["tls_sni"] = parse_tls_sni(payload)
                if payload[:4] in (b"GET ", b"POST", b"HEAD"):
                    for line in payload.split(b"\r\n"):
                        if line.lower().startswith(b"host:"):
                            pkt["http_host"] = line[5:].strip().decode(errors="replace")
        pkts.append(pkt)
    return pkts

def _first(v): return v[0] if isinstance(v, list) else v

def parse_tshark_json(path):
    """Accept `tshark -T json` array or `-T ek` NDJSON."""
    text = open(path).read().strip()
    if text.startswith("["):
        records = [r.get("_source", {}).get("layers", {}) for r in json.loads(text)]
    else:
        records = []
        for line in text.splitlines():
            obj = json.loads(line)
            if "layers" in obj: records.append(obj["layers"])
    pkts = []
    for L in records:
        def g(proto, field):
            v = L.get(proto, {}).get(field)
            return _first(v) if v is not None else None
        pkt = {"ts": float(g("frame", "frame.time_epoch") or 0),
               "eth_src": g("eth", "eth.src"), "eth_dst": g("eth", "eth.dst"),
               "ip_src": g("ip", "ip.src"), "ip_dst": g("ip", "ip.dst"),
               "length": int(g("frame", "frame.len") or 0)}
        if "udp" in L:
            pkt.update(l4="udp", sport=int(g("udp", "udp.srcport")), dport=int(g("udp", "udp.dstport")))
        if "tcp" in L:
            flags = int(g("tcp", "tcp.flags"), 16) if str(g("tcp", "tcp.flags")).startswith("0x") else int(g("tcp", "tcp.flags") or 0)
            pkt.update(l4="tcp", sport=int(g("tcp", "tcp.srcport")), dport=int(g("tcp", "tcp.dstport")),
                       seq=int(g("tcp", "tcp.seq") or 0), ack=int(g("tcp", "tcp.ack") or 0),
                       flags=flags, payload_len=int(g("tcp", "tcp.len") or 0))
        if "dns" in L:
            answers = L["dns"].get("dns.a") or []
            pkt["dns"] = {"is_response": str(g("dns", "dns.flags.response")) in ("1", "True"),
                          "query": g("dns", "dns.qry.name"),
                          "answers": answers if isinstance(answers, list) else [answers]}
        sni = g("tls", "tls.handshake.extensions_server_name")
        if sni: pkt["tls_sni"] = sni
        host = g("http", "http.host")
        if host: pkt["http_host"] = host
        pkts.append(pkt)
    return pkts

def build_evidence(pkts, source):
    pkts = sorted(pkts, key=lambda p: p["ts"])
    t0 = pkts[0]["ts"] if pkts else 0
    flows, dns_events, syn = {}, [], {}
    retrans = rst = 0; seen_seq = set(); rtts = []; sni = []; http_hosts = []
    for p in pkts:
        if p.get("ip_src"):
            key = tuple(sorted([(p["ip_src"], p.get("sport")), (p["ip_dst"], p.get("dport"))])) + (p.get("l4"),)
            f = flows.setdefault(key, {"a": f"{key[0][0]}:{key[0][1]}", "b": f"{key[1][0]}:{key[1][1]}",
                                       "proto": p.get("l4"), "packets": 0, "bytes": 0,
                                       "first_ms": round((p["ts"]-t0)*1000, 1), "last_ms": 0})
            f["packets"] += 1; f["bytes"] += p.get("length", 0)
            f["last_ms"] = round((p["ts"]-t0)*1000, 1)
        if p.get("dns"):
            dns_events.append({"t_ms": round((p["ts"]-t0)*1000, 1), **p["dns"],
                               "server": p["ip_src"] if p["dns"]["is_response"] else p["ip_dst"]})
        if p.get("tls_sni"): sni.append(p["tls_sni"])
        if p.get("http_host"): http_hosts.append(p["http_host"])
        if p.get("l4") == "tcp":
            flags = p.get("flags", 0)
            if flags & 0x02 and not flags & 0x10: syn[(p["ip_src"], p["sport"])] = p["ts"]
            if flags & 0x12 == 0x12 and (p["ip_dst"], p["dport"]) in syn:
                rtts.append(round((p["ts"] - syn[(p["ip_dst"], p["dport"])]) * 1000, 1))
            if flags & 0x04: rst += 1
            if p.get("payload_len", 0) > 0:
                k = (p["ip_src"], p["sport"], p["seq"])
                if k in seen_seq: retrans += 1
                seen_seq.add(k)
    endpoints = sorted({f"{p.get('eth_src')} {p.get('ip_src')}" for p in pkts if p.get("ip_src")} |
                       {f"{p.get('eth_dst')} {p.get('ip_dst')}" for p in pkts if p.get("ip_dst")})
    ev = {"source": source, "capture_point": "single local capture point only",
          "packets": len(pkts), "duration_ms": round((pkts[-1]["ts"]-t0)*1000, 1) if pkts else 0,
          "endpoints_mac_ip": endpoints, "flows": list(flows.values()),
          "dns_events": dns_events, "tls_sni": sorted(set(sni)),
          "http_hosts": sorted(set(http_hosts)),
          "tcp_handshake_rtt_ms": rtts, "tcp_retransmissions": retrans, "tcp_rst": rst,
          "unknowns": ["hops beyond capture point (NAT/provider/LB/backend) not visible",
                       "encrypted payload content not inspected or stored",
                       "devices not passing this capture point are invisible; SPAN/TAP needed elsewhere"]}
    dns_ans = next((a for e in dns_events for a in e["answers"]), "")
    ev["blood_summary"] = {
        "source": source, "packets": len(pkts), "flows": len(flows),
        "duration_ms": int(ev["duration_ms"]),
        "dns_query": dns_events[0]["query"] if dns_events else "",
        "dns_answer": dns_ans,
        "tls_sni": ev["tls_sni"][0] if ev["tls_sni"] else "",
        "http_host": ev["http_hosts"][0] if ev["http_hosts"] else "",
        "handshake_rtt_ms": int(rtts[0]) if rtts else 0,
        "retransmissions": retrans, "rst_count": rst,
        "endpoints": endpoints, "unknowns": ev["unknowns"]}
    return ev

if __name__ == "__main__":
    path = sys.argv[1]
    pkts = parse_tshark_json(path) if path.endswith((".json", ".ek", ".ndjson")) else parse_pcap(path)
    print(json.dumps(build_evidence(pkts, f"packet-adapter:{path}"), indent=2))
