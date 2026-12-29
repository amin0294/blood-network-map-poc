#!/usr/bin/env python3
"""Generate synthetic.pcap + tshark-fixture.json: same 8-packet scenario.
Site-B client gets stale DNS answer 10.0.9.99 for app.example, connects,
TLS SNI app.example, one retransmission, server RST. Synthetic only."""
import json, struct

CLIENT, RESOLVER, SERVER = "10.20.3.44", "10.20.3.1", "10.0.9.99"
CMAC, GMAC = bytes.fromhex("aabbccddeeff"), bytes.fromhex("001122334455")

def csum(data):
    if len(data) % 2: data += b"\0"
    s = sum(struct.unpack(f">{len(data)//2}H", data))
    while s >> 16: s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF

def frame(src_mac, dst_mac, src, dst, proto, body):
    iph = struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(body), 1, 0x4000, 64, proto, 0)
    iph += bytes(map(int, src.split("."))) + bytes(map(int, dst.split(".")))
    iph = iph[:10] + struct.pack(">H", csum(iph)) + iph[12:]
    return dst_mac + src_mac + struct.pack(">H", 0x0800) + iph + body

def udp(sport, dport, payload):
    return struct.pack(">HHHH", sport, dport, 8 + len(payload), 0) + payload

def tcp(src, dst, sport, dport, seq, ack, flags, payload=b""):
    h = struct.pack(">HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 65535, 0, 0)
    pseudo = bytes(map(int, src.split("."))) + bytes(map(int, dst.split(".")))
    pseudo += struct.pack(">BBH", 0, 6, len(h) + len(payload))
    h = h[:16] + struct.pack(">H", csum(pseudo + h + payload)) + h[18:]
    return h + payload

def dns_name(name):
    return b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\0"

q = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + dns_name("app.example") + struct.pack(">HH", 1, 1)
r = (struct.pack(">HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0) + dns_name("app.example")
     + struct.pack(">HH", 1, 1) + b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4)
     + bytes(map(int, SERVER.split("."))))

def client_hello(sni):
    name = sni.encode()
    ext = struct.pack(">HH", 0, len(name) + 5) + struct.pack(">H", len(name) + 3) + b"\0" + struct.pack(">H", len(name)) + name
    body = b"\x03\x03" + bytes(32) + b"\0" + struct.pack(">H", 2) + b"\x13\x01" + b"\x01\0"
    body += struct.pack(">H", len(ext)) + ext
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs

hello = client_hello("app.example")
# (offset_s, frame, tshark-layers)
spec = [
 (0.000, frame(CMAC, GMAC, CLIENT, RESOLVER, 17, udp(53000, 53, q))),
 (0.007, frame(GMAC, CMAC, RESOLVER, CLIENT, 17, udp(53, 53000, r))),
 (0.010, frame(CMAC, GMAC, CLIENT, SERVER, 6, tcp(CLIENT, SERVER, 51001, 443, 1000, 0, 0x02))),
 (0.026, frame(GMAC, CMAC, SERVER, CLIENT, 6, tcp(SERVER, CLIENT, 443, 51001, 2000, 1001, 0x12))),
 (0.027, frame(CMAC, GMAC, CLIENT, SERVER, 6, tcp(CLIENT, SERVER, 51001, 443, 1001, 2001, 0x10))),
 (0.028, frame(CMAC, GMAC, CLIENT, SERVER, 6, tcp(CLIENT, SERVER, 51001, 443, 1001, 2001, 0x18, hello))),
 (0.180, frame(CMAC, GMAC, CLIENT, SERVER, 6, tcp(CLIENT, SERVER, 51001, 443, 1001, 2001, 0x18, hello))),
 (0.400, frame(GMAC, CMAC, SERVER, CLIENT, 6, tcp(SERVER, CLIENT, 443, 51001, 2001, 1001, 0x14))),
]

with open("synthetic.pcap", "wb") as f:
    f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
    for off, fr in spec:
        f.write(struct.pack("<IIII", 1767225600 + int(off), int(off % 1 * 1e6), len(fr), len(fr)))
        f.write(fr)

meta = [
 ("aa:bb:cc:dd:ee:ff","00:11:22:33:44:55",CLIENT,RESOLVER,"udp",53000,53,{"dns":{"dns.flags.response":"0","dns.qry.name":"app.example"}}),
 ("00:11:22:33:44:55","aa:bb:cc:dd:ee:ff",RESOLVER,CLIENT,"udp",53,53000,{"dns":{"dns.flags.response":"1","dns.qry.name":"app.example","dns.a":[SERVER]}}),
 ("aa:bb:cc:dd:ee:ff","00:11:22:33:44:55",CLIENT,SERVER,"tcp",51001,443,{"_f":0x02,"_seq":1000,"_ack":0,"_len":0}),
 ("00:11:22:33:44:55","aa:bb:cc:dd:ee:ff",SERVER,CLIENT,"tcp",443,51001,{"_f":0x12,"_seq":2000,"_ack":1001,"_len":0}),
 ("aa:bb:cc:dd:ee:ff","00:11:22:33:44:55",CLIENT,SERVER,"tcp",51001,443,{"_f":0x10,"_seq":1001,"_ack":2001,"_len":0}),
 ("aa:bb:cc:dd:ee:ff","00:11:22:33:44:55",CLIENT,SERVER,"tcp",51001,443,{"_f":0x18,"_seq":1001,"_ack":2001,"_len":len(hello),"tls":{"tls.handshake.extensions_server_name":"app.example"}}),
 ("aa:bb:cc:dd:ee:ff","00:11:22:33:44:55",CLIENT,SERVER,"tcp",51001,443,{"_f":0x18,"_seq":1001,"_ack":2001,"_len":len(hello),"tls":{"tls.handshake.extensions_server_name":"app.example"}}),
 ("00:11:22:33:44:55","aa:bb:cc:dd:ee:ff",SERVER,CLIENT,"tcp",443,51001,{"_f":0x14,"_seq":2001,"_ack":1001,"_len":0}),
]
records = []
for (off, fr), (sm, dm, si, di, l4, sp, dp, extra) in zip(spec, meta):
    layers = {"frame":{"frame.time_epoch":str(1767225600+off),"frame.len":str(len(fr))},
              "eth":{"eth.src":sm,"eth.dst":dm}, "ip":{"ip.src":si,"ip.dst":di}}
    if l4 == "udp": layers["udp"] = {"udp.srcport":str(sp),"udp.dstport":str(dp)}
    else: layers["tcp"] = {"tcp.srcport":str(sp),"tcp.dstport":str(dp),
                           "tcp.flags":hex(extra["_f"]),"tcp.seq":str(extra["_seq"]),
                           "tcp.ack":str(extra["_ack"]),"tcp.len":str(extra["_len"])}
    for k, v in extra.items():
        if not k.startswith("_"): layers[k] = v
    records.append({"_source":{"layers":layers}})
json.dump(records, open("tshark-fixture.json","w"), indent=1)
print("wrote synthetic.pcap tshark-fixture.json packets=8")
