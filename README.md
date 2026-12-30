# Blood network-map POC

A tiny learning/demo proof of concept, built 2026-12-30, that tracks a
network request hop by hop — like a route on a travel map — using the
[Blood programming language](https://github.com/anomalyco/blood)
(early pre-alpha; tested with Blood 0.0.26).

**Honest scope up front:** this is a demo of an *evidence model*, not a
network tracker product. It does not discover devices on a real network,
it has no vendor adapters, and it does not prove incident-time advantage
over existing tools. See "What it cannot do" and "Benchmark context".

## What it can do

### 1. Synthetic request journey (default mode)

- A synthetic two-site network map: user/device, access point, switch,
  SD-WAN, firewall/NAT, DNS, load balancer, app, DB, identity provider,
  provider cloud. Every edge carries **source, age, confidence,
  coverage, and state** (`Healthy` / `Affected` / `Stale` / `Unknown`).
- One request tracked hop by hop (14 hops, forward + return):
  device → AP → switch → SD-WAN → firewall/NAT → DNS → provider
  (explicit unknown segment) → LB → app → DB → return path.
  Each hop records timestamp, latency, identity (which changes at NAT
  and at the LB), evidence source, confidence, state, and a note.
- A planted partial failure: Site B's DNS resolver cohort returns a
  stale answer (`10.0.9.99` vs intended `10.0.1.10`) while Site A is
  healthy. The program reports affected vs healthy cohorts, the first
  divergence point (hop 6, DNS), the guilty layer, and
  intended vs programmed vs observed state explicitly.
- Unknown never reads as safe. The verdict is one of `FaultFound`,
  `NoFaultWithinCoverage`, or `UnknownInsufficientEvidence`.
- Blood effects model evidence provenance: `diagnose() needs { Evidence }`,
  with synthetic `Evidence.Fault` / `Evidence.Harmless` layers swapped
  in `main` and tests.
- Renders a static visual route map (`map.html`, SVG + hop table).

### 2. Live local collector mode

- `collect_live.py` (Python stdlib only) reads the local machine's
  interfaces/IP/MAC, default routes, existing neighbor cache, resolver
  config, and socket counts; sends DNS lookups and one timed HTTPS
  request to `github.com`; writes `live-evidence.json`.
  Read-only, local machine only, no host/subnet scan, no secrets
  collected (proxy credentials in the environment are never recorded).
- `app/live_main.blood` decodes that JSON and renders the observed
  journey; `render_live_map.py` renders `live-map.html`.
- Live artifacts (`live-evidence.json`, `live-map.html`,
  `live-output.txt`, `live-run-log.txt`) are **git-ignored** because
  they contain local addresses/hostnames.

Verified live run (2026-12-30, on a cloud VM): the collector tracked
the VM-local segment — interface, gateway, resolver answer and timing,
and the HTTPS request (status 200; DNS ~1 ms, TLS ~120 ms, first byte
~645 ms, total ~1003 ms). It correctly identified that egress went
through a configured proxy rather than directly to a GitHub backend,
and returned `UnknownInsufficientEvidence` for everything beyond that
boundary. That is the honest result: local segment tracked, upstream
unknown.

### 3. Wireshark / tshark packet-evidence adapter

- `packet_adapter.py` (stdlib only) parses a tshark `-T json` / `-T ek`
  export **or** a raw pcap into evidence records: 5-tuple flows,
  DNS query/answer actually on the wire, TLS SNI, HTTP Host,
  TCP SYN→SYN-ACK RTT, retransmissions, RSTs, MAC/IP endpoints,
  packet timestamps. Metadata only — payloads are never stored.
- `app/packet_main.blood` renders the request journey from that
  packet evidence.
- `make_synthetic_capture.py` generates a synthetic demo capture plus
  an equivalent tshark-JSON fixture, so the adapter can be tried
  without Wireshark installed. The generated `synthetic.pcap` is
  git-ignored (regenerable; real captures should stay local).

Packet evidence is the strongest "observed" evidence at one capture
point: what the client really sent/received, versus config or intent.
It fits as an adapter feeding the same evidence model.

### 4. Fluctuation monitor + simulation

One run is a snapshot; continuous runs become a baseline.
`monitor.py` (stdlib only) samples live-collector evidence (and fresh
packet evidence when present) every interval, keeps a rolling baseline
(median of the last 30 normal samples), and alerts only on deviation:

- DNS answer outside the expected pool (`--expected-dns`), or the whole
  answer set changing vs the known pool (single-answer CDN rotation
  inside the pool does not alert)
- HTTPS status >= 400
- first-byte or handshake-RTT spike: > 3x baseline median **and**
  > median + floor (500 ms first-byte, 50 ms RTT)
- retransmissions >= 3 or RSTs >= 2 in the sample window
- gateway, resolver, or proxy presence changing vs baseline

State machine `normal -> alert -> recovered`: an alert fires once per
distinct reason set (ongoing repeats are deduplicated), recovery fires
once when samples clear. Alerts append to `monitor-alerts.jsonl`, a
human log goes to `monitor-report.txt`, baseline persists in
`monitor-baseline.json` — all git-ignored (local network details).
Metadata only, no payload, no secrets. Packet evidence older than
10 minutes is ignored so a stale capture cannot fake current RTT.

`simulate_monitor.py` runs the same detector over a deterministic
60-sample timeline (1 sample = 1 minute): normal baseline, harmless
CDN rotation + jitter, a stale-DNS fault with RTT/first-byte spike and
retransmission/RST burst, then recovery. `app/monitor_main.blood`
renders the verdict from `simulation-output.json`.

Verified (2026-12-30): simulation detected the fault at the first
fault sample (detection latency 0 samples), **0 false alerts** during
the harmless phase, fault not missed, recovered 1 sample after the
fault ended. A brief live run on a cloud VM (8 samples, ~6 s apart,
re-collecting each cycle) stayed normal throughout: DNS answer stable,
HTTPS 200 every sample, first-byte fluctuating 294-759 ms without
crossing the spike threshold — i.e. real jitter correctly not alerted.
That live run proves the loop and baseline work on a real network; it
does not prove fault detection on real incidents.

## What it cannot do

- **No real discovery.** Synthetic mode evidence is hardcoded. Live
  mode sees only the local machine. There are no adapters for
  LLDP/MAC/ARP tables, DHCP snooping, RADIUS accounting, WLAN
  controllers, SD-WAN, firewall/NAT logs, DNS logs, LB logs, or cloud
  APIs — that adapter/data-access cost is exactly the unproven part.
- **No visibility beyond a boundary.** NAT/proxy upstream translation,
  provider/ISP/cloud internal hops, load-balancer/backend selection,
  other devices, and return-path hops are explicit unknowns. Packet
  capture proves only the capture point; other segments need
  SPAN/TAP/agent placement, capture privileges, and privacy handling.
  Encrypted payloads stay opaque (ECH can hide TLS SNI).
- **No prevention, no auto-rollback, no product claim.** Advisory
  evidence rendering only.
- **Blood is pre-alpha:** breaking changes before 1.0, ownership-checker
  gaps, unaudited crypto/TLS — not for production (the project's own
  warning).

## Benchmark context (why this is only a POC)

This POC came out of a research thread on universal device/network
tracking. The conclusion of that research: literal "track everything"
is impossible (silent, NAT-hidden, spoofed, MAC-randomised, and
unlogged devices have no evidence to track), existing tools already
cover most slices inside their own boundary, and the only repeating
residual gap is a cross-boundary evidence join (affected vs healthy
cohort, first divergence, intended vs programmed vs observed, identity
across NAT/LB/proxy, freshness/confidence, explicit unknowns).

A blind synthetic benchmark of that evidence-join idea was run with
frozen pass/kill bars and **failed** (2026-12-29): guilty-layer
accuracy tied the baseline (19/20 each), speed was only ~7.5% faster
vs 30% required, cohort quality was worse, and harmless scenarios were
falsely accused 3/10 vs ≤1 allowed. Per the frozen rules the direction
is stop, or narrow to an adapter/report pack — no universal platform.
This POC is a learning demo of the evidence model and of Blood; it
does not revive that direction or prove demand.

## Architecture

```
evidence sources                         Blood program (app/)
----------------                         --------------------
synthetic Evidence layer (Fault|Harmless) --provide--> diagnose() needs { Evidence }
collect_live.py  -> live-evidence.json   --> live_main.blood   (live journey)
tshark/dumpcap   -> tshark JSON / pcap
packet_adapter.py -> packet-evidence.json --> packet_main.blood (packet journey)
                                                      |
                              map (nodes+edges) + journey hops + cohort verdict
                                                      |
                              output.txt -> render_map.py -> map.html
```

Every record carries provenance: source, timestamp/age, confidence,
coverage, state. Missing evidence is `Unknown`, never safe.

## Files

- `app/main.blood` — synthetic map + journey + tests (package `netmap`)
- `app/live_main.blood` — live mode: renders journey from collector JSON
- `app/packet_main.blood` — packet mode: renders journey from packet evidence
- `app/package.blood` — package manifest
- `app/AGENTS.md` — Blood scaffold guidance for coding agents
- `collect_live.py` — read-only local collector (stdlib only)
- `packet_adapter.py` — tshark JSON / pcap → evidence records (stdlib only)
- `make_synthetic_capture.py` — generates synthetic demo capture + fixture
- `tshark-fixture.json` — synthetic tshark `-T json` fixture
- `packet-evidence.json` / `packet-output.txt` — verified packet-mode output
- `monitor.py` / `simulate_monitor.py` — fluctuation monitor + simulation
- `app/monitor_main.blood` — Blood verdict rendering for monitor output
- `simulation-output.txt` / `simulation-output.json` — verified simulation result
- `output.txt` / `map.html` / `run-log.txt` — verified synthetic-mode output
- `render_map.py` / `render_live_map.py` — HTML map renderers
- `.gitignore` — excludes toolchain, caches, live artifacts, raw captures
- `LICENSE` — MIT

## How to run

Blood is early pre-alpha (tested with 0.0.26, linux-x86_64, Clang 23).
Inspect the install script before running it; the tested install used
HTTPS-only downloads with SHA-256 verification fail-closed against
`SHA256SUMS.txt`, archive members inspected before extraction:

```sh
curl -fsSL -o /tmp/blood-install.sh https://blood-lang.org/install.sh
# inspect /tmp/blood-install.sh first, then pin the tested version:
sh /tmp/blood-install.sh --version 0.0.26 --root "$PWD/.blood-toolchain"
export PATH="$PWD/.blood-toolchain/bin:$PATH"
```

Synthetic mode:

```sh
cd app && BLOOD_NO_VERDICT_CACHE=1 blood test && blood check && blood lint \
  && blood run > ../output.txt
cd .. && python3 render_map.py   # regenerates map.html
```

Live local mode (your own machine only):

```sh
python3 collect_live.py
cd app && BLOOD_NO_VERDICT_CACHE=1 blood test \
  && blood run live_main.blood -- ../live-evidence.json > ../live-output.txt
cd .. && python3 render_live_map.py
```

Packet mode, demo (no Wireshark needed):

```sh
python3 make_synthetic_capture.py
python3 packet_adapter.py synthetic.pcap > packet-evidence.json
python3 packet_adapter.py tshark-fixture.json   # same evidence via tshark JSON
cd app && blood run packet_main.blood -- ../packet-evidence.json
```

Packet mode, real capture (own/authorized network only; delete raw
captures afterwards):

```sh
dumpcap -i <iface> -a duration:30 -w /tmp/cap.pcapng
tshark -r /tmp/cap.pcapng -T json > /tmp/cap.json
python3 packet_adapter.py /tmp/cap.json > packet-evidence.json
rm /tmp/cap.pcapng /tmp/cap.json
```

Monitor + simulation:

```sh
python3 simulate_monitor.py            # 60-sample deterministic timeline
cd app && blood run monitor_main.blood -- ../simulation-output.json
cd ..
python3 monitor.py --once              # one sample from evidence files
python3 monitor.py --interval 60 --collect   # continuous, re-collect each cycle
python3 monitor.py --interval 60 --collect --expected-dns 10.0.1.10,10.0.1.11
```

## Verified results (2026-12-30, Blood 0.0.26)

- `BLOOD_NO_VERDICT_CACHE=1 blood test`: **8 passed, 0 failed**
  (partial-failure cohort split; journey hop-by-hop + return path +
  NAT/LB identity + unknown segment; harmless change not flagged;
  unknown ≠ safe; stale-evidence age; live-mode rendering;
  packet-evidence rendering; monitor verdict rendering). `blood check`: ok. `blood lint`: 0 findings.
- Synthetic run: 14-hop journey, first divergence hop 6 DNS
  (Site B stale vs intended), guilty layer DNS, verdict `FaultFound`,
  provider boundary explicit unknown. Regenerated output byte-identical
  across fresh reinstalls.
- Live run: local segment tracked end to end, egress proxy correctly
  identified, HTTPS 200, verdict `UnknownInsufficientEvidence` beyond
  the proxy/provider boundary (summary above; raw artifacts not published).
- Packet demo: 8 packets, 2 flows, 400 ms; stale DNS answer on the
  wire; handshake RTT 16 ms; TLS SNI present; 1 retransmission; 1 RST.
  pcap and tshark-JSON paths agree on core evidence.
- Monitor simulation: 60 samples, fault detected at first fault sample
  (latency 0), 0 false alerts, recovered 1 sample after fault end.
- Monitor live run: 8 samples on a cloud VM, all normal, HTTPS 200,
  first-byte 294-759 ms jitter correctly not alerted (raw artifacts
  git-ignored, identifiers not published).

## Licensing

MIT — see `LICENSE`. Blood itself is MIT-licensed by Anomaly; this POC
is not affiliated with Anomaly. Wireshark/tshark/dumpcap are
GPL-2.0-or-later and are invoked only as **external tools**; this repo
parses their exported JSON/pcap data and contains no GPL code (nothing
copied, linked, or vendored), so the repo stays MIT. Embedding GPL
dissectors or shipping modified Wireshark binaries would trigger GPL
obligations — don't. Alternatives considered: PyShark (MIT wrapper over
tshark; stdlib JSON parsing was enough), Scapy (GPL; not vendored —
synthetic pcap is generated with pure-stdlib `struct`), Zeek (BSD;
best continuous-sensor option later), Suricata (GPL, EVE JSON;
IDS-first), Arkime/ntopng (overkill for a POC).

All addresses/names in published files are synthetic (RFC1918,
TEST-NET documentation ranges, `app.example`). No internal or
production data.
