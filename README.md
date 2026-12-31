# PCAP Investigation Workbench

**Demo (real terminal run, 14 s):** a synthetic capture is generated locally, then the workbench decodes it, summarizes the flows, and flags one source sending SYNs to ten ports as a possible port scan.

https://github.com/user-attachments/assets/90acf947-1087-46e0-91a0-aca2781d6522

Offline Python analysis of **classic PCAP and PCAPNG** captures. It summarizes directional IPv4/IPv6 TCP/UDP flows, counts DNS questions, and flags a source sending TCP SYN packets to many ports on one target within a time window. It reads a file; it never captures live traffic, sends packets, probes hosts or contacts servers.

This is a working investigation starter inspired by offline network-analysis tools, **not a Zeek replacement**, intrusion-prevention system or confirmed-attack detector. [Zeek's official guide](https://docs.zeek.org/en/master/quickstart.html) describes its broader offline-PCAP workflow. The [classic-PCAP format reference](https://wiki.wireshark.org/Development/LibpcapFileFormat) explains capture headers and record framing.

**Status:** complete for its stated scope: an offline investigation starter, not a Zeek replacement or an intrusion-detection system.
**Stack:** Python 3.10+ standard library only. No third-party packages, no live capture, no network calls.
**Tests:** 143 unit tests (128 on the workbench, 9 on the Zeek conn.log import,
6 safe-capture fixtures). CI runs them on Ubuntu 24.04 and Windows 2022 across
Python 3.10-3.13, green on main.

## Windows quick start

Requires Python 3.10+; no external Python packages, paid tools, administrator rights, Linux or WSL needed for this milestone.

```bat
git clone https://github.com/ar-yan9/pcap-workbench.git
cd pcap-workbench
py -3.11 -m unittest -v
py -3.11 make_demo.py demo.pcap
py -3.11 make_demo.py demo.pcapng --pcapng
py -3.11 workbench.py demo.pcap
py -3.11 workbench.py demo.pcap --format json
```

On Linux/macOS, replace `py -3.11` with `python3`. If `demo.pcap` already exists, use a new filename. The generator deliberately refuses to overwrite any existing file or symlink.

Expected demo: **13 decoded packets**, **12 TCP + 1 UDP**, **1 DNS question**, and **1 possible-port-scan alert**. At default settings the alert triggers on the tenth distinct destination port. Its evidence is capture packet numbers 1-10. All packets are generated locally with documentation-only addresses and `demo.test`; no real traffic is included or sent.

Exit codes: **0** = no heuristic alerts in the decoded scope; **1** = review alerts; **2** = unsupported header, invalid settings, unavailable input or an incomplete file/limit notice. `--fail-on any|low|medium|high|critical|none` decides which alerts count: the default `any` fails on the first one, a severity name fails only from that level up, and `none` prints the report without failing on alerts at all. Skipped protocol counts remain in the report; a zero exit does not mean a capture is safe or completely decoded.

## What works now

- Classic PCAP version 2.4, Ethernet link type 1; little/big endian and micro/nanosecond timestamp formats.
- PCAPNG major version 1: all sections, each with its own byte order and interface table; Ethernet interfaces and Enhanced Packet Blocks with micro/nanosecond timestamps; little/big endian. Simple Packet Blocks carry no timestamps and are skipped with a notice, as are name-resolution, statistics and unknown block types. Packet numbers stay continuous across sections, so evidence references still point at one capture.
- Ethernet IPv4/IPv6 with up to two VLAN tags; complete unfragmented TCP/UDP packets. IPv6 extension headers are intentionally skipped.
- Directional five-tuple flows (source/target address, source/target port, protocol), packet counts and IPv4/IPv6 byte counts. Top 20 by bytes.
- All questions in each DNS query message to UDP destination port 53, including compression-pointer names decoded with loop and hop caps; top 20 query-name/type counts. Names are pseudonymized, not printed.
- Inclusive sliding-window TCP SYN-without-ACK rule: at least 10 distinct destination ports from one source to one target within 60 seconds, by default. Retransmissions to the same port do not increase the distinct-port count.
- JSON/text reports, parser bounds, packet-number evidence and generic error messages.
- ICMPv4 and ICMPv6 counted as their own protocols with message-type counts
  (echo request/reply, destination unreachable, time exceeded, packet too big,
  other). They make no flow because they have no ports, but a scan answered by
  unreachable replies is now visible instead of being folded into
  "unsupported-transport".
- Bidirectional conversation summaries that pair reversed five-tuples: per-conversation packet/byte counts per direction, initiator side and one-way (unanswered) flags.
- The text report names the ICMP message types it saw, busiest first, so a
  scan answered by unreachable replies reads as that instead of a count.
- The text report lists the top five conversations with their per-direction
  packet and byte counts and a one-way marker, so the terminal output says what
  the capture actually contained instead of only how much of it there was.
- An HTML report: `--format html` prints one self-contained page with the
  summary, alerts, top flows, hosts and conversations, no external CSS, scripts or
  assets, and every value escaped. It is meant to be mailed or attached, so it
  carries the same per-report pseudonyms and no raw addresses. The summary rows
  carry the same facts as the text report, including the capture span, the TCP
  flags and the ICMP types, so the page and the terminal do not disagree.
- A Markdown report: `--format md` prints the same report as GitHub-flavoured
  tables, so a finding can be pasted into a ticket or an issue without a
  screenshot. Pipes inside a value are escaped, because one stray pipe would
  shift every later cell.
- The port-scan rule now runs on Zeek conn.log reports too: the same sliding
  window over connection timestamps, counting distinct responder ports per
  originator/target pair, with the connection uids as evidence. A log cannot
  show SYN flags, so a pair that talks to many ports is reported whether or not
  those connections completed, and the report scope says so.
- `--fail-on any|low|medium|high|critical|none` (default any) picks the bar for
  the exit code, so a batch run over many captures can report a medium port
  scan without the caller treating it as a failure, while a run that could not
  read its input still exits 2. An alert whose severity the tool does not know
  never clears a bar; that is a rule to fix, not a finding to trust.
- A per-host table in every report: each host's packets and bytes, how many
  destination ports it contacted, how many source ports it served, and how many
  peers it talked to. A flow list answers "what talked"; this answers "who was
  busy", which is the first question about an unfamiliar capture, and keeping
  contacted and served ports apart stops a server and a scanner from looking
  alike. Hosts are pseudonymized like everything else and cut to `--top`.
- `--sort bytes|packets` (default bytes) ranks the top flows by IP bytes or by
  packet count, and the choice is recorded under `settings.sort_by`; a small
  chatty flow and a big quiet one are different findings.
- `--top N` (1-100, default 20) controls how many top flows, conversations and
  DNS names a report lists, and the value it used is recorded under
  `settings.top` so a trimmed report is not mistaken for a short capture. The
  DNS names are printed as their own list in the text report and their own
  table in the HTML and Markdown reports; before this they were counted and
  collected but never shown, which made `--top`'s promise about DNS names
  untrue.
- A timeline in every report: when each alert fired and when each top flow
  first appeared, oldest first, so an investigation reads forwards instead of
  reconstructing the order from separate tables. The text report prints the
  first ten events; the HTML and Markdown reports carry all of them, and the
  JSON report carries the same list under `timeline` so a client does not have
  to rebuild it.
- Capture span in every report: first and last decoded packet time, the
  duration they cover and the packet rate, printed as their own line and kept
  under `stats.first_packet`, `stats.last_packet`, `stats.duration_seconds` and
  `stats.packets_per_second`. A five-minute capture with 40 packets and a
  five-second one with 40 packets are different investigations.
- TCP flag counts per report: how many TCP packets carried SYN, SYN-ACK, FIN,
  RST, PSH or URG, printed as their own line in the text report and kept under
  `stats.tcp_flags` in JSON. A scan answered with resets or a teardown storm is
  now visible in the report instead of only in flow counts.

```bat
py -3.11 workbench.py demo.pcap --ports 15
py -3.11 workbench.py demo.pcap --window 5
py -3.11 workbench.py "C:\captures\authorized.pcap" --max-packets 100000 --max-bytes 67108864
```

The first two commands produce no scan alert for the demo. This is a threshold demonstration, not an accuracy benchmark. Reports print per-run keyed HMAC labels instead of raw IPs and DNS names. Labels correlate within a report and change across runs. No payload bytes or MAC addresses are exported. Ports, counts, timestamps and evidence numbers can still be sensitive: **pseudonymization is not anonymization**. Keep real captures and reports private.

## Zeek conn.log import

`zeek_conn.py` reads a Zeek `conn.log` into the same directional-flow shape the
capture path builds, so a log and a capture can be looked at the same way:

```python
import zeek_conn
flows, skipped = zeek_conn.conn_flows(open('conn.log').read())
zeek_conn.summary(open('conn.log').read())
```

- Columns are read from the `#fields` header, never assumed by position, so a
  Zeek version or site config that orders them differently still reads
  correctly; the `#separator` line is honoured
- `-` (Zeek's unset value) becomes 0 rather than an error, and a row whose
  column count does not match the header is skipped and counted, never
  half-read
- One connection is two directional flows, and a connection nobody answered
  keeps its empty direction, because that is the interesting case
- `summary()` returns counts only - connections, protocols, packets, bytes,
  unparsed lines - with no addresses or ports, so it can be shared when the
  flows themselves cannot

It is both a library and a `workbench.py` subcommand:

```bat
py -3.11 workbench.py --zeek-conn conn.log
py -3.11 workbench.py --zeek-conn conn.log --format json
```

A log report says `source: zeek-conn` and counts connections, packets and bytes;
it deliberately does not reuse the capture report's "decoded packets" wording,
because a log gives connections and calling them decoded would be a claim nobody
could check. Addresses are pseudonymized with the same per-report scheme as the
capture path. The port-scan rule is not applied to logs yet, so a log report
never carries an alert, and it does not read `conn.log` variants that rename the
columns. Reading a Zeek log is not evidence that a capture was decoded: nothing
here checksums, reassembles or resolves anything.

## Coverage and honest limits

Linux cooked capture, raw-IP link types, ARP, IPv4/IPv6 fragments, IPv6 extension headers and jumbo payloads, TCP stream reassembly, TCP DNS, encrypted-DNS interpretation, extended-label (0x40/0x80) DNS names and HTTP/TLS parsing are unsupported. DNS messages declaring more than 64 questions have the rest ignored; questions that stop parsing mid-message still count the ones decoded. PCAPNG support is limited to major version 1, Ethernet link type 1 and micro/nanosecond timestamp resolution; interfaces with other link types or timestamp bases have their packets skipped with notices. A later section declaring another major version, or anything past 4096 sections, stops the read with a notice while keeping the packets decoded so far. Unsupported/malformed packets are counted by reason. ICMP is counted by type name only: codes, payload bytes and quoted inner packets
are not exported, and ICMP never contributes a flow or a conversation. Checksums are not validated. TCP flags describe observed packets, not successful connections. A burst is alerted once, not once per pair per report: a second burst whose
packets all arrive after the earlier burst has left the window gets its own
alert and its own evidence.

Snap-length truncation counts are visible. Packets too short for their advertised IPv4/IPv6 size are skipped; malformed record framing stops analysis with a notice. Default input bounds are 100,000 records and 64 MiB of consumed record data including headers. Declared snap length is capped at 16 MiB. Valid records/events are held in memory for sorting, so this is not a large-capture streaming engine. Top-20 displays do not show every flow/query, though total counts are reported.

Shared NAT, monitoring software and legitimate administration can resemble scans. Distributed, slow, UDP and non-SYN scans can evade this rule. It does not infer malware, exfiltration, exploit success or a person's identity. Review evidence locally before taking any action.

Only analyze captures you own, are authorized to inspect, or that were intentionally released as safe training data. Never sniff someone else's network or publish real captures, identities or findings. No external practice capture is bundled in v1.

## Tests and next milestones

143 tests cover all four classic file magic variants, PCAPNG endian/timestamp variants, multi-section captures (byte-order changes, per-section interface tables, malformed or unsupported later sections) and block handling, VLANs, IPv4/IPv6, IPv6 extension/fragment skips, malformed framing/transport headers, DNS bounds, compression pointers/loops/hop caps, multi-question messages, resource limits, redaction, port thresholds, inclusive windows, repeated ports, SYN/ACK exclusion, ICMPv4/ICMPv6 type counts and malformed ICMP, Zeek conn.log field-name reading, unset values, skipped rows and the --zeek-conn CLI path, conversation pairing, one-way detection, initiator sides, exit states and overwrite protection, and the ordinary-traffic fixtures the scan rule must stay quiet on. A second scan burst, arriving after every packet of the first has left the window, is its own alert with its own evidence. CI runs on Windows 2022 and Ubuntu 24.04 with Python 3.10-3.13.

Known safe capture fixtures are in place: `test_safe_fixtures.py` builds the ordinary
traffic shapes a scan rule must never fire on - one client repeating one service, a
server answering many clients, DNS lookups alone, one client visiting many hosts on
443 - and asserts zero alerts, with a final case that the scan rule still fires on the
real shape, so the guard cannot quietly disarm the rule it is protecting.

Next real work: a local investigation UI and timeline; benchmarks against the safe
capture fixtures. These are roadmap items, not delivered features. Learn the binary parser, five-tuple grouping and window rule before claiming interview ownership or production deployment.

## Reproducible port-scan study artifacts (revision 3)

The public [versioned artifact archive](https://github.com/ar-yan9/pcap-workbench/blob/acaa657409ee5f8f8429954b9114996a4940456d/1-portscan-study-v3.zip) contains a synthetic labeled PCAP, generator, packet/event labels, strict evaluator, nine matching tests, expected outputs, ten-run-per-size runtime/RSS measurements, a frozen implementation and SHA-256 verification. It is an archive, not an unpacked source tree. The manuscript itself is not published here.

From a clean clone at artifact commit `acaa657409ee5f8f8429954b9114996a4940456d`:

```sh
git checkout acaa657409ee5f8f8429954b9114996a4940456d
python3 -m zipfile -e 1-portscan-study-v3.zip study
cd study/portscan-study-v3
python3 verify.py
python3 -m unittest -v test_evaluation
python3 evaluate.py evaluated_workbench.py data/eval.pcap data/eval.labels
python3 benchmark.py evaluated_workbench.py
```

Use `py -3.11` instead of `python3` on Windows for evaluation/verification. The RSS benchmark requires Linux (`os.wait4`). See the archive README for metric definitions, fixture changes, seeds, and benchmark limits. Default alert precision is 2/3, event recall is 2/5, and the event-unit matrix is TP=2/FN=3/FP=1/TN=2 over eight evaluation units: five attack episodes, two benign episodes and one background control. The archive README states plainly that no Snort or Zeek run was performed, so these numbers support no comparison with either tool, and a synthetic single-scenario study does not establish real-world accuracy. Detector implementation remains pinned to `063ad1d4d75de970fbf84c7c5d5f46ef9709e36f`.
