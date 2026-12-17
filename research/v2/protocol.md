# Port-scan v2 evaluation protocol

Protocol version: 0.2, 13 November 2026. Status: Gate A CLOSED since 24 November 2026 (see results/gate-a-readiness-2026-11-24.md); the held-out Amendment A4 evaluation ran 26 November 2026 and its results are in results/raw/. This status sentence originally read "preregistered design, Gate A OPEN. No v2 accuracy, baseline-comparison or performance results exist yet." and is the only line updated after preregistration; the protocol and amendments below are unchanged. Changes after pilot work require a dated amendment stating what was observed and which data remain held out.

## Scope and immutable starting point

Source: `b7a7c90d28368ca4a0d00bc333012bd6694b498e`. Historical detector: `063ad1d4d75de970fbf84c7c5d5f46ef9709e36f`. Historical artifact: `1-portscan-study-v3.zip`, SHA-256 `1a5f761d11820309e51c4a30b5765b17c930c1eff25d6b2e0ad7475fa6a8357e`. Do not alter this ZIP or rewrite its results. Evaluate frozen v1 and current parser with v1 logic separately.

Research questions: coverage across TCP scan families and repeated episodes; operational trade-offs versus Zeek and Snort 3; resource use and explicit limit behavior; generalization from synthetic development traces to held-out traces, lab captures and audited public-data slices. This is an offline reconnaissance-pattern study, not proof of malicious intent or a general IDS superiority claim.

Supported scope to implement: Ethernet IPv4/IPv6 TCP vertical SYN, horizontal SYN, FIN-only, NULL and Xmas probes. UDP, distributed campaigns and scans slower than the chosen window remain named stress/out-of-scope cases. No capture publication, license selection, venue submission or spending is authorized by this protocol.

## Repository layout and provenance

`research/v2/` contains `protocol.md`, `configs/`, `manifests/`, `generators/`, `runners/`, `adapters/`, `tests/`, `results/raw/`, `analysis/` and `paper/`. Populate these as each component becomes executable; this layout is not a claim that the components already exist. Real payloads and identity maps remain outside the public repository. Synthetic PCAPs may be generated locally; publish code and permitted derived data, not captures.

Each run manifest records source commit, engine and build pin, configuration and corpus/label SHA-256, exact argument vector, seed/split, UTC start/end, exit status, resource limit, actual input/decoded counts, skip/truncation counters and raw-output reference. A failed exit (interpreted using the engine's documented exit-code contract), missing expected output, unread packets or limit hit is a failed/incomplete run, never a zero-alert success. In particular, the workbench intentionally uses exit 1 for completed runs with alerts; do not classify that as engine failure. Raw outputs are immutable; analysis creates new files.

## Detector contract to implement before test runs

Events retain original packet number, integer timestamp, address family, source/destination, ports and full TCP flags. Public pseudonyms are not evaluation join keys. Sorted detection-only input can stream; unsorted input must be explicitly rejected or externally sorted with a stable original-ID map. Do not call the existing in-memory whole-report mode streaming.

Primary grid: W={10,60,300} seconds x T={5,10,15,20}; horizontal H=T as a declared convention, not equivalence between hosts and ports. Thresholds count distinct values in inclusive [t-W,t]. Vertical keys are (source,target,family), horizontal keys (source,target_port,family). SYN means SYN set and ACK clear. FIN/NULL/Xmas use the low six TCP control bits equal to 0x01/0x00/0x29 respectively; ECE/CWR are ignored for this classification and are retained in evidence. FIN+ACK is negative. Exact classifier masks require tests before freeze.

Emit at most once per active key/family episode; re-arm only when the gap since its last qualifying probe is strictly greater than W. Continuous campaigns without this gap do not generate a fresh alert. Expire idle keys globally, maintain distinct-value reference counts under retransmission, and make state-cap exhaustion visible. Development-only proposed safety budgets: at most 100,000 active keys and 1,000,000 retained probe events; tune downward if the runner needs it, then freeze before held-out runs. These are proposed implementation budgets, not verified capacity. Record caps in every run. Never evict silently and score as complete.

## Corpus and separation

Synthetic families: fast vertical SYN, threshold-edge SYN, slow SYN, horizontal SYN, FIN, NULL, Xmas, repeated vertical bursts, repeated horizontal bursts, mixed families, distributed SYN and UDP; plus normal sessions, few-port retries, approved high-fan-out administration, NAT-like shared-source clients, service discovery and FIN/ACK teardown. Approved scans are benign operational controls, so their alerts remain false positives for intent labels.

Use 30 seeds per family, 10 development and 20 held out: 540 traces total. Deterministic seed IDs are 0..29 for each family; IDs 0..9 are development and 10..29 held out. Generator uses `random.Random(seed)` with the family ID in a SHA-256-derived sub-seed to avoid accidental stream reuse. Parameter ranges and exact background/jitter/port/gap distributions must be frozen in a checked-in generator specification before generating held-out content. No held-out generation or inspection occurs while this specification is pending. A changed address alone is not a fresh traffic replicate.

Lab matrix proposed: six techniques (vertical SYN/connect/FIN/NULL/Xmas and horizontal SYN), three timing templates T2/T3/T4, two documented response states and three fresh capture repetitions: 108 attack runs. Use 32 owned ports/addresses and independent benign sessions. Fresh traffic captures, not repeated analysis of one PCAP, define replicates. Network namespaces must have no external route or uplink; only owned veth endpoints. Validate Ethernet link type, checksums, packet drops, request/reply visibility, Nmap XML, firewall/service state and command times. Do not use Linux cooked capture as supported Ethernet input.

Public validation: original CIC-IDS2017 PCAP plus corresponding labels, not feature CSV alone. Predeclare Friday PortScan/time-matched benign and Monday benign slices after provenance/timezone/label audit. Include >=300 seconds warm-up and enough post-roll for connection-based baseline decisions. Audit observed tuples and labeling defects; preserve ambiguity/exclusion counts. No tuning on CIC labels. If reliable episode mapping fails, report qualitative coverage/benign alerts only, not external accuracy. Friday is not all PortScan.

## Baseline activation and freeze

Zeek candidate: 8.0.11, upstream OBS Ubuntu 22.04 amd64 core package. Snort candidate: 3.13.2.0 tag (`fe29cbe7403acc0dd428065a69d8f29cc311c18e`) with LibDAQ 3.0.29 (`c8d4083904f7791f596d853178aca4ef1e20f7d3`). These are selected pins, not a claim that controls passed. Save package/build digests, compile features, exact configuration and logger help. Snort 2 is not a substitute. Docker is a possible provisioning mechanism, not a scientific baseline or prerequisite if native offline binaries work.

Amendment A1: Zeek 8.0.11 explicitly loads pinned `packages/bro-simple-scan` with pinned `bro-is-darknet`; record installed package defaults and failed-connection semantics. The retired in-tree `policy/misc/scan` is not present in this release and is not used. Snort explicitly activates its `port_scan` inspector, validates configuration with `-T`, and saves inspector/logger help plus raw alerts and packet counters. Primary baseline runs are single-threaded default configurations; development-selected tuning is a separately labeled comparison. Do not equate Snort sensitivity numerically to W/T.

For every engine, before evaluation, use valid-checksum positive and negative PCAP controls. Positive must contain enough closed-port/rejected probes to exercise the actual policy; negative must have ordinary complete sessions and few-port retries. Assert packets were read and expected positive alerts exist. Zero output from an inactive inspector fails activation. Keep control fixtures independent of held-out performance data. Both controls, adapters and existing tests must pass for Gate A.

## Episode labels and deterministic matching

Label schema v0.1: capture_id, episode_id, intent (attack/benign/ambiguous), family, scanner, target (vertical) or target_port plus target set (horizontal), first/last qualifying probe time, independently known technique, provenance/evidence reference. Same scanner/target/family activity separated by >W belongs to separate detector episodes; ground-truth campaign IDs remain stable and independent of W, with per-W segmentation supplied as derived units. Report campaign-level results separately so segmentation cannot inflate recall.

Prediction schema: engine, config_hash, capture_id, alert_id, family (or explicit generic-scan), scanner, target/group, event_time, decision_time_if_observable, evidence_reference and raw_record_reference. Do not require baseline packet IDs. Match only same capture/scanner, compatible family and target/group, and a label interval expanded by a predeclared baseline decision allowance. The allowance, generic-family compatibility table and aggregation rules must be fixed in evaluator-contract.md from documented baseline semantics and development controls before Gate A closes. Until then no scoring runs are allowed.

Use deterministic maximum-cardinality one-to-one bipartite matching; among equal-cardinality solutions minimize total time distance, then lexicographic (episode_id,alert_id). Record all unmatched and ambiguous candidates. Duplicate alerts for an already matched campaign are analyst burden and reported separately. Tests must cover duplicate, overlap, aggregate host-scan, late/EOF, generic family, wrong-scanner and wrong-target predictions. Threshold tuning uses development data only, selecting maximal recall subject to a benign-alert budget fixed by a dated amendment before final development selection; if no setting meets it, report that instead of relaxing it after looking at tests. No operational budget is guessed here.

## Metrics, uncertainty and failure accounting

Primary metrics: episode recall by family, unique-matched-episode precision, benign alert episodes/hour, duplicate burden and latency where genuinely observable. Report all-scenario and supported-scope recall with denominators. Undefined precision stays undefined. Finite benign-control units must be specified before a confusion matrix; packets are not true-negative episodes. Keep old strict duplicate-penalized fixture metrics separately labeled if reproduced.

Cluster bootstrap 10,000 resamples, fixed analysis seed 20261113, stratified by family over independently generated traces or fresh lab captures; pair engines on the same trace. Do not treat packets/flows as independent replicates or CIC flow rows as independent campaigns. Publish wide intervals. Report attack-start-to-alert and v2 threshold-eligible delay; unavailable baseline decision time stays unavailable. EOF/start timestamps do not become invented decision timestamps.

Resource suite: benign sessions, dense SYN fan-out, many keys, horizontal fan-out, slow/repeated traffic and mixtures. Start at 10k/25k/50k/100k records; larger inputs only after bounded processing passes. Three generation seeds, one warm-up and ten fresh-process measurements per workload/size/seed. Interleave engine order with fixed thread policy. Save wall time, peak child RSS, CPU time, counts, active-key/queue peaks and output size. Report whole-tool and internal breakdown separately. Shared-runner numbers are exploratory; generation is not analysis time. The old ACK-only fixture is parser-heavy reference evidence, not a scan-heavy benchmark.

## Gates and amendments

A: current 47 tests and frozen 9 evaluator tests/verify pass; protocol and evaluator contract versioned; pinned engines both pass positive and negative controls. B: full flags, families, re-arming, limits/order and evidence tests pass; detector frozen. C: corpus provenance, hashes, labels, splits and public-label audit complete. Only then run held-out grid/baseline/ablation/performance work, rewrite from measured outputs and independently reproduce. Venue choice and submission remain separate user decisions.

Initial reproduction on 13 November 2026: current 47/47 tests pass; frozen verify.py regenerates the 986-packet fixture, eight metric rows and manifest hashes; 9/9 frozen evaluator tests pass. These are historical reproduction results only. Baseline controls, new corpus and v2 experiments are pending. No favorable outcome is promised.

Official provisioning references inspected: https://github.com/zeek/zeek/wiki/Binary-Packages ; https://docs.snort.org/start/installation ; https://www.snort.org/downloads.html . Full research-plan source ledger is maintained separately. Next amendment closes evaluator/parameter details before any held-out data access.

## Amendment A1: current Zeek package, 13 November 2026

Before held-out generation or scoring, installed-engine inspection found that `policy/misc/scan` was removed from Zeek in 6.1. The historical v6.0.9 reference cannot define a Zeek 8.0.11 baseline. Use Zeek 8.0.11 + bro-simple-scan commit `35cf19cf64ba9f9989022a56dce0c8ad6ae2f3f2` + bro-is-darknet commit `7564a8f2035aa62359199b64086ff14749f35f73`. Label all tables as package-based Zeek, not stock/retired scan policy. This changes the baseline semantics: default remote/local thresholds 25/250 unique host-port failures, 15-minute inactivity timeout and one-hour suppression. Do not present these as the old 15-port/25-host five-minute policy.

Activation pilot: an initial 120-refusal trace failed Zeek's positive assertion because documentation ranges are local under installed defaults. Preserve that failure. Increasing the control to 300 refusals made both engines alert without lowering any threshold. This is a development activation-control change, not a held-out corpus change. Final controls are 600 positive and 64 negative packets; both engines pass, with all IPv4/TCP checksums independently verified by TShark. Zeek warns that both deliberately control-only fixtures may be prefiltered; do not suppress or treat this smoke test as realistic traffic evidence. Gate A remains OPEN pending the independent evaluator contract/adapters/tests.

Sources: https://community.zeek.org/t/scan-address-scan-scan-port-scan/7720 ; https://zeek.org/2026/09/how-attackers-learn-your-network-before-they-attack-it/ . No held-out data, lab captures, CIC scoring, v2 feature implementation or performance comparisons were performed before this amendment.

## Amendment A2: benign-alert budget, 17 November 2026

Fixed before any development operating-point selection, per the matching
section's requirement. Validated against the generator implementation and the
selection detector's key/window semantics (vertical (source, target) key,
distinct destination ports within W, SYN-without-ACK qualifying probes,
emit-once per key). Bounds below are construction invariants of this
synthetic corpus (hardened by spec Erratum E1); they are not claims about
real-world false-positive rates.

1. **Unit and denominator.** Each benign control trace is one unit. The
   budget is stated as alerts per unit, because benign traces run 600..4200 s
   and a per-trace-hour rate would inflate short traces; alert counts per
   trace-hour are reported alongside as descriptive statistics only.
2. **Zero-tolerance class.** normal-sessions (12), few-port-retries (13),
   service-discovery (16) and fin-ack-teardown (17): budget 0 alerts per unit.
   Structural basis: 13 reaches at most 3 distinct ports per pair; 17 carries
   no SYN-without-ACK probes; 16 reaches 2..4 distinct ports per (source,
   host); 12 is capped at 4 distinct ports per pair by Erratum E1. Any alert
   on this class disqualifies the operating point.
3. **Expected-alert class.** approved-admin-scan (14) and nat-shared-source
   (15) are designed to cross T; alerts land in the benign-FP column. Budget
   binds burden: at most 1 alert per contiguous benign campaign segment, 0
   duplicates within a segment. A segment is computed from ground-truth labels
   only: the maximal run of an episode's probes whose consecutive gaps are
   <= W for the candidate setting; it never depends on detector output.
4. **Selection.** Among grid points (W in {10, 60, 300} s, T in {5, 10, 15,
   20}) satisfying sections 2-3 on all development benign traces (seeds
   0..9), select maximal development episode recall. Ties break by (a) fewer
   expected-class alerts per unit, then (b) lexicographic (W descending, T
   descending) for a stable predeclared choice. If no grid point satisfies
   the budget, that outcome is reported as the result; the budget is not
   relaxed after looking at scores.
5. **Scope.** The budget governs only the v2 detector's (W, T) selection.
   Zeek/Snort baselines are separately labeled and never tuned to it.
   Held-out seeds 10..29 stay untouched until this amendment, the versioned
   selection rule and development results are all frozen.

## Amendment A2.1: detector identity and budget scoping, 17 November 2026

Reconciliation recorded before any development scoring, on reviewer
qualification of A2. No results existed or exist for v2.

1. **Detector identity.** A2's semantic validation used the historical
   workbench detector (vertical (source, target) key, distinct destination
   ports, SYN-without-ACK probes, emit-once per key per trace). That detector
   is the frozen v1 baseline, not the v2 implementation. The selection
   detector is the "Detector contract to implement before test runs": keys
   (source, target, family) and (source, target_port, family) with H = T as a
   declared convention, SYN/FIN-only/NULL/Xmas family masks, emit-once per
   active key/family episode with re-arm only after a gap strictly greater
   than W, distinct-value reference counting and recorded state caps. This
   detector does not exist yet; implementing it is Gate A work and precedes
   any operating-point selection. UDP, distributed campaigns and scans slower
   than the chosen window remain named stress/out-of-scope cases per the
   scope section. Any future development scores from the historical detector
   are labeled baseline-v1 and are never presented as v2 detector results.
2. **Budget scoping by key dimension.** A2's classes apply per key
   dimension. Zero-tolerance (0 alerts per unit): families 12, 13 and 17
   under both key dimensions, family 16 under vertical keys only.
   Expected-alert (alerts allowed in the benign-FP column, burden bounded):
   14 vertical; 15 vertical at the shared target; 16 horizontal. The
   segment/burden definitions, selection rule, tie-breaks and
   no-qualifying-point behavior of A2 are unchanged and bind per dimension.
3. **Generator alignment.** Spec Errata E1/E2 cap benign fan-out at 4
   distinct values per key in both dimensions for families 12, 15's
   non-shared sessions and attack-trace background, making the zero-tolerance
   invariants structural under the contract's keys. Family 16 keeps its
   designed 6..12-host pressure.

## Amendment A3: baseline sensitivity diagnostic, 22 November 2026

Accepted 22 November 2026 and frozen in local version control before the
sensitivity run; remote publication follows separately. Motivating
observations are development-set diagnostics, which this protocol permits
(tuning and diagnostics use development data only). Throughout, "the Zeek
baseline" means Zeek 8.0.11 plus the pinned third-party scanner packages
(ncsa/bro-simple-scan 35cf19cf, ncsa/bro-is-darknet 7564a8f2) per Amendment
A1, not generic Zeek capability; Zeek's detection behavior depends on the
loaded policy.

1. **What was observed.** Default-configuration baseline runs over
   development seeds 0..9 (180 traces, frozen corpus, verified binary
   digests): the Zeek baseline produced 0 alerts; Snort 3.13.2.0 port_scan
   produced 10 alerts, all on approved-admin-scan; campaign recall 0.0 for
   both; zero zero-tolerance violations; zero failed traces. Raw record:
   results/raw/dev-baselines-2026-11-22.json. Mechanism for the Zeek null:
   Zeek 8 defaults `Site::private_address_space_is_local = T`, copying the
   IANA special-purpose registry (including the TEST-NET ranges this
   synthetic corpus uses) into `Site::local_nets`; bro-simple-scan then
   applies its local threshold (250 unique attempts) rather than the remote
   threshold (25), and no development episode reaches 250. Confirmed by a
   single-trace mechanism check (fast-vertical-syn-s0, development seed 0)
   differing only in `private_address_space_is_local = F`, which raises
   Scan::Port_Scan (70 unique attempts >= 25). That one trace is mechanism
   confirmation, not a result.
2. **Why a sensitivity diagnostic.** Without it the headline comparison
   cannot be fairly interpreted: the Zeek-baseline null conflates detection
   capability with a demonstrated interaction between the synthetic
   addressing and Zeek 8's default local-address classification. Real
   captures can also contain TEST-NET traffic (labs, misconfiguration,
   spoofing), so no universal claim about real traffic is made; the
   interaction is stated as observed for this corpus. The frozen corpus
   cannot change, so the interaction can only be quantified, not removed.
3. **Sensitivity run S1 (the entire scope).** Repeat the exact default
   Zeek-baseline run (same binary, same pinned packages, same traces, same
   matcher and contract gates) with the single added policy line `redef
   Site::private_address_space_is_local = F;`. All detection thresholds and
   suppression remain the package defaults. Snort has no variant: its
   port_scan inspector has no local/remote address classification, so no
   analogous interaction exists and its default run stands alone.
4. **Leakage and scope controls.** Development seeds 0..9 only; held-out
   seeds 10..29 are not generated, read, or scored for this amendment. The
   frozen corpus, specification, evaluator contract, matcher, v2 detector
   and the selected operating point (W=300, T=5) do not change regardless
   of what S1 shows. S1 output is never used to tune W/T, select baselines
   or modify the v2 detector; it is reported as a separately labeled
   sensitivity diagnostic (results/raw/dev-baselines-sensitivity-2026-11-22.json),
   never merged into the default-configuration headline numbers, never
   presented as held-out or deployment performance, and preserved and
   published raw whatever its direction. Because the default results are
   confounded by the addressing interaction, neither the default nor the S1
   numbers support an unqualified headline superiority claim; any
   comparative statement names the configuration and this interaction.
5. **Rationale for the single knob.** `private_address_space_is_local` is a
   deployment-environment setting (zeekctl deployments set Site::local_nets
   explicitly), not a detection parameter. Flipping it isolates the
   addressing interaction while leaving every detection threshold at its
   shipped default: the minimal change that makes the baseline comparison
   interpretable. Any further variation (thresholds, suppression,
   sensitivity levels) would constitute tuning and remains out of scope.

## Amendment A4: held-out synthetic evaluation freeze, 26 November 2026

Accepted 26 November 2026 and frozen in local version control before any
held-out generation; remote publication follows separately. Throughout,
"the Zeek baseline" means Zeek 8.0.11 plus the pinned third-party scanner
packages (ncsa/bro-simple-scan 35cf19cf, ncsa/bro-is-darknet 7564a8f2) per
Amendment A1, not generic Zeek capability.

1. **Pre-conditions, all met.** The "Corpus and separation" section
   requires parameter ranges and exact background/jitter/port/gap
   distributions frozen in a checked-in generator specification before
   held-out generation. This pre-condition is already satisfied and is
   recorded explicitly here: synthetic corpus specification v0.1
   (generators/synthetic-corpus-spec-v0.1.md, remote blob 1063f916,
   including Errata E1/E2/E3) and the generator
   (generators/synthetic_corpus.py, remote blob f8f01816) are checked in
   on research/v2 and fully determine all 540 traces: sub-seed derivation
   per (family, seed), per-family parameters, background, benign control
   units and the label sidecar schema. No new design choice is needed to
   generate seeds 10..29. The operating point (W=300, T=5), H = T, was
   selected 18 November 2026 on development seeds 0..9 only, per the
   frozen selection rule (operating-point-selection.md, remote blob
   36bd6370) under the Amendment A2 budget as scoped by Amendment A2.1.
   The v2 selection detector, matcher and evaluator contract v0.1
   (evaluator-contract.md, remote blob 11ffdce9) are at the recorded
   commits with CI green on the Gate A head. Baselines are pinned at
   recorded default configurations and verified binary digests; activation
   controls passed (600-packet positive, 64-packet negative, checksums
   verified). Gate A closed 26 November 2026 after remote publication of
   the v2 artifact set and green CI on the published head.
2. **Held-out generation.** Generate exactly seeds 10..29 for all 18
   families/units: 240 attack traces plus one benign control trace per
   (benign unit, seed), 120 benign controls, 360 traces total, per spec
   v0.1 section 1. No other seeds are generated in this step. Record a
   generation manifest per "Repository layout and provenance": generator
   commit, spec blob SHA-256, host/environment, UTC start/end, and
   per-trace SHA-256 of every .pcap and label sidecar. Determinism
   spot-check: before any scoring, independently regenerate a predeclared
   sample (one trace per family, held-out seed = 10 + (family_index mod
   20), fixed here before generation) in a clean directory and require
   identical per-trace SHA-256. A mismatch halts the evaluation and is
   reported as an erratum; it is never repaired by editing traces.
   Generated pcaps stay local; the repository receives manifests, hashes
   and counts only (spec v0.1 section 7: no capture publication).
3. **Frozen scoring configuration.** v2 detector at (W=300, T=5) exactly
   as selected; no grid, no re-tuning, no per-family adjustment. Zeek
   baseline and Snort baseline at their recorded default configurations,
   separately labeled per Amendment A1 and the claim discipline of
   Amendment A3 section 4. No S1 sensitivity variant on held-out data
   (decision recorded 26 November 2026): S1 remains a development-corpus
   mechanism diagnostic only. The run manifest, exit-code contract and
   failure accounting of this protocol apply unchanged: a failed exit
   (interpreted per the engine's documented contract), missing output,
   unread packets or a limit hit is a failed/incomplete run, never a
   zero-alert success; the workbench's exit 1 with alerts is a completed
   run.
4. **Predeclared analysis.** Primary metrics per "Metrics, uncertainty
   and failure accounting" and contract section 6: episode recall by
   family (all-scenario and supported-scope denominators),
   unique-matched-episode precision (undefined stays undefined), benign
   alert episodes per unit per trace-hour using the spec-declared
   durations, duplicate burden, and latency where genuinely observable.
   Attack episodes drive recall; approved-benign-scan matches are expected
   alerts in their own column; ambiguous episodes are excluded from
   primary recall/precision and reported as a separate count with reject
   reasons. Campaign-level results are reported separately from per-W
   segmented units. Uncertainty: cluster bootstrap 10,000 resamples, fixed
   analysis seed 20261113, stratified by family over independently
   generated traces; engines paired on the same trace. Wide intervals are
   published. Packets, flows and label rows are not independent
   replicates. Baseline decision time stays unavailable where the baseline
   provides no genuine decision timestamp; EOF/start timestamps are never
   reported as decision times.
5. **Decision rules.** Results are reported as measured, in whichever
   direction they land. A disappointing recall, an unexpected
   benign-alert burden, or a failed determinism check is a result, not a
   trigger for iteration. No scoring output is used to change W, T, the
   detector, the baselines, the matcher, the corpus or this amendment's
   analysis plan. Any deviation discovered during execution is logged as a
   dated erratum before any further run and preserved. Comparative
   statements name the exact engine configurations and carry the
   TEST-NET/local-classification interaction recorded in Amendment A3; no
   unqualified superiority claim is made from these runs.
6. **Leakage controls.** Held-out labels and trace content are not
   inspected before the frozen scoring runs are complete. Generation
   emits hashes and counts; the matcher reads labels only at scoring
   time. No held-out number of any kind (recall, alert counts, timing,
   resource use) feeds back into any selection decision. Development
   artifacts (dev corpus, dev results, S1) remain labeled development and
   are never pooled with held-out results.
7. **Gate C evidence (synthetic portion).** This amendment supplies the
   synthetic-corpus portion of Gate C: corpus provenance (generator
   commit, spec blob, manifests), per-trace hashes, label sidecars under
   schema v0.1, and the frozen 0..9 / 10..29 split. The public-label
   audit for the CIC-IDS2017 slices is a separate later milestone
   (decision recorded 26 November 2026) and is out of scope here.
8. **Execution order after acceptance.** Freeze this amendment in version
   control; publish to research/v2. Generate per section 2; spot-check
   determinism; record manifests. Score per section 3 in one frozen
   batch; record run manifests. Analyze per section 4; write results with
   raw JSON records preserved. Report, then reproduce independently
   before any paper text is written from these numbers.

## Amendment A5: post-hoc diagnostics on the frozen held-out corpus, 29 November 2026

Accepted 29 November 2026 and frozen in version control before any of the
runs below; remote publication follows separately. Motivated by external
review of the manuscript. Everything in this amendment is post-hoc: the
frozen corpus, specification, evaluator contract, matcher, v2 detector,
the selected operating point (W=300, T=5) and all Amendment A4 results do
not change regardless of what these diagnostics show. Each diagnostic
output is separately labeled, preserved and published raw whatever its
direction, and is never merged into the predeclared headline numbers.

1. **S2: re-addressed Zeek held-out run.** Repeat the exact A4 Zeek
   baseline held-out run (same pinned packages, same traces, same matcher
   and contract gates) with the single added policy line `redef
   Site::private_address_space_is_local = F;` - the exact A3-S1 knob, now
   applied to held-out seeds 10..29. A4 deliberately contained no
   re-addressed variant; S2 quantifies the A3 TEST-NET interaction on
   held-out data as a labeled diagnostic. All detection thresholds and
   suppression remain the package defaults. Raw record:
   results/raw/heldout-baseline-s2-zeek-readdressed-2026-11-29.json.

2. **S3: tuned Snort sensitivity diagnostic.** Repeat the A4 Snort
   held-out run with port_scan inspector sensitivity settings chosen
   against the mechanism documented in
   results/baseline-caveats-2026-11-22.md (slow, low-count, distributed
   and non-SYN techniques; background-noise calibration). This is
   explicitly a tuning exercise and is labeled as such: it answers
   whether the defaults can be made to see this corpus, not whether they
   do. Raw record:
   results/raw/heldout-baseline-s3-snort-tuned-2026-11-29.json.

3. **S4: decision-delay statistic.** A scoring variant that retains the
   v2 detector's per-alert decision_time_ns (emitted at runtime but not
   retained in the frozen A4 scoring record) and reports alert decision
   delay relative to episode first-probe time. The detector code and its
   alert content do not change; only retention in the scoring record is
   added. Raw record:
   results/raw/heldout-decision-delay-2026-11-29.json.

4. **Reader hardening (code change, not a result).** Add a capture
   link-type check and skipped-packet counters to the pcap reader, as
   announced in the manuscript's Limitations section. No frozen artifact
   changes. The hardened reader must produce byte-identical alerts on the
   frozen corpus; that equivalence is demonstrated by re-run and recorded
   with the change.

Engine rebuild note. The A4 engines were rebuilt on 29 November 2026 from
the pinned sources and flags of engines/PROVISIONING-v0.1.md after the
25 November sandbox wipe destroyed the original build tree. Binary
digests differ from the A1/A4 records because the build host changed;
they are recorded in each diagnostic's raw JSON. The A4 activation
controls (600-packet positive, 64-packet negative) are re-run and must
pass on the rebuilt binaries before any diagnostic above runs.

Rebuilt binary digests (29 November 2026, this build host):
- zeek 8.0.11: 18d2886e122f7e4b68356d8b278519d8b2b0176ce72287eb3dbbaec1f772f085
- snort 3.13.2.0: 228abfaa24160d46220208202aa2ec9bb640a89a133579ef66e8e59e089c4d83
- libdaq 3.0.29: rebuilt alongside snort from the pinned tag

## Amendment A6: resource and limit-behaviour suite, 16 December 2026

What was observed before this amendment. The protocol names resource use and
explicit limit behaviour as a research question, and the Metrics section asks
for wall time, peak child RSS, CPU time, counts and output size. No such
measurement exists on the branch: the only timing figures anywhere are
shared-runner activation logs, which the protocol already rules out as
benchmark evidence. The paper's performance claim is therefore unsupported as
of this date.

What this amendment authorises. A single-engine resource suite over the frozen
v2 detector at its frozen operating point (W=300, T=5), on six purpose-built
synthetic workloads at four input sizes (10k, 25k, 50k, 100k packets), three
deterministic generation seeds, one warm-up and ten fresh-process measurements
per cell: 72 cells, 720 measurements. Workloads: complete benign sessions
between fixed host pairs; dense vertical SYN fan-out on one key; many-keys
(one fresh source per packet, two keys per packet); horizontal fan-out; slow
repeated probes spaced beyond W; and a four-block mixture. The workload builder
and the measurement wrapper are in `runners/resource_suite.py` and
`runners/resource_probe_child.py`; neither imports or edits the detector.

Measurement rules fixed before running. One child process per measurement, no
concurrency, single-threaded. Wall time from the parent clock, CPU from the
child rusage. Peak memory is the measured child's own VmHWM after exec,
reported by the child, because rusage `ru_maxrss` and an inherited VmHWM both
carry the measuring parent's resident set at fork time (checked directly on
this host before the suite ran; the first, discarded attempt used ru_maxrss
and its numbers are not kept). The interpreter baseline is recorded per run, so
detector-attributable growth is peak minus baseline. Active-key and
retained-probe peaks are not instrumented in the frozen detector and are not
reported; the cap status per run stands in for them.

Scope limits declared here. These are synthetic resource inputs, not labelled
evaluation traces, and none of them is drawn from the held-out corpus or the
development split; no accuracy number is computed from them. Zeek and Snort are
not installed on this host, so cross-engine resource comparison stays open and
this amendment does not claim one. Absolute timings are one host's numbers and
are reported as such, not as a portable benchmark.

What remains held out and unchanged. The held-out corpus, its seeds, the frozen
detector, the frozen revision-3 ZIP, tag v1.1.0 and every A4/A5 result are
untouched. This amendment changes no threshold, no window and no classifier.

## Amendment A7: component ablation, 16 December 2026

What was observed before this amendment. The detector's behaviour rests on two
mechanisms that have never been separated from the rest of it: the threshold
counts distinct values inside the window rather than probes, and a key re-arms
only after a gap strictly longer than W. No record on this branch shows what
either rule is worth. Without that, a reader has to take the design on trust,
and a reviewer is entitled to ask whether the detector is a scan detector or a
packet counter with extra steps.

What this amendment authorises. One ablation over the development split
(seeds 0..9, all 18 families) at the frozen operating point (W=300, T=5), with
three arms: the shipped detector; a variant whose threshold counts qualifying
probes in the window instead of distinct values; and a variant with the re-arm
rule removed so a key fires at most once per trace. Both variants are
subclasses of the frozen class with process() copied and exactly one rule
changed, so the difference between arms is the rule and nothing else. The
runner is `runners/ablation_components.py`.

Faithfulness control, fixed before the run. The frozen arm must reproduce the
committed development row for (W=300, T=5) in
`results/raw/dev-selection-2026-11-18.json` exactly: 78 of 80 campaigns, 21
expected alert units, no zero-tolerance violation. If it does not, the copied
method bodies are not faithful and the runner refuses to write a record. This
is the check that makes a copied implementation admissible as evidence.

What is reported. Campaign-level recall (the selection metric), episode-level
recall, expected benign alert units, zero-tolerance violations with the
traces that produced them, and total alert volume per arm. No threshold is
re-selected, nothing is tuned, and no arm is preferred after seeing the
result: the ablation reports what each rule does.

Scope limits declared here. Development split only; no held-out seed is
generated, read or scored. The numbers describe the development corpus and do
not become a held-out claim. The frozen detector, the frozen revision-3 ZIP,
tag v1.1.0 and every A4/A5/A6 result are untouched.

## Amendment A8: public-data feasibility, 17 December 2026

Why this exists. Every result in this work so far comes from a generator I
wrote and froze, so the headline number measures agreement with my own traffic
model. That is the first objection a reviewer will raise and no further
synthetic work can answer it. The protocol's public-validation paragraph
already names the route: the original CIC-IDS2017 PCAPs plus their labels, a
predeclared Friday PortScan slice and Monday benign slice, at least 300 s of
warm-up, and a provenance, timezone and label audit before any scoring.

This amendment is a feasibility gate, not a results amendment. It is frozen
before any byte of the dataset is fetched, and its outcome may legitimately be
"not tractable". Three questions must be answered, in this order, and the
first "no" ends the work:

  F1. Can the two slices be obtained and stored inside this environment?
      The published day captures are large (the Friday capture is quoted at
      8.3 GB by the dataset's own page, the Monday capture at 11.0 GB) and the
      frozen reader loads a capture into memory in one piece, so a whole day
      cannot be read here even if it could be stored. The only admissible
      route is a streaming extraction: read the capture sequentially from the
      network, keep only the records inside the declared time window, discard
      the rest, and never hold more than one record plus the output slice.
  F2. Is label-to-episode mapping tractable? The published labels are per-flow
      CSV rows with timestamps and endpoints, not per-campaign intervals. A
      campaign-level score needs scan episodes with a source, a target set and
      a time interval. If that cannot be derived defensibly from the labelled
      flows, the answer is no.
  F3. Does the provenance audit produce something the paper can cite? Source
      URL, retrieval time, byte size, SHA-256 of what was actually read, and a
      statement of what was excluded and why.

Declared window and slice, fixed now. The dataset's own page documents the
Friday port scans at 13:55--14:24 with the firewall rule on and 14:51--15:29
with it off, from attacker 205.174.165.73 against 205.174.165.68. The declared
window is 13:40:00 to 15:45:00 on Friday 7 July 2017, which brackets both
blocks with margin for warm-up. Monday is the benign day and only a bounded
prefix of it is needed; the declared benign slice is 09:00:00 to 09:20:00.
Timestamps in the captures are the capture host's local time and the labelled
CSVs use the same clock; any offset is established by matching flow start
times against packet times, and if that match fails, F2 is answered no.

Rules that do not move. Nothing is tuned on CIC labels. The frozen detector,
its operating point and every existing result are untouched. The slice is
public data, not a capture of the user's, so no capture-publication limit
applies; the slice itself stays out of the repository, and only derived counts
and hashes are committed. If F1, F2 or F3 fails, the paper gains a Limitations
sentence saying what was tried and why it did not work, and that is the
outcome, not a failure to be worked around.

## Amendment A8.1: declared window corrected, 17 December 2026

A8 declared the public-data window as 13:40--15:45 in capture clock, taken from
the dataset page's narrative times (13:55--15:29) on the assumption that the
page's clock was local and the capture's was UTC. The offset gate has now
shown that assumption wrong: capture and label timestamps are on the same
clock, and the labelled PortScan block sits at 16:05--18:23, with the packet
bursts from the scanner at 17:51--18:23. The A8 window therefore contained
almost no labelled scan traffic, which is a declaration error and not a
property of the data.

Corrected declaration, fixed before any detector run on this data. The window
is derived from the label file alone: the minimum and maximum PortScan flow
timestamps, extended by ten minutes on each side. The benign window is the
first twenty minutes of the labelled benign range in the same file, extended
by no margin. No packet-level information and no detector output is used to
choose either window, and neither window is changed after a run.

This amendment changes the window only. Every other A8 rule stands: the frozen
detector and its operating point, no tuning on CIC labels, episodes derived on
the labelled scanner address rather than the external attacker address, and
the source capture hashed while it streams so provenance covers the input and
not only the extract.
