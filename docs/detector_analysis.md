# DNS detector activation and threshold sensitivity

**Finding.** The two accepted captures produced 135 alert records in 71 of 183 observed source-minutes. All 64 DGA-like windows also triggered the NXDOMAIN rule. Increasing the DGA entropy threshold by 0.05 bits halved its activations while leaving the number of windows flagged by any detector unchanged. Mean name length excluded every window from the tunneling rule.

## Data and verification

The inputs were CTU-Normal-4-only-DNS and CTU-Malware-Capture-Botnet-25-3 from the Stratosphere Laboratory, CTU in Prague. The [PCAP manifest](public_datasets/provenance.json) and [Zeek extraction](public_datasets/extraction.json) identify the accepted bytes. The original malware time axis starts in 1970. Its UTC minutes describe positions on that recorded axis and do not establish a calendar date of infection.

The [analysis script](../scripts/analyze_detectors.py) verifies local PCAP and JSONL hashes with the project's `inputs()` function. It connects to the fixed CTU endpoint as `dns_ctu_reader`, checks the database marker and transaction mode, and uses one repeatable-read, read-only snapshot. It rolls back and disconnects before varying thresholds. It never runs ingestion or alert synchronization.

- Count the four fact tables directly. Count distinct alert keys with `COUNT(DISTINCT (source_ip, window_start))`.
- Group `reporting.vw_dns_event_analysis` by capture and both hashes. Require the accepted event counts, distinct line counts and complete one-based line ranges. Reconcile with the base event count. The reader cannot query the registry directly. The [reporting view](../sql/reporting/001_ctu_views.sql) joins events to it by source SHA-256.
- Read `reporting.vw_dns_window_analysis`. Require one capture per key, unique keys and matching fact totals. Compare each persisted alert-type array with the [pure evaluator](../src/dns_security_analytics/detection/rules.py) on that window. Every window agreed. All 135 records matched configuration SHA-256 `0a7631c7ca4d13ff112b913830714ac61e19f508457e8ede9df0216f89ed7a33`.
- Intersect sets of (source IP, UTC minute start) for each detector within each capture. For the frequency windows, join the event and window views on that key and count events by query type. No captured name was resolved.

The [configuration](../src/dns_security_analytics/detection/default_rules.json) is seed42-initial-v1. Thresholds originated in earlier controlled synthetic calibration and were held fixed for CTU. No historical calibration data entered this study.

## Persisted baseline

| Capture | Events | Lexical rows | Windows | Frequency | NXDOMAIN | DGA | Tunnel | Records | Alerting windows |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Normal | 3,029 | 3,029 | 110 | 4 | 0 | 0 | 0 | 4 | 4 |
| Malware | 2,680 | 2,680 | 73 | 0 | 67 | 64 | 0 | 131 | 67 |
| Total | 5,709 | 5,709 | 183 | 4 | 67 | 64 | 0 | 135 | 71 |

The one-to-one lexical feature key and absence of orphan or missing rows support the per-capture lexical counts. Each source-minute represents one source with observed events. Empty clock minutes are excluded.

| Capture and source | Events | Windows | No alerts | One | Multiple | Alerting | Records |
|---|---:|---:|---:|---:|---:|---:|---:|
| Normal 10.0.0.34 | 3,029 | 110 | 106 | 4 | 0 | 4 | 4 |
| Malware 10.0.2.103 | 2,678 | 72 | 5 | 3 | 64 | 67 | 131 |
| Malware fe80::50be:8acf:be49:8c14 | 2 | 1 | 1 | 0 | 0 | 0 | 0 |
| Total | 5,709 | 183 | 112 | 7 | 64 | 71 | 135 |

### Measured intersections

Diagonal entries count windows per detector. The off-diagonal cells count shared keys across both captures.

| Detector | Frequency | NXDOMAIN | DGA | Tunnel |
|---|---:|---:|---:|---:|
| Frequency | 4 | 0 | 0 | 0 |
| NXDOMAIN | 0 | 67 | 64 | 0 |
| DGA | 0 | 64 | 64 | 0 |
| Tunnel | 0 | 0 | 0 | 0 |

The exclusive patterns were frequency alone (4), NXDOMAIN alone (3) and NXDOMAIN with DGA (64). No other combinations occurred. The seven single matches and 64 double matches account for 7 + 2 × 64 = 135 records. Counting each matching key once gives 71. No alerts were removed.

At the current thresholds DGA implies NXDOMAIN for every possible window. Both require at least 20 queries and an NXDOMAIN fraction of at least 0.50. DGA adds diversity and entropy conditions. The implication depends on the shared thresholds and grain. The converse fails on three observed keys.

## Features and rules

[Aggregation](../src/dns_security_analytics/features/windows.py) uses half-open UTC minutes. Q counts all DNS rows, U counts distinct non-null normalized names, and R divides the number of response codes equal to 3 by Q, including rows without responses in the denominator. [Lexical features](../src/dns_security_analytics/features/lexical.py) use the full lowercased name with one final root dot removed. L is mean character length and H is mean per-name base-2 Shannon character entropy in bits. Each available event contributes to the means, including repetitions. H does not measure the entropy of the set of names.

All comparisons are inclusive. Every condition in a row must hold. A missing compared feature fails its condition. Rules run independently.

| Rule | Severity | Conditions |
|---|---|---|
| HIGH_DNS_FREQUENCY | Medium | Q ≥ 100 |
| HIGH_NXDOMAIN_RATIO | Medium | Q ≥ 20 and R ≥ 0.50 |
| DGA_LIKE | High | Q ≥ 20, U ≥ 20, R ≥ 0.50 and H ≥ 4.0 |
| TUNNEL_LIKE | High | Q ≥ 20, U ≥ 20, L ≥ 60 and H ≥ 4.0 |

### Window distributions

Each cell gives median / 95th percentile / maximum. Each window has equal weight. Percentiles interpolate between ordered values at zero-based position (n − 1)p. Calculations use unrounded values.

| Feature | Normal (110) | Malware (73) |
|---|---:|---:|
| Q | 12.5 / 88.4 / 248 | 40 / 40 / 40 |
| U | 4 / 25 / 86 | 40 / 40 / 40 |
| R | 0 / 0 / 0.0769 | 1 / 1 / 1 |
| H | 3.277 / 3.466 / 3.883 | 4.043 / 4.089 / 4.125 |
| L | 17.649 / 22.706 / 29.000 | 29.200 / 29.731 / 30.025 |

### HIGH_DNS_FREQUENCY

Four Normal windows (3.64%) crossed 100 queries. The largest remaining count was 93. The Malware maximum was 40. The four Normal windows all came from 10.0.0.34 on 2015-03-24, with zero NXDOMAIN responses.

| UTC minute | Q | U | A | AAAA | H |
|---|---:|---:|---:|---:|---:|
| 17:24 | 122 | 34 | 63 | 59 | 3.431 |
| 17:30 | 248 | 86 | 135 | 113 | 3.299 |
| 18:04 | 131 | 25 | 69 | 62 | 3.371 |
| 19:15 | 120 | 25 | 70 | 50 | 3.346 |

Repeated lookups and both address families contributed to volume. At 19:15, for example, 25 distinct names account for 120 queries. Dual-stack resolution, application startup or cache refresh could produce such bursts. The counts cannot identify the initiating process, establish retry behavior or show intent. A fixed minute boundary can split a burst.

### HIGH_NXDOMAIN_RATIO

In Malware, 71 windows reached R ≥ 0.50. Four of those had fewer than 20 events. All 67 windows reaching the volume threshold had R ≥ 0.9333 and 62 had R = 1. This yields 67/73 (91.78%). At 1970-01-01 00:41 UTC, 28 of 30 queries returned NXDOMAIN. No Normal window approached the ratio threshold. Stale configuration, search suffix expansion or repeated unavailable names could also generate failed lookups. Missing responses and resolver behavior affect R.

### DGA_LIKE

All 67 NXDOMAIN windows had U = Q, ranging from 23 to 40. Of these, 64 reached H ≥ 4.0 (87.67% of Malware windows). At 1970-01-01 00:20 UTC, 10.0.2.103 had Q = U = 40, R = 1, H = 4.113964 and L = 30.025. Three windows on that source and date missed only entropy.

| UTC minute | Q = U | NXDOMAIN count | H |
|---|---:|---:|---:|
| 00:04 | 40 | 40 | 3.976401 |
| 00:41 | 30 | 28 | 3.904069 |
| 00:55 | 40 | 40 | 3.997242 |

The lowest triggering H was 4.002683. Rounding H before comparison could change the result. Diverse failed queries with high character entropy are consistent with generated names. Randomized service identifiers combined with lookup failures could also satisfy the rule. Character frequencies alone cannot identify a generation algorithm.

### TUNNEL_LIKE

No triggering window exists. Applying Q, U, H and L in sequence leaves 39 → 10 → 0 → 0 Normal windows and 67 → 67 → 64 → 0 Malware windows. Length alone excludes every window. Even the highest mean length, at 00:20 in the example above, was 29.975 characters short of 60. The rule does not require NXDOMAIN. Legitimate encoded identifiers can be long and diverse. Short or infrequent encoded names can escape this conjunction, and the window mean can dilute individual long names. Zero activations cannot establish absence of tunneling.

## Offline threshold sensitivity

Only one condition of one rule was varied in each trial. Other detectors retained their original settings, even where a condition had the same name. The script passes a temporary rule copy to the existing evaluator and compares the resulting keys with persisted matches. The grid uses small count steps, fractions, tenths or twentieths of a bit and five- or ten-character steps. These are local perturbations without an optimization target. Bold values mark the observed baseline. Other values are hypothetical.

| Rule and varied condition | Thresholds in order | Normal activations | Malware activations |
|---|---|---|---|
| Frequency Q | 80, 90, **100**, 110, 120 | 8, 6, **4**, 4, 4 | 0 throughout |
| NXDOMAIN Q | 15, **20**, 25, 30 | 0 throughout | 68, **67**, 66, 66 |
| NXDOMAIN R | 0.40, **0.50**, 0.60, 0.70 | 0 throughout | 67 throughout |
| DGA Q | 15, **20**, 25, 30 | 0 throughout | 64, **64**, 63, 63 |
| DGA U | 15, **20**, 25, 30 | 0 throughout | 64, **64**, 63, 63 |
| DGA R | 0.40, **0.50**, 0.60, 0.70 | 0 throughout | 64 throughout |
| DGA H | 3.90, 3.95, **4.00**, 4.05, 4.10 | 0 throughout | 67, 66, **64**, 32, 3 |
| Tunnel Q | 15, **20**, 25, 30 | 0 throughout | 0 throughout |
| Tunnel U | 15, **20**, 25, 30 | 0 throughout | 0 throughout |
| Tunnel H | 3.90, 3.95, **4.00**, 4.05, 4.10 | 0 throughout | 0 throughout |
| Tunnel L | 50, 55, **60**, 65, 70 | 0 throughout | 0 throughout |

The entropy response is asymmetric. Reducing H by 0.05 adds two DGA windows, while increasing it by 0.05 removes 32. The median H among the 64 baseline DGA windows is 4.049210. The NXDOMAIN ratio grid lies in the observed gap between the two captures among volume-eligible windows. The frequency count stays flat from 100 through 120 because the lowest match is exactly 120. Flat results apply only to the values tested.

### Combined detector coverage

For each trial the script unions the changed rule's keys with all unchanged detector keys. This measures the impact on distinct windows without jointly retuning thresholds. At DGA H = 4.05, Malware records fall from 131 to 99, yet 67 Malware windows still alert because the NXDOMAIN rule covers the 32 lost matches. Raising only NXDOMAIN Q to 25 removes one NXDOMAIN record but leaves its DGA match. Lowering it to 15 adds one distinct Malware window. Normal coverage follows frequency alone. The [trial table](detector_tables/sensitivity.csv) reports these unions separately from individual activations.

## Reproduction and limits

From the Windows checkout with the existing [virtual environment](windows_setup.md), accepted reference logs, PCAPs, private .env.ctu and running CTU PostgreSQL service, run the following in PowerShell. No Superset session is required.

```powershell
$py = '.\.venv\Scripts\python.exe'
& $py scripts/analyze_detectors.py
& $py -m pytest -q
& $py scripts/test_isolated.py --disposable -ra
git diff --check
```

The first command regenerates aggregate CSVs and prints the verification counts and frequency query types. The last Python command runs fixture writes only in a separate temporary PostgreSQL instance. Do not run the processing pipeline to reproduce this read-only study.

- [Per-source counts](detector_tables/sources.csv) and [pairwise intersections](detector_tables/intersections.csv) describe persisted matches.
- [Condition counts](detector_tables/gates.csv) distinguish individual and cumulative passes in the listed order within each rule and capture.
- [Feature distributions](detector_tables/features.csv) include means, ranges and quantiles for all windows and each nonempty triggering subset. Subsets overlap.
- [Sensitivity](detector_tables/sensitivity.csv) includes baseline reruns, hypothetical counts, signed changes and combined coverage by capture.

The two selected samples have different durations and source composition. One IPv4 source accounts for 72 of 73 Malware windows. Adjacent minutes from one host may be dependent. Neither the provenance label nor the agreement of two logically nested rules provides independent window-level ground truth. These results describe activation in the recorded samples. They cannot establish classification performance, malicious intent or generalization to other networks.
