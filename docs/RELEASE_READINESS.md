# Release Readiness

This checklist separates implementation review, reproducible regression testing
and publishing. It does not certify every protocol variant or promise complete
network coverage. No release version/tag is assigned by running these tests.

## Gates

- Review current specialized confidence paths against the [confidence inventory](SERVICE_DETECTION_TESTS.md#identification-confidence-review).
- Run `make ci` with the Go version pinned in `go.mod`; retain lint, test, race and coverage results.
- Start the authorized Windows/Linux Metasploitable3 fixtures, wait for services to settle, and run the two-VM regression below. Investigate missing baseline services; do not skip a failed host or relabel silence as closed.
- Review JSON coverage and stderr warnings alongside elapsed time. Explain unresolved outcomes and differences between runs before promotion.
- Review `CHANGELOG.md` Unreleased entries, compatibility notes and remaining limitations. Leave historical released sections unchanged.
- Promote only through a reviewed `dev` to `main` merge-commit PR, then explicitly select a semantic version and publish its tag as described in [release workflow](RELEASE_WORKFLOW.md). Do not publish from the validation branch.

## December 9 Integration Check

The temporary pre-release branch combines Android, compact Termux reports and
CLI timing/quiet-output changes without updating protected `dev` or `main`.
`make ci` passes on the combined tree with 74.7% statement coverage. A combined
`--quiet --mobile` regression covers both table and streaming results; compact
summaries must not bypass quiet mode. The APK host suite has 51 passing JVM tests.

Production packaging uses a separate application ID, minification with retained
Go JNI classes, minimum API 31, target API 37 and ARM64/x86_64 libraries. The
build scripts check metadata and 16 KB ZIP/ELF alignment. Signing fixtures use
disposable keys; the persistent production identity is pinned separately in
`android/release-certificate.sha256`. The signing environment is restricted to
`v*` tags and requires maintainer approval, with administrator bypass disabled.
Key creation/configuration does not publish an APK or assign a release tag.

An offline Linux-amd64 GoReleaser snapshot (publication disabled) also validates
the archive/package path and unified checksums for the signed Android preview
and public certificate. This narrowed packaging smoke does not establish the
complete Darwin/Windows/ARM64 release matrix. The preview uses version
`0.0.0-rc.1`, code 1, so a later normal release with the same signing identity
and a higher workflow-run version code can update it.

Initial clean-runner Android CI attempts failed during Maven dependency
resolution, including HTTP 429; they were not test assertion failures. Dependency
preparation now retries separately with a cap, while actual test/build tasks
are never wrapped in those retries. Preserve initial failures when assessing CI.

No device is connected to this development VM. The maintainer subsequently
reported successful physical use of the minified, persistently signed production
preview and confirmed a signing-key backup outside the VM. These reports do not
independently verify encrypted backup recovery, signed-update continuity or every
permission/screen-off/device-matrix case. Those remain separate follow-up checks.

The separately recorded VPN experiment still leaves inconclusive ports with
desktop defaults. Do not treat successful adjusted-profile runs, unit tests or
APK packaging as closure of full-range CONNECT stability work. Raw lab reports,
target identities, keystore contents and credentials are not part of this document.

## December 11 Release Decision

The v2.7.0 candidate adds bounded deferred CONNECT retry rounds and automatic
isolated-timeout verification. It preserves first-pass evidence and only changes
final states following actual later observations. Explicit retries (including
zero), fixed timeouts, mobile/ghost and source-controlled modes retain their
separate policies; full-range worker growth is bounded and reported in JSON.
Tests cover mixed responses, exact accounting, duplicate inputs, streamed opens,
cancellation, shared attempt/time budgets and per-host overrides without live
targets. Local root `make ci` passes with 75.1% total statement coverage.

Android's updated production preview passes 53 debug-host JVM tests, release
lint, minification/assembly, manifest/native ABI/16 KB alignment checks and
persistent-signature verification. DEV diagnostics cannot be activated in the
release build. Host-side tests do not substitute for physical runtime testing.

The previous VPN target and both local VM fixtures were unavailable during this
attempt. The maintainer explicitly chose publication with deterministic tests
and **without a new live VM/VPN regression**. This waives that publication gate,
not the underlying uncertainty: no new throughput claim or general network
stability sign-off is made. Historical lab failures and measurements above/below
remain valid records of their own revisions, not tests of this candidate.
Protected PR checks and artifact/signing checks must still pass before promotion
and distribution; no branch protection or signing approval is bypassed.

Pre-release `govulncheck` v1.7.0 found reachable standard-library advisories on
Go 1.26.10. The final candidate requires Go 1.26.12 and x/net v0.64.0 (including
the Android module), with matching Docker/build-script pins. A fresh analysis of
both modules reports zero reachable and zero imported-package vulnerabilities.
It retains module-only [GO-2026-7038](https://pkg.go.dev/vuln/GO-2026-7038), whose
affected decoding path is not imported/called by this build; the database lists
a Go 1.27.5 fix. This is a point-in-time reachability result, not an advisory-free
standard library or a general security guarantee.

## Two-VM Regression

The opt-in test defaults to the authorized lab fixtures `10.0.11.6` (Windows)
and `10.0.11.9` (Linux). Override them only with explicitly authorized targets.
It does not log in, install anything, change NICs/firewalls or invoke another
scanner. Unlike older smoke tests, unreachable VMs fail rather than skip.

```bash
git rev-parse HEAD
git status --short
go version
GOMAP_RUN_RELEASE_LAB_TESTS=1 GOMAP_LAB_REVISION=$(git rev-parse HEAD) \
  GOMAP_LAB_WINDOWS_IP=10.0.11.6 GOMAP_LAB_LINUX_IP=10.0.11.9 \
  go test ./pkg/app -run '^TestReleaseLabRegression$' -count=1 -timeout=15m -v
```

Use `GOTOOLCHAIN=go1.26.12` when the host's default toolchain differs from the
repository pin. The timeout bounds the test process; it is not the per-port
timeout. Allow the previous scan to finish before starting another.

| Profile | Scope Per Host | Workers | Dial Timeout | Rate Per Host / Global |
| --- | --- | ---: | ---: | ---: |
| quick-1 / quick-2 | Current curated default TCP set | 32 | 750 ms | 500 / 1000 |
| deep | Explicit 20-port service set in the test, with deep detection | 32 | 750 ms | 500 / 1000 |
| full | TCP 1-65535 | 128 | 150 ms | 500 / 1000 |

All profiles use CONNECT, service detection, explicit targets without host
discovery, zero retries and fixed dial timeouts (adaptive tuning disabled).
Service probes retain their existing bounded protocol timeouts. The full
profile's shorter dial timeout controls the cost of silent ports on this local
network; it is not suitable as an unvalidated VPN/remote default. These are
controlled regression profiles, not default-speed claims or a comparison with
another scanner.

The regression checks known fixture anchors (FTP/HTTP/SMB on both, Windows RPC
and Linux SSH), host/port deduplication, explicit service/confidence/evidence,
requested/open/closed/unresolved accounting, metrics and label conservatism.
It validates JSON, then renders the same observations through JSONL and CSV
and compares state/service/version/confidence/evidence without timestamps.
These format comparisons deliberately do not rescan changing targets. Separate
CLI/output regressions run in normal CI. Raw responses stay in temporary files;
only reviewed, aggregate results belong in public documentation.

## CONNECT Repeatability Matrix

Use this narrower opt-in matrix to isolate discovery from service-probe time.
It runs the curated TCP set three times at each of 32 and 128 workers on both
authorized VMs, sequentially. Each scan uses a fixed 150 ms timeout, zero
retries, and per-host/global limits of 500 connection attempts per second.
This short timeout is a local-lab profile, not a VPN recommendation.

```bash
GOMAP_RUN_CONNECT_VARIANCE_TESTS=1 GOMAP_LAB_REVISION=$(git rev-parse HEAD) \
  GOTOOLCHAIN=go1.26.12 go test ./pkg/scanner \
  -run '^TestConnectVarianceLab$' -count=1 -timeout=4m -v
```

Set `GOMAP_LAB_WINDOWS_IP` and `GOMAP_LAB_LINUX_IP` to override the same two
authorized defaults. `GOMAP_LAB_PORTS=-` explicitly opts into TCP 1-65535;
increase the process timeout (for example `-timeout=60m`) for that silent-port-heavy matrix. The default
command does not execute a full-range live benchmark. Keep these runs separate
from other scans and record competing CPU/network workloads.

The test reports scope/confirmed-state throughput and minimum, maximum, mean
and spread for identical settings. It fails on missing baseline services,
duplicate results, inconsistent accounting or any changed open-port set,
including changes between worker profiles. Such failures require investigation:
dynamic listeners, VM restarts and filtering are not automatically scanner bugs.
Filtered/unknown ports remain inconclusive even when every repetition agrees.
Do not select only passing/fast runs or treat the fixed fixture anchor list as
an exhaustive inventory. Keep private logs outside the repository.

Normal CI separately runs `TestConnectRepeatabilityUnderMixedFailures` without
network access: 1024 and 65535 unique ports (plus duplicate inputs), 1/32/128
workers and zero/one retry. Synthetic timeouts, refusals, successful retries and
yielded completion order must preserve exact open sets, streamed results,
connection closure and diagnostic accounting. This validates bookkeeping, not
kernel packet delivery or live-network completeness.

### Curated Matrix Record

On October 21, 2026, the default matrix passed all twelve scans on production
revision `3e7b8051d3ab5f74a9825108154a56134f753c21` with test-only additions.
Windows retained the same 20 open ports and 976 refusals in every run; Linux
retained the same seven open ports, two refusals and 987 timeout-inferred ports.
The test compared port identities, not just these counts. No service detection,
firewall/NIC changes or external scanner was involved in this matrix.

| Host Role | Workers | Samples | Min / Max / Mean | Spread |
| --- | ---: | ---: | --- | ---: |
| Windows | 32 | 3 | 3.060 / 3.383 / 3.255 s | 0.322 s |
| Windows | 128 | 3 | 3.355 / 3.441 / 3.387 s | 0.085 s |
| Linux | 32 | 3 | 4.905 / 5.162 / 4.991 s | 0.256 s |
| Linux | 128 | 3 | 3.391 / 3.956 / 3.681 s | 0.564 s |

Durations/spreads are truncated from individual high-resolution measurements;
rounded endpoint subtraction can differ by 1 ms. Local lint compilation
overlapped part of the run, so this is a repeatability observation, not a
CPU-isolated benchmark. More workers did not consistently improve Windows
timings. These results justify neither changing defaults nor closing the
full-range/VPN stability task. The live matrix covered 996 ports per host,
not 65535; the full-range matrix in this change used simulated connections.

## Reporting Template

The [October 22 full-range CONNECT matrix](CONNECT_BENCHMARK.md) extends these
records with twelve discovery-only scans across local Windows/Linux and an
authorized VPN target. It uses different rates/timeouts from the earlier
release regression. Its retained Windows open-set change and inconclusive
outcomes must not be summarized as a universal stability pass.

Record the code revision (and dirty source diff, when applicable), toolchain,
OS/network/VM setup, date, exact profile settings and whether either VM restarted.
For each profile and host, report:

```text
profile | requested | open | refused/closed | unresolved | inferred filtered | duration
```

Include baseline-anchor and format-check outcomes. Report quick-run minimum,
maximum and variation only for identical settings. Do not compare the deep and
full profiles as equal workloads. Keep incomplete/aborted/failed runs visible;
do not select only the fastest or fullest run. A passing metadata regression
with unresolved ports is not proof of complete discovery. Filtered is an
inference from silence; it overlaps unresolved rather than adding extra ports.

## Validation Record

Final regression: **October 21, 2026**, starting at `13:33:21 UTC`, on Linux
with Go 1.26.9 and the two authorized VirtualBox Metasploitable3 VMs. Tested
production revision: `ef1d6c0097a4bb03cab595a9c0e8e2b623487ae4`. Subsequent
changes in this review add documentation and a deterministic deadline-failure
test, not production behavior. This is unreleased code, not a new v2.5.0 build.

| Profile | Host Role | Requested | Open | Refused/Closed | Unresolved / Inferred Filtered | Scan Duration, Both Hosts |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| quick-1 | Windows | 996 | 22 | 974 | 0 | 28.754 s |
| quick-1 | Linux | 996 | 7 | 2 | 987 | 28.754 s |
| quick-2 | Windows | 996 | 22 | 974 | 0 | 27.526 s |
| quick-2 | Linux | 996 | 7 | 2 | 987 | 27.526 s |
| deep | Windows | 20 | 16 | 4 | 0 | 1.975 s |
| deep | Linux | 20 | 7 | 1 | 12 | 1.975 s |
| full | Windows | 65535 | 39 | 65488 | 8 | 332.694 s |
| full | Linux | 65535 | 9 | 2 | 65524 | 332.694 s |

All four final profiles passed their baseline anchors, deduplication, coverage
accounting, conservative-label and JSON/JSONL/CSV preservation checks. The full
run observed **48 open ports**. Durations are JSON `duration_ms`, shared across
both sequential hosts, not per-host times. The identical quick profiles range
from 27.526 to 28.754 s (mean 28.140 s, spread 1.228 s). The full test process
took 391.73 s including all profiles and report checks. Host-side CI, fuzzing
and cross-compilation also ran during parts of validation; timings are not a
CPU-isolated benchmark or comparable to previous unrestricted-rate samples.

Earlier preliminary runs included a missing-Linux-anchor failure followed by
recovery; that run is **not approved**. Its subsequent full profile observed
39/9 open ports, zero Windows unresolved and 65524 Linux unresolved, in
304.336 s. A prior full-range attempt using the unadjusted 750 ms / 32-worker
profile was deliberately stopped to bound silent-port cost, not counted as a
successful validation. The final green run does not erase those observations
or explain their cause. No VM firewall/NIC settings were changed to obtain it.

Local final checks passed lint, unit tests, race tests and the 40% coverage
floor, with **71.8%** total coverage. Specialized regression tests passed 20
race-detector repetitions; binary-parser and bounded-stream fuzz campaigns
passed (10722 and 13681 executions respectively). Windows amd64 and macOS
arm64 cross-builds passed; these are build checks, not runtime platform tests.

**Sign-off scope:** the current confidence review, two-VM regression and
changelog/known-limit review are complete. Network completeness remains
inconclusive, especially for Linux. This record supports a reviewed promotion
decision, not automatic publication, zero-defect claims or closing the separate
full-range stability/SYN/netlink roadmap tasks.

## v2.6.0 Candidate Validation

The candidate adds backwards-compatible opt-in features and therefore uses a
minor version, not a patch. Production revision
`4f0d3530dda8db1cec9b19d8d1bc4f2b9709bff1` passed `make ci` with Go 1.26.9:
lint, unit/race tests and 72.5% total coverage against the enforced 60% floor.
The unrelated local ignore-file change is excluded from the candidate.

The final two-VM regression started on October 22, 2026 at 13:42:14 UTC.
Both quick profiles passed their baseline, accounting and output checks:

| Profile | Host Role | Open | Refused/Closed | Unresolved | Duration, Both Hosts |
| --- | --- | ---: | ---: | ---: | ---: |
| quick-1 | Windows | 20 | 976 | 0 | 26.062 s |
| quick-1 | Linux | 7 | 2 | 987 | 26.062 s |
| quick-2 | Windows | 20 | 976 | 0 | 27.138 s |
| quick-2 | Linux | 7 | 2 | 987 | 27.138 s |

The subsequent deep profile failed: both hosts returned zero opens and 20
timeouts, missing every required baseline anchor. Independent checks then
found failed/incomplete ARP resolution for both VMs, no ping responses and no
direct Linux SSH connection. This does not establish the cause of the outage.
The full profile was interrupted to avoid scanning unavailable fixtures; the
84.375 s test process is **not a successful full regression**.

That attempt blocked promotion until the fixtures were restored and the entire
regression was repeated; it is retained above rather than treated as a pass.

### Restored-Fixture Sign-Off

The complete repeat started at 14:12:44 UTC on October 22, 2026 and passed on
revision `2e8e2644c853028be0875560ba417ec24370343c`. Its production code is
identical to the CI-validated `4f0d353` candidate; the intervening commit only
records the failed attempt. Neither recovery nor altered VM/firewall settings
were used to turn uncertain outcomes into confirmed states.

| Profile | Host Role | Requested | Open | Refused/Closed | Unresolved | Duration, Both Hosts |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| quick-1 | Windows | 996 | 20 | 976 | 0 | 26.559 s |
| quick-1 | Linux | 996 | 7 | 2 | 987 | 26.559 s |
| quick-2 | Windows | 996 | 20 | 976 | 0 | 27.105 s |
| quick-2 | Linux | 996 | 7 | 2 | 987 | 27.105 s |
| deep | Windows | 20 | 16 | 4 | 0 | 1.847 s |
| deep | Linux | 20 | 7 | 1 | 12 | 1.847 s |
| full | Windows | 65535 | 37 | 65498 | 0 | 293.969 s |
| full | Linux | 65535 | 9 | 2 | 65524 | 293.969 s |

All profiles passed baseline-anchor, deduplication, coverage, conservative-label
and JSON/JSONL/CSV preservation checks. Every unresolved outcome above was a
timeout, not a confirmed closure. The full profile observed 46 open ports; the
whole test process took 349.741 s. Identical quick profiles reported the same
counts and a 0.546 s duration spread. These controlled observations are
not a CPU-isolated performance guarantee or an explanation of the earlier outage.

**Promotion gate: passed for the documented v2.6.0 CONNECT/format scope.**
Accept incomplete Linux coverage as a disclosed limitation, not complete
discovery. Promotion still requires the protected PR checks and a merge commit;
tagging and distribution verification remain separate publishing steps.
Full-range network stability and disconnected end-to-end SYN/native netlink
rollback remain explicit limitations, not completed work. Additional identity
fingerprints and lab examples are deferred improvements, not release claims.

### Toolchain Security Follow-Up

The subsequent `govulncheck` v1.7.0 run flagged
[GO-2026-6809](https://pkg.go.dev/vuln/GO-2026-6809) in the Go 1.26.9 standard
library. The advisory was published October 21 and is fixed in Go 1.26.10.
The candidate minimum, README and Docker builder now select the patched release.
Publishing was held for fresh validation rather than relying on the earlier
compiler's sign-off. On Go 1.26.10, `make ci` then passed lint, unit/race tests
and the 60% coverage floor (72.5% measured); `govulncheck` v1.7.0 reported no
vulnerabilities. This is a point-in-time advisory check, not a security guarantee.

The complete lab regression on patched candidate
`0830a4928eb7fbac89ff4ef8e28110adf5e90c7d` started at 14:28:29 UTC and passed
all four profiles, baseline anchors, accounting and JSON/JSONL/CSV checks:

| Profile | Host Role | Requested | Open | Refused/Closed | Unresolved | Duration, Both Hosts |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| quick-1 | Windows | 996 | 22 | 974 | 0 | 27.177 s |
| quick-1 | Linux | 996 | 7 | 2 | 987 | 27.177 s |
| quick-2 | Windows | 996 | 22 | 974 | 0 | 27.176 s |
| quick-2 | Linux | 996 | 7 | 2 | 987 | 27.176 s |
| deep | Windows | 20 | 16 | 4 | 0 | 1.849 s |
| deep | Linux | 20 | 7 | 1 | 12 | 1.849 s |
| full | Windows | 65535 | 39 | 65496 | 0 | 296.773 s |
| full | Linux | 65535 | 9 | 2 | 65524 | 296.773 s |

The test process took 353.505 s; the full profile observed 48 open ports.
All unresolved outcomes remained timeout-inferred, not confirmed closures.
Windows counts differ from the earlier compiler's run (22 versus 20 curated,
39 versus 37 full-range); these non-simultaneous samples do not establish a
compiler effect or general stability. Both records remain visible. No recovery,
VM login or NIC/firewall changes were performed by this regression.

**Final candidate gate: passed for this bounded CONNECT/format and toolchain
scope, subject to protected PR checks.** General live-network stability and
privileged SYN/netlink validation remain disclosed limitations, not release
claims. Subsequent documentation-only commits do not change this tested code.

### Publication Resumption, November 4, 2026

The October 22 promotion was delayed by GitHub Actions result processing; no
v2.6.0 tag was published during that attempt. The resumed publication uses
November 4 as its changelog date and retains all earlier validation dates.
Production source and dependency versions are unchanged from the patched
candidate above; this resumption does not claim a fresh live-VM regression.

An updated `govulncheck` v1.7.0 analysis with Go 1.26.10 found zero reachable
vulnerabilities and zero advisories in imported packages. It reported two
module-only advisories in unused `golang.org/x/net/html` code,
[GO-2026-6866](https://pkg.go.dev/vuln/GO-2026-6866) and
[GO-2026-6860](https://pkg.go.dev/vuln/GO-2026-6860), fixed upstream in x/net
v0.62.0. These are retained findings, not a claim of an advisory-free dependency
graph. The frozen candidate keeps x/net v0.60.0; dependency maintenance remains
follow-up work and future changes must repeat the relevant checks.

## Known Limitations

- TCP silence, packet loss, filtering, VM load/restarts and dynamic listeners can change counts. Full-range stability across constrained VirtualBox/VPN networks remains a roadmap task, not a solved consequence of these tests.
- Generic protocol evidence is not a product/OS assertion. Version/evidence strings and confidence may change conservatively while structured per-result schemas and CSV headers remain stable.
- TLS and RDP certificate collection does not verify trust. Hostnames are observed names, not authenticated identities. AJP/JRMP/RPC/SMB versions describe protocols; IIS does not identify a Windows release.
- Current SNMP auth/privacy algorithms, NetBIOS/Memcached reassembly and kernel-delegated IPv4/IPv6 fragment handling are bounded documented subsets, not universal support.
- The separate [December 17 native lab](NATIVE_LAB.md) validates bounded loopback SYN discovery, native netlink rollback and signal cleanup against the recorded Linux kernel. The historical CONNECT regressions above do not establish that result. Other kernels, two-node routing, loss/filtering and platform restrictions remain separate validation work.
- Private scan data, arbitrary captured payloads and credentials must not enter commits or release assets. Checksums detect mismatched artifacts but are not themselves independent publisher authentication; APT signing has its separate trust model.

These limitations belong in release notes. A blocked gate should remain explicit
instead of being converted into a release-ready claim.
