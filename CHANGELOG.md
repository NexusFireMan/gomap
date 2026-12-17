# Changelog

All notable changes to this project will be documented in this file.

Note: this changelog is maintained from this point forward in the project history.

## Unreleased

### Added

- Report nonzero SMB server GUIDs and advertised signing policy from validated native negotiations; attempt one bounded NetBIOS session on TCP/139 without following retargets or starting authentication.
- Expose safe, unambiguous computer/group names from correlated UDP/137 NBSTAT replies only in deep mode, including computer hostname metadata. Keep default/controlled modes private and omit statistics/MAC data in all modes.
- Recognize explicit IRC product/version numerics for UnrealIRCd, InspIRCd, ratbox, Charybdis, Solanum, ngIRCd, hybrid and ircu; retain matching evidence/server names and answer at most two registration PINGs on the existing connection/deadline.
- Add deterministic identity, malformed/truncated response, fragmented SMB/session, IRC PING/PONG and disclosure-policy regressions with a bounded identity-parser fuzz target; no live targets required.

### Changed

- Clarify that SMB GUID/signing policy, NBSTAT names and IRC disclosures are unverified server declarations, not authenticated identities, OS attribution or security-enforcement tests.

### Fixed

## [2.7.0] - 2026-12-11

Security baseline: Go 1.26.12 and `golang.org/x/net v0.64.0` replace the
preceding compiler/dependency pins after pre-release vulnerability analysis.
Historical validation records retain the versions they actually used.

### Added

- Prepare minified Android production APK checks and tag-release packaging: separate production/development IDs, retained JNI entry points, validated version metadata, a disposable signing fixture, persistent-key fingerprint verification, public certificate and unified APK checksums. Missing signing configuration blocks publication; physical production-variant validation remains required.

- Add local in-APK DEV diagnostics (debug default on, configurable): bounded five-second process CPU/memory/FD and device battery/thermal/screen-state sampling, frozen summaries and raw samples in explicit JSON export. Preserve nulls for unavailable metrics, separate collector failures from scan failures and finalize after cancellation/cleanup. Add deterministic sampling/unit/lifecycle/export/UI tests and a reproducible phone comparison guide; no extra permissions, telemetry uploads or app-exclusive energy claims.

- Add Android Conservative/Balanced/Fast performance presets and a bounded TCP connection-timeout slider. Preserve Balanced/CLI defaults, shared cross-phase socket pacing, service-identification budgets and scan/result limits. Freeze selected parameters and record native applied settings in JSON; add no-network profile/validation/propagation/consent/export/UI fixtures. Device performance and battery validation remains pending.

- Keep Android scans running when the activity stops or the screen locks using an explicit-start, non-exported foreground service, application-scoped controller, private Stop/open notification and bounded partial CPU wake lock. Release resources on all exits, retain partial results, do not restart after process death and report the two-hour safety cutoff as incomplete. Request notification permission without automatic scans; document Doze/OEM/network limits and add fake-backend service/lifecycle/cleanup tests.

- Add Android discovery/port phase progress and elapsed time, using native phase totals and delivered observations rather than inferred completion. Group visible results by host with independent expand/collapse, observed open counts and unambiguous disclosed names; preserve flat exports, full coverage, cancellation and scan budgets. Add deterministic phase-order/bounds/grouping/UI regressions.

- Add Android Custom/Common (1000)/All (65535) port profiles and best-effort initial local-IP autofill without external IP queries, automatic scans or overwriting edits. Preserve manual input/consent and frozen profile metadata. Raise survey scope to 65535 host-port pairs with explicit open-result safety failure, adaptive worker sharing, indexed/coalesced large lists and streaming JSON export; retain legacy bridge and CLI defaults. Add deterministic full-range/profile/address/export/UI regressions.

- Extend the development Android APK with bounded IP/CIDR TCP host discovery, responding/no-response/unknown host evidence, separate discovery coverage, host/port views and optional Go-native services/banners with per-port budgets. Share pacing across hosts/phases, preserve host identity in rows/exports and leave skipped host-port pairs unreported. Retain the original connection-only bridge contract and CLI defaults; add deterministic discovery/parser/lifecycle/UI regressions. Record user-reported initial Pixel 8 Pro/GrapheneOS/Android 17 validation separately from the new features.

- Add an experimental Android CONNECT library foundation: cancellable native sessions, bounded JSON events with explicit partial coverage, lifecycle/negative fixtures, separately pinned binding tools and a repeatable Android 12/API 31 ARM64/x86_64 AAR build with static SDK/ABI/16 KB ELF checks. No Android runtime certification, privileged support or CLI behavior change is included.
- Add a native Kotlin/Compose development APK (minimum API 31, target API 37): explicit authorization and Start/Stop, bounded background JNI consumption, state filters, partial coverage, foreground cancellation, English/Spanish resources and explicit JSON document export without scan-history persistence. Add deterministic controller/protocol/UI tests, narrow/large-font host screenshots, compiled loopback instrumentation and a separate Android build workflow. Physical JNI, permission/lifecycle and OS-matrix validation remain pending; debug artifacts are not public releases.
- Add `-q`/`--quiet` for text triage without artwork, progress or final summaries; retain results and stderr warnings, leaving structured reports complete.
- Surface bounded HTTP redirect/possible-vhost hints without following URLs or resolving disclosed names; add optional `http_redirect` to JSON/JSONL and preserve CSV headers.

- Add experimental opt-in `--mobile` scan defaults and compact text blocks for Termux/narrow terminals. Honor explicit global-rate disabling and manual settings, keep desktop defaults and structured row schemas unchanged, and record the selected profile in optional JSON metadata. Physical Android validation and packaging remain pending.

- Add a static Astro/Starlight project portal alongside signed APT on GitHub Pages, with README-derived reference pages, local search and responsive documentation. Validate composition without altering package/key/metadata paths; keep website builds separate from signing credentials.

### Changed

- Defer configured CONNECT retries until the initial pass finishes; bound isolated timeout verification to a shared 2048-attempt/10-second connection budget. Preserve original/later evidence, explicit retry/fixed/mobile/source controls, pacing and conservative states. Record the actual primary worker limit and permit bounded automatic worker growth for large, high-latency desktop scopes.

- Extend `--mobile` field blocks to scan headers and final diagnostic/exposure/performance/coverage summaries. Render final text with a bounded write buffer instead of retaining another complete report; preserve explicit uncertainty, evidence, desktop presentation and machine-readable rows, and propagate flush errors.

- Bound the UDP result channel by active workers and drain results during production, rather than buffering the whole requested port range; preserve sorted observations, uncertain states and duplicate-port handling.

### Fixed

- Keep filtered/unknown states inconclusive unless a later connection or refusal supplies new evidence. Deterministic regressions cover retry ordering, cancellation, shared budgets and host overrides. No new live VPN/VM benchmark was performed for this release, at maintainer request; full-range network stability is not certified.

- Keep Android DEV diagnostics controls exclusive to debug builds and reject enabling the collector in production; retain debug diagnostics and add build-variant policy tests.

- Preserve quiet output when combined with compact Termux summaries, including streaming; cover the combined mobile/quiet modes during pre-release integration.
- Resolve repository-relative APK paths before running native archive checks from the binding module; exercise that path in the disposable signing fixture.
- Separate bounded dependency-resolution retries from Android tests/lint/assembly, with no-test fixture coverage; retain actual test failures instead of rerunning assertions after repository throttling.

- Hide closed and unknown ports from the Android port list: default to open plus filtered, with an open-only filter. Preserve all native observations, coverage counts and JSON export evidence.

- Apply the Android survey host-port budget after CIDR discovery instead of rejecting the entire candidate network. Scan only responding hosts when they fit; otherwise stop before port scanning with an explicit scope error. Preserve silent/skipped pairs as unreported, bounded delivery and shared rate/concurrency limits; add deterministic sparse/dense/empty network regressions.
- Let adaptive CONNECT deadlines reflect measured response latency and variation, including connection refusals, instead of always capping at configured timeout + 100 ms. Exclude retry-slot/pacing queues from samples and record the first response before releasing parallel workers. Keep bounded silence backoff, configured limits, retry defaults and conservative state classification; VPN timing/coverage gains require like-for-like live validation.

## [2.6.0] - 2026-11-04

### Added

- Add opt-in CONNECT `--recover-timeouts`: eight extra connections and three seconds of accumulated recovery time shared across hosts, cancelable global/per-host pacing, broad-silence guards, original/later JSON observations and reconciled final coverage. Stream newly recovered opens once with conservative un-fingerprinted labels; preserve defaults and reject UDP/SYN/controlled-profile combinations.
- Retain the initial test-only selective CONNECT recovery experiment with deterministic attempt/time/pacing guards and opt-in current/historical comparisons. Its limited benefits and persistent-silence costs are recorded separately from the later opt-in runtime feature.
- Record a twelve-run full-range native CONNECT benchmark across authorized Windows/Linux and VPN fixtures, including worker-count timing spread, open-set changes, incomplete coverage and separate targeted follow-up checks; preserve production defaults and leave general stability validation open.
- Add deterministic CONNECT repeatability tests across worker counts, retries and the full TCP range, plus an opt-in lab matrix reporting open-set changes, confirmed-state throughput and timing spread without service probes.
- Add an opt-in two-VM release regression: repeated quick CONNECT scans, deep probes, full TCP range, explicit coverage accounting and JSON/JSONL/CSV preservation checks on the same captured observations. Fail rather than skip unavailable lab hosts or missing baseline services.
- Add bounded RESP2 INFO, IRC registration and generic write-first transaction readers with deterministic split/truncation/error fixtures, loopback exchanges, early-completion/message-boundary tests and fuzz targets. Cover numeric replies, POP3 CAPA, tagged IMAP CAPABILITY and HTTP/RTSP/SIP response framing used by existing probes.
- Add deterministic LDAP/LDAPS and TDS PRELOGIN regression fixtures covering split reads, truncation/errors, final EOF bytes, message boundaries, malformed fields, bounded packet assembly, unchanged requests and fixed deadlines; add loopback exchanges and fuzz targets without external hosts.
- Add strict `--host-config` JSON overrides for exact-IP CONNECT/UDP timeout, adaptive timing and retry settings, with per-host initial settings in JSON run metrics.
- Add opt-in `--capture-unknown` bounded hex samples in existing evidence fields and `--evidence-bytes` (1-1024); suppress common sensitive markers/ASN.1 samples and restrict capture output files to Unix mode 0600. Arbitrary payloads may still contain sensitive data.
- Add guarded Linux namespace UDP validation for positive responses, silent listeners and closed ports, verifying the kernel ICMP type 3/code 3 quotation against the fixture's UDP destination.
- Add per-host/global coverage and performance summaries, separating scope throughput from confirmed open/closed throughput without inferring closed states from silence or missing SYN diagnostics.
- Add JSON run metrics with build/version, whitelisted requested options, actual per-host engine (including SYN fallback), and preparation/discovery/combined scan-service timings; retain legacy duration and per-result formats. JSONL/CSV summaries use stderr.

- Add deterministic stream-framing, greeting/conversation and HTTP/TLS regressions across DNS/TCP, MySQL, ONC RPC, SMB, AJP, DCE/RPC, JRMP, RDP and mail/FTP paths, with bounded-reader and handshake/header fuzz invariants.
- Add deterministic CLI parser regressions for defaults, invalid arguments, normalization, aliases, unchanged caller arguments, duration boundaries and maintenance-option validation; no scan or maintenance actions run in these tests.
- Add opt-in `--stream` for completed CONNECT open-port results in text or JSONL, with serialized writes, completion-order delivery, unchanged JSONL records and no duplicate final table/records.
- Add CONNECT inferred-filtered counts and per-issue states plus configured/last-attempt timeout budgets in milliseconds; keep local and routing failures distinct from silent ports.
- Add optional UDP/138 datagram queries, correlated control/error replies and bounded two-part NetBIOS application reassembly under `-u -Dv`/`-De`; preserve uncertainty, suppress names/payloads and keep default/controlled scans unchanged.
- Add opt-in disconnected Linux IPv4/IPv6 fragment tests through the production UDP socket reader; validate ordering, missing/mixed fragments and UDP checksum rejection without introducing a raw-IP receiver in normal scans.
- Add an optional single unicast NBSTAT query on UDP/137 under `-u -Dv`/`-De`, with random transaction IDs, strict response correlation, bounded attempts and no node-name/MAC disclosure; preserve default and controlled-profile behavior.
- Add private per-IP `--snmp-config` for optional SNMPv3 authNoPriv/authPriv queries using SHA-256/SHA-512 and optional AES-128; reuse GoSNMP v1.45.0 in-process for cryptography, with bounded transport, engine/time checks and synthetic loopback regressions.
- Add optional `-u -Dv`/`-De` Memcached UDP/11211 stats queries with request correlation and bounded application-fragment reassembly; preserve responsive unconfirmed results, validate disclosed versions and suppress raw statistics. Add deterministic and opt-in isolated-agent tests; default/controlled-profile scans remain unchanged.
- Add opt-in UDP/161 SNMPv2c GET and SNMPv3 noAuthNoPriv engine-discovery fallbacks under `-u -Dv`/`-De`, with randomized identifiers, strict response matching, bounded attempts and deterministic fake exchanges; no credential lists.

### Changed

- Raise the minimum total statement coverage from 10% to 60% in local coverage checks and CI, following the intermediate 40% milestone.
- Require Go 1.26.10 and update `golang.org/x/net` to v0.60.0 after vulnerability scanning identified advisories in the preceding baseline; align the Docker builder and include GoSNMP license notices in distributions. The final toolchain update addresses [GO-2026-6809](https://pkg.go.dev/vuln/GO-2026-6809) in `crypto/x509`.

### Fixed

- Clarify CONNECT text coverage/exposure labels: closed counts observed refusals, filtered counts timeout-inferred uncertainty, and other failures stay distinct. Show an inconclusive subtotal and exact confirmed/requested fraction; avoid rounding tiny positive coverage to zero or incomplete coverage to 100%. Preserve numeric JSON schemas, scan policy, probe rates and timeouts; add deterministic refusal/timeout and full-range rendering regressions.
- Keep generic MySQL rejection packets and text-only SMB mentions at medium confidence, reject control-containing MySQL version fields and honor greeting deadline failures. Correlate native SMB2/3 negotiation with the request's message/session IDs, offered protocol family and bounded security buffer; report the selected dialect without OS attribution. Reject trailing procedure results in successful ONC RPC NULL replies. Remove Windows-release inference from IIS version numbers.
- Separate RDP negotiation selections, rejections and X.224-only hints from Microsoft/Windows product claims. Report TLS completion separately from selection and label certificate names unverified; share the original RDP deadline across negotiation and TLS, and stop on deadline/write failures. Report validated TDS PRELOGIN sender-version/encryption fields without asserting Microsoft SQL Server, an OS, a negotiated TDS version or an established TLS/login session. Add deterministic negative, stream, loopback TLS and fuzz regressions.
- Validate TCP `version.bind` framing, response flags, query/answer fields and a single complete TXT value before reporting server-declared text at medium confidence; do not infer BIND from arbitrary TXT content. Assemble existing `OPTIONS /wsman` replies within the same deadline and report HTTP/HTTPS disclosures rather than asserting WinRM from HTTPAPI, Negotiate, a port number or body text. Suppress ambiguous product headers and authentication tokens from this path's evidence.
- Send existing Redis INFO and IRC registration payloads before waiting for responses; collect complete RESP bulk bodies and later IRC disclosure lines instead of reducing replies to a length line or initial NOTICE. Keep evidence and product/version tied to the same complete observation.
- Withhold versions from incomplete runtime text disclosures, incomplete/malformed RESP and partial HTTP-like headers; report low confidence and an explicit evidence note. Preserve independently complete earlier disclosures, keep legacy pure parser fixtures separate from runtime framing proof and reject arbitrary bulk contents as standalone banners.
- Replace LDAP text/offset hints and TDS packet-type-only matching with bounded complete-response validation. Correlate LDAP BindResponse IDs with the anonymous request and validate LDAP result/optional fields; validate TDS PRELOGIN option ranges and bounded packet sequences. Reject request echoes and incomplete/malformed responses without elevating protocol evidence into an authenticated identity or product version.
- Warn on inconclusive UDP and unreported SYN outcomes in the final text status, not only unresolved CONNECT results.

- Collect fragmented text greetings and numeric multiline FTP/SMTP replies under existing deadlines; stop FTP/mail command progression on incomplete greetings/replies and enforce the generic FTP capture limit before appending excess data.
- Read and validate complete RDP confirmations instead of interpreting partial frames, request/data packets or negotiation-shaped bytes at arbitrary offsets; retain valid negotiation failures as protocol evidence.
- Require complete unambiguous HTTP headers before reporting a Server product, and parse titles only from the correctly framed/decoded body, without following redirects.
- Rename ambiguous CONNECT warning counters such as `timeout=N` to `timeout_ports=N`; show timeout budgets separately and retain unresolved completeness warnings without treating silence as a confirmed closure.
- Retain an overflow byte in generic UDP reads so oversized datagrams cannot be classified from a silently truncated prefix; preserve final received bytes when a read also returns an error.
- Reconcile UDP documentation with optional authenticated sessions and discovery queries instead of retaining obsolete claims that these paths are unimplemented.

### Compatibility And Known Limits

- Structured per-result schemas and CSV headers remain unchanged. Identification labels/confidence are intentionally more conservative; consumers must not treat free-form version/evidence strings as stable product identifiers.
- Fingerprints and declared versions are observations, not vulnerability or OS confirmation. Native SMB negotiates only offered SMB 2.0.2-3.0.2 dialects; text mentions/port hints do not establish SMB server identity. RDP certificate names are unverified, and HTTPAPI does not establish WinRM.
- Silent CONNECT ports remain inconclusive/inferred filtered, never confirmed closed. A passing lab metadata regression does not certify full coverage or guarantee stable counts across VM restarts, filtering or dynamic services. See [release readiness](docs/RELEASE_READINESS.md).
- End-to-end SYN and native netlink rollback validation remain pending in a disposable disconnected lab. Authenticated SNMP, application reassembly and IP fragment handling retain the documented bounded scopes; these changes do not add universal protocol support.

## [2.5.0] - 2026-10-07

### Added
- Add Linux subprocess regressions for SIGINT/SIGTERM cleanup, including cleanup failures and preservation of existing addresses.
- Add opt-in isolated raw-socket lifecycle validation with namespace guards, bounded reads, closure checks, and native netlink missing-interface handling; no probes or address modifications.
- Add opt-in `--global-rate` with a shared connection/probe budget across discovery, hosts, retries, and service detection; preserve the existing per-host `--rate` behavior.
- Add deterministic budget tests and additional simulated SYN classification and source-address cleanup error regression tests.
- Explicit UDP port states, retained in text and structured reports without inflating confirmed-open counts.
- `--version` alias and CLI options before or after the target.

### Changed
- Clarify per-host rate scope in CLI help and HTTP-only random-IP behavior at runtime.

### Fixed
- Validate negative UDP/137 NetBIOS name-query replies for format/server/name/refused errors with strict flags, encoded names and empty zero-TTL NULL records; support the RFC 1002 zero-counter layout without mutating inputs or treating errors as closed ports or confirmed server identities.
- Validate a conservative UDP/137 NetBIOS redirect subset with coherent NS/A records and strict framing; report redirects without following them or disclosing targets, with deterministic malformed-packet tests and fuzz coverage.
- Match runtime DNS/SNMP replies against the actual sent probe fields; clear identification/version claims on mismatch while preserving responsiveness, with fixed-ID replay and authentication limitations explicit.
- Support bounded non-minimal definite SNMP BER lengths without changing primitive values; document and test unsupported SNMP security/encoding and NetBIOS reply/datagram variants.
- Validate bounded UDP/137 NetBIOS NB/NBSTAT response structure without disclosing node names, workgroups or MAC addresses; unsupported payloads remain low confidence.
- Extend structural SNMP validation to v2c Response-PDUs and a conservative v3 plaintext USM noAuthNoPriv Response/Report subset; preserve low confidence for unsupported security/encoding variants and exclude credentials and response values from identification metadata.
- Validate a conservative subset of DNS, mDNS, and LLMNR UDP response structures with a Go-native parser and strict bounded framing; reject malformed/truncated payloads without disclosing record values or claiming server versions or request correlation.
- Validate a bounded DER-compatible subset of SNMPv1 response fields before reporting its protocol variant; keep unsupported variants/encodings low confidence and exclude communities and binding values from identification metadata.
- Keep unvalidated UDP replies at low identification confidence, avoid borrowing TCP service names, and stop presenting arbitrary payload text as a product version.
- Bound NTP server-header and SSDP response-shape checks; ignore forged SSDP body headers, malformed responses, conflicting headers, and non-HTTP(S) LOCATION values without following URLs.
- Keep duplicate result identifications and evidence atomic, prefer stronger identifications over weak port hints, and preserve complete TLS metadata when a later observation is incomplete.
- Prevent signal-handler reinstallation after source-address cleanup, including concurrent installation/closure, to avoid retaining an idle cleanup goroutine.
- Keep HTTP page-title hints at medium confidence and TLS-only application port hints at low confidence; reject malformed HTTP/SSH response lines.
- Reject malformed SIP/RTSP, RFB, and Memcached text signatures; ignore Server lines in response bodies and lower confidence for generic banner descriptions.
- Associate SMB, Redis, and Node.js versions with explicit product fields; retain JMS protocol identifiers without inventing an OpenMQ product version, and require IRC protocol context.

### Compatibility And Validation
- UDP reports now retain uncertain and closed outcomes. Consumers must filter by `state` or the compatible `open` boolean when counting confirmed-open ports; CSV headers remain unchanged.
- Integrated unit, race, lint and coverage checks pass with 59.3% total coverage. Raw-socket lifecycle checks passed in a disconnected, loopback-only Linux namespace; repeated signal cleanup tests use fake address backends and do not modify host interfaces.
- End-to-end SYN discovery and native netlink address rollback remain separate lab-validation tasks. Structural fingerprints do not authenticate servers or guarantee product/version identity; authenticated/encrypted SNMP remains unsupported by these validators.

## [2.4.9] - 2026-10-02

### Added
- Add opt-in `-De`/`--exhaustive-services` profile for bounded native probes on unidentified open ports.
- Expand exhaustive detection with bounded non-standard TLS, RTSP, and SIP probes, plus Elasticsearch transport fallback labeling.
- Added native TLS/GlassFish, OpenMQ/JMS, and IRC/UnrealIRCd fingerprints for common non-standard service ports.
- Added native fingerprints for TLS-wrapped application ports, GlassFish/OpenMQ service banners, and IRC product banners such as UnrealIRCd.
- Native Java RMI transport detection on TCP/1099 and TCP/8686 using JRMP acknowledgment and ping, without remote method calls or object deserialization.
- Native DCE/RPC bind acknowledgment validation on mapped RPC ports and unmapped dynamic ports (49152-65535), with accepted/rejected context evidence instead of OS inference.
- Managed Linux source-IP pools through `--source-ips`, with native netlink setup, per-connection rotation, rollback, and automatic cleanup on normal exit, `Ctrl+C`, or `SIGTERM`.
- Real TCP, TLS, and UDP source-address selection with `--random-ip --source-interface <NIC>`, limited to addresses already assigned to the selected interface.
- Documented the maintainer release workflow for tags, GitHub Releases, binaries, Debian packages, GHCR images, checksums, and the signed GitHub Pages APT repository.
- Added `-Dv`, a bounded deep-version detection profile that enables service/version output and adds focused extra probes only for open ports with weak, generic, or empty version evidence.
- Added Windows hostname reporting for `-Dv` when native probes expose a reliable host name, such as the RDP certificate common name.

### Changed
- Map TCP/3920 to the `ssl` service so an open endpoint without a completed handshake is reported explicitly instead of as an unidentified service.
- Render open ports without a recognized protocol as `unknown` with explicit low-confidence TCP evidence, so service tables do not contain visually empty rows.
- Require Go 1.26.8 for source, CI and release builds and align the Docker builder; Go 1.24.9 exposed reachable standard-library vulnerability advisories during the core audit.
- Adopt protected `dev` integration and merge-commit promotion into `main`, with CI on both branches. Replace Release Please with explicit maintainer tags; retain binary, GHCR, and APT publishing with main-branch release checks.
- Source-IP rotation can now use an explicit temporary pool instead of requiring administrators to add and remove every interface alias manually.
- Clarified the difference between real socket source binding and the backward-compatible HTTP header behavior of `--random-ip`.
- Marked the APT/GHCR release workflow documentation roadmap item as completed.
- `-Dv` now makes text output visibly distinct with a compact evidence column and uses a faster FTP deep-version probe path before falling back to no-greeting evidence.
- Detected hostnames now appear in all text service-detection tables, not only in the `-Dv` evidence view.

### Fixed
- Keep CONNECT discovery responsive on full port ranges by bounding adaptive connection timeouts while retaining a controlled default worker count; service probe timeouts remain adaptive.
- Bound generic service discovery to three short probes and report explicit evidence for open ports with no recognizable protocol response.
- Preserve text banner bytes returned together with EOF or read errors, avoid repeating failed protocol fingerprint probes for unparsed banners, and retain the evidence that supplied an enriched version.
- Preserve CONNECT diagnostics (refusals, unresolved ports, recovered ports, attempts and last errors) in JSON; warn on inconclusive discovery and mark text exposure as indeterminate instead of implying missing ports are closed. JSONL/CSV retain open-port rows and emit warnings on stderr.
- Bound configured CONNECT retry concurrency to eight (or fewer when workers are lower) and share the per-host rate limiter with initial attempts; reuse the successful connection for banner detection.
- Let the first requested TCP connection attempt finish before releasing the remaining CONNECT workers, avoiding an immediate cold-path connection burst without extra probes or waiting for service banners. Configured retries now apply only to transient connection errors, not explicit refusals or permission errors.
- Preserve native MySQL rejection codes/messages instead of reporting a missing greeting; identify HTTPS on TCP/8181 and reuse HTTP TLS metadata without a second handshake.
- Identify Elasticsearch root JSON before generic HTTP parsing, including chunked responses; show HTTP Server/Location headers and JSON version evidence in deep output without following redirects.
- Bound HTTP banner collection to 64 KiB and handle fragmented MySQL, DNS/TCP, ONC RPC, AJP and SMB frames; reject incomplete MySQL greetings and invalid RPC verifier lengths.
- Correct AJP CPONG magic and native SMB negotiation framing/dialect offsets; avoid treating unconfirmed SMB/RPC port hints as high-confidence protocol evidence.
- Validate SYN response source addresses, acknowledgements and TCP header lengths; avoid mistaking TCP port bytes for an IPv4 header.
- Deduplicate targets and port specifications, support mixed port lists/ranges, bound discovery worker creation and preserve discovery order.
- Neutralize remote terminal control characters and align colored detail columns; parse HTTP Server headers case-insensitively without reading them from the response body.
- Use unique temporary files for unprivileged atomic binary replacement and reject CLI duration overflow and negative top-port aliases.
- Reuse compiled SSH parser expressions, with deterministic regression, fuzz and microbenchmark coverage for core audit findings.
- Restrict Git self-updates to the GoMap module root on a clean `main` branch and use fast-forward-only pulls; align release automation with the published v2.4.8 baseline.
- Exclude local agent instructions and environment files from Docker build contexts; send CLI scan errors to stderr.
- Remove the legacy SMB library fallback, whose unbounded connections could hang or leak on negotiation errors; retain bounded native probes and generic fallback results.
- Report CSV flush failures, empty-report write failures, and output-file close errors; write text reports to `--out`.
- Reject oversized IPv6 CIDRs before shifting the host count and preserve IPv6 range endpoints.
- Validate negative `--top-ports` values and conflicts with `-p`.
- Require release checksums before extracting downloaded binaries.
- Serialize temporary-address setup and cleanup; reject IPv4-mapped IPv6 pool entries with incompatible masks.
- Correct CSV columns, CLI argument order, historical benchmark provenance, JSONL timing, and APT signature verification documentation.
- **Deep-version evidence quality**: `-Dv` now avoids empty RDP versions, reports `Microsoft Terminal Services` for RDP, extracts RDP negotiation/certificate evidence when available, and uses concrete WinRM/RPC/SMB evidence strings instead of generic probe labels.
- **Alternate FTP banner detection**: port `2121` now maps to `ftp`, uses the FTP probe path, normalizes generic ProFTPD greetings to `ProFTPD`, and reports silent FTP services as `FTP service (no greeting)` instead of leaving the version empty.

## [2.4.8] - 2026-05-13

### Added
- **MySQL X Protocol mapping**: port `33060` is now identified as `mysqlx` with a clear `MySQL X Protocol service` hint.
- **HTB performance benchmark**: README now documents measured quick-scan and full-port scan timings against an authorized Hack The Box lab target.

### Changed
- **Native-only service detection**: scanner-side SMB and service fingerprinting paths no longer shell out to external tools such as `nmap`, `smbclient`, or `rpcclient`.
- **Bounded service probes**: SMTP, POP3, IMAP, and MySQL probes now use tighter service-detection windows so silent services do not dominate total scan time.
- **README positioning**: documentation now emphasizes authorized reconnaissance, structured output, low-noise profiles, and automation-friendly CLI usage.
- **Benchmark documentation**: replaced the old Snort lab benchmark with current HTB quick-scan and full-port measurements.

### Fixed
- **Silent MySQL reporting**: open MySQL ports that do not emit a standard handshake now report `MySQL service (no handshake)` instead of leaving the version column empty.
- **Silent SMTP reporting**: open SMTP ports that do not return a greeting now report `SMTP service (no greeting)` instead of leaving the version column empty.
- **MySQL scan latency**: MySQL detection now reads from the already-open scan connection and avoids long secondary connection attempts.
- **SMTP scan latency**: SMTP probing now reuses the already-open connection where possible and avoids slow duplicate probes.
- **Stale external-tool evidence**: README examples and output golden tests no longer reference removed `nmap`/`smbclient` evidence paths.

## [2.4.7] - 2026-04-30

### Added
- **Richer service fingerprinting**: TCP service detection now includes generic probes for services exposed on non-standard ports.
- **ONC RPC/NFS detection**: `-s` can now identify `rpcbind`, `nfs`, `mountd`, `nlockmgr`, `rpc.statd`, and related dynamic RPC services.
- **SMB/Samba detection**: SMB fingerprinting now uses native raw SMB negotiation and the Go SMB client library without shelling out to external tools.

### Changed
- **FTP banner probing**: FTP detection now waits longer for slow greetings, sends `SYST`, `FEAT`, and `HELP`, and prefers product banners such as `InFreight FTP v1.1` over generic protocol hints.
- **SMB fallback behavior**: SMB output no longer defaults to `Microsoft Windows` when native probes only confirm that the service is open.

### Fixed
- **SMTP vs FTP ambiguity**: `220 ... ESMTP` banners are no longer misclassified as FTP.
- **NetBIOS/SMB coverage**: port `139` now receives SMB-oriented enrichment instead of remaining a plain `netbios-ssn` port-map result.
- **NFS port mapping**: port `2049` is now mapped as `nfs` even when active fingerprinting cannot complete.

## [2.4.6] - 2026-04-28

### Added
- **UDP scan mode**: new `-u` flag to scan UDP instead of TCP.
- **UDP default port set**: UDP scans now use a compact curated list of common UDP services unless `-p` is provided.
- **UDP response classification**: initial service hints for responsive UDP services such as DNS, NTP, SNMP, SSDP, mDNS, LLMNR, and memcached-style responses.

### Changed
- **CLI and README**: help text and documentation now describe TCP/UDP usage, UDP examples, and UDP-specific limitations.
- **Public README cleanup**: moved maintainer-focused testing, release, project-layout, and APT publishing notes out of the public README to keep the landing page focused on users.

### Notes
- UDP mode reports a port as open only when a UDP response is received.
- Silent UDP ports are omitted because no response can mean closed, filtered, or open-but-silent.
- `-u` cannot be combined with `--scan-type syn`, because SYN scanning is TCP-specific.

## [2.4.5] - 2026-03-18

### Fixed
- **Doctor output polish**: `gomap --doctor` now presents a cleaner `Summary` plus `Detected Installations` layout, removes redundant active-path repetition, and only warns when additional copies are genuinely relevant.

## [2.4.4] - 2026-03-18

### Added
- **Installation doctor**: new `gomap --doctor` command to inspect the active binary, detect multiple copies in `PATH`, report version/origin per copy, and highlight PATH shadowing issues.

### Changed
- **Safer removal flow**: `gomap --remove` now targets non-package copies found in `PATH` and common locations instead of assuming only `/usr/local/bin`.
- **APT coexistence guidance**: README now documents how `apt` installations interact with older `go install` or manual copies and how to cleanly resolve conflicts.

### Fixed
- **Version parsing for managed installs**: internal version detection now understands the current colored `gomap -v` output format, improving updater and diagnostic accuracy.

## [2.4.3] - 2026-03-18

### Added
- **APT repository publishing**: GitHub Actions can now build and publish a signed APT repository for Kali, Parrot, Debian, and close derivatives via GitHub Pages.
- **APT repository builder**: added a reusable script to assemble `pool/`, `Packages`, `Release`, `InRelease`, and the public installation landing page.

### Changed
- **Installation documentation**: README now documents APT installation, Pages setup, required GPG secrets, and local dry-run steps for the repository publisher.
- **Repository hygiene**: local APT staging directories are now ignored by Git.

## [2.4.2] - 2026-03-18

### Added
- **Container packaging**: project now includes a production-oriented `Dockerfile` and `.dockerignore` for fast containerized use of `gomap`.
- **GHCR publishing workflow**: GitHub Actions now builds and publishes multi-arch container images to `ghcr.io`.
- **Debian package release base**: GoReleaser now produces `.deb` artifacts for tagged releases.

### Changed
- **README installation docs**: added container usage, native SYN requirements inside containers, and direct `.deb` installation guidance.
- **Release pipeline coverage**: documented and wired release outputs now include archives, checksums, `.deb` packages, and container images.

### Fixed
- **CI lint reproducibility**: CI now installs and runs a pinned `golangci-lint` version with config verification, aligned with the repository config schema.

## [2.4.1] - 2026-03-09

### Added
- **TLS fingerprint metadata in service detection** (`-s`): scanner now captures TLS handshake details when applicable (`tls_version`, `tls_cipher`, `tls_alpn`, `tls_server_name`, `tls_issuer`).
- **Machine-output schema expansion**: JSON/JSONL/CSV now expose TLS metadata fields for automation and reporting.

### Changed
- **Detection flow tuning**: TLS fingerprint attempts are restricted to likely TLS ports/services to avoid unnecessary probe overhead.
- **Top port set normalization**: duplicate ports are removed from the default top-port list, resulting in a stable effective set.

### Fixed
- **Performance regression in adaptive timeout**: timeout escalation now reacts primarily to real timeout conditions and is bounded, improving scan speed on hosts with many closed ports.
- **Duplicate open-port rows**: final open-port results are deduplicated by port with best-available metadata retained.

## [2.4.0] - 2026-03-09

### Added
- **Selectable scan engine**: new `--scan-type connect|syn` flag.
- **Native SYN discovery mode**: `syn` mode uses GoMap raw TCP SYN probes to discover open ports before optional service detection.

### Changed
- **Scan headers**: text output now indicates which scan type is being used.
- **README benchmark section**: expanded with detailed CONNECT vs SYN vs GHOST lab measurements against Snort.

### Fixed
- **Resilience**: automatic fallback to `connect` scan when SYN requirements are not met (unsupported OS or insufficient privileges).
- **Native SYN response parsing**: improved packet decoding and batched response collection to reduce false negatives under heavier scans.

## [2.3.1] - 2026-02-25

### Fixed
- **Updater reliability on end-user installs**: `gomap -up` now prefers downloading the latest GitHub release binary (with checksum verification) instead of relying only on `go install`.
- **Version metadata after update**: release-binary update path preserves embedded `Version`, `Commit`, and `Date`, avoiding ambiguous `dev/unknown` outputs in `gomap -v`.
- **Cross-platform asset handling**: updater now resolves the correct release archive per `GOOS/GOARCH` and extracts the binary automatically.
- **Safe fallback path**: if release-binary update fails, updater falls back to previous `go install` method.

## [2.3.0] - 2026-02-25

### Added
- **Professional CLI help UX**: `gomap -h` now uses a sectioned layout with banner, grouped flags, and clearer examples.
- **Consistent CLI visuals**: banner is now shown both in help and in text-mode scan runs.
- **Version output upgrade**: `gomap -v` now renders structured version/build sections.

### Changed
- **Ghost mode defaults refined** for low-noise scanning:
  - lower default rate
  - lower worker cap
  - reduced CIDR discovery probes (`443,80,22`) with explicit messaging
- **Flag naming consistency**:
  - canonical flags are `--random-agent` and `--random-ip`
  - legacy aliases (`--ramdom-agent`, `--ip-ram`, `--ip-random`) are still accepted

### Fixed
- **Build metadata reliability**:
  - runtime fallback in `-v` now uses Go build info (`vcs.revision`, `vcs.time`) and pseudo-version parsing when ldflags are absent
  - scripts now embed `Version`, `Commit`, and `Date` via ldflags
  - git-based self-update rebuild now embeds commit/date metadata

## [2.2.2] - 2026-02-17

### Fixed
- **Reliable `-up` flow**: updater now returns a real error if it cannot replace the active binary, avoiding false “updated successfully” messages.
- **Proxy lag fallback**: if `go install @latest` still resolves to the current version, updater retries once with `GOPROXY=direct`.
- **Interactive sudo**: updater now runs sudo replacement steps with terminal stdin/stdout/stderr, preventing non-TTY password prompt failures.
- **Post-install visibility**: updater now prints detected installed version from the new binary to make update state explicit.

## [2.2.1] - 2026-02-17

### Fixed
- **Updater binary replacement**: `gomap -up` now updates the active binary using atomic replacement (`*.new` + `mv`) to avoid `text file busy` errors when `/usr/local/bin/gomap` is currently executing.
- **Manual fallback command** updated to the same atomic pattern for reliable system-wide updates.

## [2.2.0] - 2026-02-17

### Changed
- **Go module path migrated to v2**: `go.mod` now declares `module github.com/NexusFireMan/gomap/v2`.
- **Import paths updated** across the codebase to `/v2` to comply with Go Modules major versioning.
- **Installer/update guidance updated** to use:
  - `go install github.com/NexusFireMan/gomap/v2@latest`
- **Release build ldflags updated** to inject version metadata using `/v2` package paths.

### Why
- Ensures `go install ...@latest` and semver `v2.x.y` tags behave correctly and predictably.

## [2.1.1] - 2026-02-17

### Fixed
- **Updater install target**: `gomap -up` now uses the correct Go module path (`github.com/NexusFireMan/gomap/v2@latest`) instead of a repository URL, fixing `argument must be a clean package path`.
- **Active binary synchronization**: after `go install`, updater now attempts to replace the binary currently resolved in `PATH` so `gomap -v` reflects the new version immediately.
- **Go bin path resolution**: updater now resolves installation path using `go env GOBIN` / `go env GOPATH` with fallback, improving reliability across environments.

## [2.1.0] - 2026-02-17

### Added
- **Professional outputs**: native `text`, `json`, `jsonl`, and `csv` reporting paths with stable schemas.
- **Golden tests for output formatting**: guardrails to prevent regressions in table layout/tabulation.
- **Lab integration tests**: optional end-to-end checks for Metasploitable3 Windows/Linux environments.
- **Advanced scan flags**: `--top-ports`, `--exclude-ports`, `--rate`, and `--max-hosts`.
- **Robust scan controls**: `--retries`, `--backoff-ms`, `--adaptive-timeout`, and `--max-timeout`.
- **Host exposure summary**: per-host risk summary after text-mode scans.
- **Quality pipeline**: CI with lint, unit tests, race tests, and minimum coverage enforcement.
- **Release pipeline**: automated release management with Release Please and GoReleaser.

### Changed
- **Architecture**: separated CLI parsing, scan orchestration, scanner engine, and output/reporting into clearer packages.
- **Service detection realism**: expanded banner parsing and confidence/evidence tracking for more realistic version fingerprints.
- **README**: fully rewritten and aligned with the current codebase, flags, testing flow, and release process.

### Fixed
- **Output alignment**: corrected table spacing so result columns match headers consistently.
- **CLI validation consistency**: improved validation and conflict handling for output and port-selection flags.

## [2.0.5] - 2026-02-04

### Fixed
- **Import cycle**: Added missing scanner import to output.go
- **Type references**: Updated output.go to use scanner.ScanResult from imported package
- **Variable shadowing**: Fixed scanner variable shadowing in main.go loop
- **Linter errors**: Resolved all remaining compiler warnings

## [2.0.4] - 2026-02-04

### Fixed
- **Compiler errors**: Resolved package declaration conflicts in reorganized structure
- **Build cache**: Cleaned and rebuilt all packages to ensure consistency
- **Import references**: Fixed all references to scanner and output packages

## [2.0.3] - 2026-02-04

### Changed
- **Repository structure**: Reorganized codebase with proper Go project layout
  * `cmd/gomap/` - Application entry point and main logic
  * `pkg/scanner/` - Core scanning functionality
  * `pkg/output/` - Output formatting and colors
  * `scripts/` - Build and installation scripts
  * `docs/` - Documentation files
- **Code organization**: Improved maintainability and separation of concerns

## [2.0.2] - 2026-02-04

### Fixed
- **go.mod module path**: Corrected module declaration from `gomap` to `github.com/NexusFireMan/gomap` for proper go install compatibility
- **Typo**: Fixed comment typo 'idirect' → 'indirect'

## [2.0.1] - 2026-02-03

### Added
- **Colorized Terminal Output**: ANSI color codes for better visibility
  - Ports in bright magenta
  - Services in green
  - Versions in bright yellow
  - Status indicators with emoji (✓ success, ✗ error, ⚠ warning, 🔍 discovery)
- **Installation Scripts**:
  - `install.sh` - Automatic installation to system PATH
  - `build.sh` - Optimized build with proper flags
- **Improved PATH Handling**:
  - Automatic detection of installation location
  - Fallback instructions for users without sudo
  - Support for `/usr/local/bin` and `/usr/bin`

### Changed
- Updated installation instructions in README.md
- Repository structure cleanup (documentation moved to `Doc_MD/`)
- Enhanced user experience with visual hierarchy in terminal output
- Improved version information display with colors

### Fixed
- `go install` now provides better feedback about PATH
- Installation path detection for system-wide usage

### Deprecated
- Plain text output (still available but colorized by default)

---

## [2.0.0] - 2026-02-02

### Added
- **Performance Optimizations**
  - 4x faster scanning (500ms timeout vs 2s before)
  - 2x more parallel workers (200 vs 100)
  - Eliminated retry delays
  - Optimized HTTP banner grabbing
  
- **Enhanced Service Detection**
  - SMB version detection (specific Windows Server versions)
  - Samba identification and version detection
  - 50+ services with precise version information
  - SSH protocol version detection

- **Network Scanning Features**
  - CIDR range support (e.g., 192.168.1.0/24)
  - Multiple IP targets (comma-separated)
  - Automatic host discovery (85-90% faster)
  - DNS hostname resolution
  - Network filtering (excludes network/broadcast addresses)

- **Low-noise controls**
  - No ICMP/Ping scanning
  - TCP-only connections
  - Ghost mode with controlled randomization
  - Jitter implementation for IDS noise reduction

### Changed
- Refactored scanner architecture for better performance
- Improved banner parsing with service-specific handlers
- Enhanced CIDR parsing and host discovery logic

### Technical Details
- Max 65,536 hosts per CIDR range
- Configurable workers: 200 normal / 10 ghost mode
- Default timeout: 500ms (normal) / 2s (ghost)
- 7-port host discovery: 443, 80, 22, 445, 3306, 8080, 3389

---

## [1.0.0] - 2026-01-15

### Added
- Initial public release
- Basic port scanning functionality
- Service detection
- Ghost mode for controlled-rate low-noise scanning
- Auto-update mechanism (`-up` flag)
- Version information (`-v` flag)
- Support for single host scanning
- Top 997 common ports mapping
- Basic HTTP/SSH/FTP service detection

### Features
- TCP connect scanning
- Concurrent worker pool
- Timeout configuration
- Port range support

---

## Version Numbering

This project follows [Semantic Versioning](https://semver.org/):

- **MAJOR** (X.0.0): Breaking changes
- **MINOR** (0.X.0): New features (backwards compatible)
- **PATCH** (0.0.X): Bug fixes (backwards compatible)

### Recent Version History
- **2.4.8** - Native service-detection fixes, bounded probes, clearer silent-service reporting, and updated HTB benchmarks.
- **2.4.7** - Richer service fingerprinting for FTP, ONC RPC/NFS, SMB/Samba, and related port-map fallbacks.
- **2.4.6** - UDP scan mode and responsive UDP service classification.
- **2.4.4** - Installation doctor and safer cleanup flows for multiple installed copies.
- **2.4.0** - Selectable `connect`/`syn` scan engines with native SYN discovery.
- **2.3.0** - Professional CLI help, structured version output, and low-noise profile refinements.
- **2.2.0** - Go module path migrated to `github.com/NexusFireMan/gomap/v2`.
- **2.1.0** - Structured output formats, exposure summaries, robust scan controls, and CI/release pipeline.
- **2.0.0** - Major performance, CIDR, host discovery, and service-detection improvements.
- **1.0.0** - Initial public release.
