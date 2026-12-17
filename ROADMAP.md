# Roadmap

GoMap's roadmap focuses on improving reliability, test coverage, documentation, and release hygiene for authorized reconnaissance workflows.

## Quality and Coverage

- [x] Extend deterministic CLI/parser regression coverage for defaults, validation errors, option normalization, aliases, argument preservation and duration boundaries.
- [x] Add output format regression tests, including write failures.
- [x] Add deterministic service detection unit tests for banners, protocol fixtures, and malformed packets.
- [x] Establish deterministic stream-framing regressions for DNS/TCP, MySQL, ONC RPC, SMB, AJP, DCE/RPC and JRMP: split reads, final EOF bytes, truncation, size/count limits and next-frame boundaries.
- [x] Add passive/connected greeting and FTP/mail conversation regressions, including TLS, numeric multiline replies, capture limits and fixed per-read deadlines.
- [x] Add strict RDP confirmation/negotiation tests, malformed/unoffered selections, failure replies and a loopback TLS certificate upgrade.
- [x] Add HTTP/TLS collection and parser regressions for fragmented headers, incomplete/ambiguous headers, body/header separation, chunked titles and redirect non-following.
- [x] Review bounded LDAP/LDAPS anonymous BindResponse and TDS 7.x PRELOGIN readers with deterministic split/truncation/negative fixtures, response structure/correlation checks, fixed deadlines, loopback exchanges and fuzz tests; broader LDAP operations and TDS sessions remain outside this review.
- [x] Frame the current RESP2 INFO, IRC registration and generic write-first probe transactions with byte/line/depth/count limits, deterministic negative fixtures and fixed deadlines; withhold incomplete version disclosures while retaining complete earlier evidence. RESP3 negotiation and general-purpose client sessions remain outside this scope.
- Require new service probes to extend the [regression matrix](docs/SERVICE_DETECTION_TESTS.md); a completed baseline does not certify every protocol variant.
- [x] Raise the enforced total statement coverage floor past 25% to 40%, consistently in local checks and CI.
- [x] Raise the enforced total statement coverage floor to 60% with sufficient headroom and meaningful tests.
- Integrated v2.5.0 validation reached 59.3% total coverage. Parser regressions do not imply complete installer/updater or CLI entry-point coverage; those remain follow-up work.
- [x] Add deterministic installation inspection, doctor rendering and removal-policy regressions with temporary files/fake metadata: canonical alias deduplication, relative PATHs, multiarch package owners, unknown/failed ownership, command deadlines/output limits and partial-removal errors. Only disposable regular-file fixtures are actually removed; no live installations or sudo are exercised.
- Privileged replacement/removal, updater fallback orchestration, package-manager interoperability and wider CLI entry-point coverage remain separate follow-up work; these fixtures do not certify elevated workflows or arbitrary process-tree cleanup.
- Integrated Android, compact mobile reports and CLI timing validation reaches 75.1% total statement coverage; the enforced floor is 60%. This does not certify physical Android behavior or complete VPN coverage.

## Detection and Scan Reliability

- [x] Report per-host/global coverage and scope versus confirmed-state throughput, with JSON run context and combined phase timings.
- [x] Validate Linux IPv4 UDP positive responses, silence and correlated kernel ICMP port-unreachable using an opt-in, loopback-only network namespace; broader platform/network conditions remain separate validation.
- [x] Add opt-in bounded hex evidence for unparsed TCP/UDP responses, conservative sensitive-content suppression and private Unix output files; redaction is not guaranteed for arbitrary protocols.
- [x] Add strict per-IP CONNECT/UDP timeout/retry/adaptive overrides and initial per-host settings in JSON metrics; native SYN overrides remain unsupported.
- [x] Keep unvalidated UDP port hints low confidence and prevent arbitrary payload bytes from becoming product versions.
- [x] Add bounded NTP/SSDP response-shape checks and deterministic negative/fuzz fixtures without new probes.
- [x] Validate a bounded SNMPv1 response subset with standard ASN.1 decoding, negative fixtures, and metadata disclosure tests.
- [x] Validate bounded SNMPv2c response fields, Counter64 and exception values without exposing communities or bindings.
- [x] Validate a conservative SNMPv3 plaintext USM noAuthNoPriv Response/Report subset; label it unauthenticated and reject unsupported security modes.
- [x] Review unsupported SNMP BER forms/security models; support bounded non-minimal definite lengths and document/test explicit fallbacks without credential disclosure.
- [x] Validate bounded DNS response structure with a Go-native parser, strict framing, and malformed/compressed-record fixtures.
- [x] Validate a conservative mDNS response subset, including cache-flush classes and questionless answers, without exposing record values.
- [x] Validate a conservative LLMNR response subset with its own flag semantics and deterministic negative/fuzz tests.
- [x] Validate a bounded subset of UDP/137 NetBIOS NB/NBSTAT response structure, including compressed names and record framing, without disclosing node names or MAC addresses.
- [x] Recognize a bounded NetBIOS redirect subset with coherent NS/A records, without following redirects or disclosing targets; keep unsupported forms low confidence.
- [x] Validate negative UDP/137 name-query replies with strict NULL-record framing, known error codes, legacy counter-layout fixtures and input/disclosure protections.
- [x] Match DNS/SNMP replies against actual sent probe fields and review unsupported NetBIOS variants; document why existing generic/zero-timestamp probes cannot establish correlation. See [UDP validation scope](docs/UDP_VALIDATION.md).
- [x] Add opt-in, bounded UDP/161 SNMPv2c GET and SNMPv3 engine-discovery fallbacks with per-query identifiers, response correlation and deterministic simulated exchanges.
- [x] Implement opt-in per-IP SNMPv3 authNoPriv/authPriv sessions with SHA-256/SHA-512, optional AES-128, private credential files, bounded exchanges, correlation and time-window checks; validate positive/negative cases with loopback synthetic agents.
- [x] Validate the supported authenticated/encrypted SNMP subset against a disconnected Net-SNMP agent with correct/incorrect credentials; record reproducible lab commands and redacted results.
- [x] Add an opt-in framed Memcached UDP stats query with per-request correlation and conservative version disclosure.
- [x] Implement bounded Memcached application-fragment reassembly with fixed expiry, out-of-order delivery, duplicate/conflict handling, memory/read caps and deterministic tests.
- [x] Validate default/deep behavior and multi-datagram reassembly against an isolated real Memcached agent; record a reproducible lab recipe.
- [x] Add an opt-in unicast NetBIOS NBSTAT query with random transaction IDs, strict response correlation, deterministic negative/fuzz tests and a redacted Windows lab check.
- [x] Consolidate authenticated SNMP, protocol-specific discovery and Memcached reassembly into one integration branch with explicit supported/unsupported scopes and combined validation.
- [x] Add a bounded UDP/138 datagram query, correlated control/error replies and RFC-style two-fragment NetBIOS reassembly, including ordering, duplicates, tuple/length consistency, expiry and disclosure tests.
- [x] Validate IPv4/IPv6 fragment delivery through GoMap's production UDP socket path in a disposable loopback-only namespace, including ordering, loss, mixed IDs and invalid UDP checksums.
- Authenticated SNMP and application reassembly support documented bounded subsets, not every cipher or protocol variant. IPv4/IPv6 packet reassembly is delegated to the OS socket stack, not a second user-space IP engine; NetBIOS datagram interoperability is fixture-tested, not certified against every server implementation. See [fragment handling](docs/UDP_FRAGMENTS.md).
- [x] Keep identification evidence coherent when deduplicating observations; retain stronger confidence and avoid mixing TLS handshakes.
- [x] Validate signal cleanup and error reporting in Linux subprocesses with fake address backends.
- [x] Validate raw-socket deadlines and closure in an isolated loopback-only Linux namespace without sending probes.
- [ ] Validate end-to-end SYN response handling and native netlink address rollback in a disposable, disconnected lab; lifecycle fixtures do not cover these kernel-level workflows.
- [x] Add a global attempt budget covering discovery, retries, and additional service connections without replacing per-host pacing.
- [x] Extend isolated SYN response fixtures and cleanup failure tests without privileged sockets or NIC changes.
- [x] Add negative fixtures for malformed SIP/RTSP, RFB, and Memcached signatures and forged body headers.
- [x] Review the currently implemented specialized TCP/UDP identification paths and document protocol, declaration, port-hint and authenticated-session confidence separately; add remaining MySQL/SMB/RPC/IIS negative regressions. This is a bounded review of current paths, not certification of all protocol variants or future probes.
- [x] Review TCP CHAOS `version.bind` and the HTTP response to `OPTIONS /wsman`: validate complete/correlated DNS fields, retain server-declared text without assuming BIND, and distinguish HTTP disclosures from confirmed WinRM. See the current-route confidence inventory for the other specialized paths.
- [x] Review RDP and TDS PRELOGIN confidence: distinguish X.224-only hints, RDP selections/rejections and actual TLS completion; label certificate CNs unverified and TDS sender-version/encryption fields server-declared, without inferring Microsoft products or Windows. These regressions cover current bounded probes, not all RDP/TDS sessions.
- [x] Preserve explicit UDP states in text, JSON, JSONL, and CSV; count only confirmed open ports.
- [x] Support `--version` and options before or after the CLI target.
- [x] Separate CONNECT timeout port counters from actual timeout budgets; distinguish inferred-filtered timeouts, confirmed refusals and unknown failures without concealing incomplete coverage.
- [x] Make CONNECT coverage/exposure labels explicitly observational, retain a visible inconclusive subtotal and exact evidence fraction, and avoid misleading percentage rounding at zero/100%; preserve engine-specific meanings and structured counters.
- [x] Add opt-in completion-order text/JSONL streaming for CONNECT results with deterministic delivery, deduplication and writer-error regressions.

- [ ] Stabilize full-range CONNECT results across constrained VirtualBox and VPN lab networks. The [October 22 matrix](docs/CONNECT_BENCHMARK.md) retains Windows open-set changes and transient timeouts; baseline retention does not close this task.
- [x] Add deterministic CONNECT response/jitter timing regressions, including refusals, bounded silence, configured limits and startup priming; exclude retry/pacing queue time from adaptive samples. This does not close the live-network stability task above.
- [x] Add quiet text triage and visible HTTP redirect/possible-vhost hints without following disclosed URLs; preserve warnings and structured output metadata.
- [x] Reproduce bounded selective timeout recovery with deterministic clocks/fake dials and evaluate current/historical Windows/Linux/VPN cohorts; retain original observations and document costs in the [recovery evaluation](docs/SELECTIVE_RECOVERY.md).
- [x] Add opt-in `--recover-timeouts` with cancellation-aware global/per-host pacing, a shared run-wide attempt/time budget, original/later JSON evidence, reconciled counters and exactly-once recovered-open callbacks; retain conservative labels and unchanged defaults. Broader natural-transient/live-platform validation remains separate.
- [x] Add deterministic full-range CONNECT mixed-failure/worker/retry regressions and an opt-in repeated lab matrix that compares open-port sets and reports timing variance; fixture success does not establish full-range live-network stability.
- [ ] Expand native fingerprints for SMB server identity, NetBIOS workgroup data, and IRC product/version banners.
- [x] Keep unidentified open TCP ports explicit when service detection is enabled, without inventing service or version data.
- [x] Track benchmark variance across repeated runs, worker counts, and filtered-port conditions in a bounded twelve-run full-range Windows/Linux/VPN matrix; record settings, all runs, open-set differences and unresolved coverage in the [benchmark report](docs/CONNECT_BENCHMARK.md). This does not certify other networks or general stability.

## Android And Termux

- [x] Prepare distinct minified production APK packaging, JNI retention checks, disposable signing regressions and tag-release APK/certificate/checksum integration without exposing signing credentials to dependency builds.
- [x] Configure a persistent Android release key outside Git, pin its public certificate and protect the signing environment with tag restrictions and maintainer approval.
- [x] Record maintainer-confirmed signing-key backup outside the VM and successful physical use of the persistently signed/minified production preview; keep DEV diagnostics unavailable in production.
- [ ] Verify encrypted backup recovery, signed-update continuity and the wider physical Android permission/lifecycle/device matrix. The reported preview success does not establish those separate cases.

- [x] Add bounded, local in-APK DEV diagnostic sampling and frozen JSON export for process CPU/PSS, optional RSS, FD counts, device battery/temperature/thermal and screen/idle state. Cover units, missing data, cap/cleanup, disabled collection, errors and cancellation with fixtures. Actual device measurements and energy attribution remain separate open work.

- [x] Add explicit Conservative/Balanced/Fast Android performance presets and bounded port-connection timeout control, shared pacing across phases, unchanged Balanced/CLI defaults and frozen/native-applied settings in JSON. Physical throughput, coverage, thermal and battery comparisons remain open; preset implementation is not device optimization certification.

- [x] Remove activity-stop cancellation through user-started foreground-service ownership, notification controls and bounded CPU wake time, with deterministic lifecycle/resource tests. Physical screen-off/Doze/network and battery validation remains open; this is not an OS restriction bypass.

- [x] Add native discovery/port phase totals, delivered-result progress and elapsed time, plus independently collapsible host result groups with observed open counts and unambiguous disclosed names. Validate phase ordering, sparse/dense totals, negative frames and grouped UI behavior with deterministic fixtures; device validation remains separate.

- [x] Add opt-in `--mobile` scan defaults and compact evidence-preserving text without changing desktop defaults; retain explicit performance overrides and structured row schemas.
- [x] Extend compact mobile output to scan headers, diagnostics, exposure, coverage and performance; bound final text rendering to a 4 KiB write buffer, propagate flush errors and cover schema/streaming regressions. Host-only allocation measurements are not device performance certification.
- [x] Bound the UDP result queue by worker count and cover full-range/deduplication/state/concurrency behavior with deterministic fake probes.
- [ ] Validate the development profile on physical Termux devices without root: DNS, Wi-Fi/VPN, TCP/UDP states, narrow text, interruption, background/power behavior and private output paths.
- [ ] Measure resource use, sustained throughput and thermal/battery behavior on representative devices before claiming an optimized device-specific budget or enabling automatic selection.
- [ ] Add Android execution CI and reviewed release artifacts/checksums/updater behavior after interoperability validation; cross-compilation alone is not runtime support.
- [x] Define an initial APK architecture and permission/lifecycle/storage contract; add a cancellation-aware, bounded CONNECT bridge reusing native primitives, deterministic negative/lifecycle fixtures and separately pinned binding tools. See the [Android guide](docs/ANDROID.md); the bridge alone is not runtime certification.
- [x] Build a development ARM64/x86_64 AAR with real SDK/NDK, minimum Android 12/API 31 and no maximum SDK; add repeatable builds and deterministic ZIP/XML/ELF compatibility checks, including 16 KB LOAD alignment. This is static validation, not an APK or runtime matrix completion.
- [x] Implement a minimal Kotlin/Compose development APK with minimum API 31/target API 37, explicit authorization, Start/Stop, state filters, partial coverage and private-by-default JSON export. Resolve the SDK package as `platforms;android-37.0`; add Android build/JVM-test/lint CI, compiled loopback instrumentation and native APK alignment checks. Host UI fixtures cover narrow screens and 200% text; they do not execute JNI on Android.
- [x] Extend the APK with bounded native service/banner detection and TCP IP/CIDR host discovery, separate host/port coverage and views, host-aware JSON rows, shared attempt pacing and cancelable TCP/TLS reads. Cover deterministic scope/state/identity/cleanup cases without external hosts; initial 0.2-dev operation is user-reported successful on Pixel 8 Pro/GrapheneOS/Android 17, not completion of the broader runtime matrix.
- [x] Add Custom/Common (1000)/All (65535) port profiles, editable one-shot active-network IP autofill, larger bounded scope, full-range indexed/coalesced UI data and streaming JSON export. Validate exact membership, 65535-row delivery/export and explicit safety failure without live targets; physical full-range resource and network/autofill validation remain pending.
- [x] Apply the Android port-scan budget to responding hosts after CIDR discovery; cover sparse, empty and over-budget responding sets without network access, preserving skipped scope as unreported.
- Record user-reported initial CONNECT/UI lifecycle/export success on Pixel 8 Pro/GrapheneOS/Android 17; this does not complete the multi-device/runtime acceptance matrix.
- [ ] Execute the Android 12-17 runtime matrix on hardware/emulators: JNI loopback, permission denial/grant without automatic scans, lifecycle cancellation/rotation, document export, Wi-Fi/VPN changes and RSS/FD stability. Review pinned dependency update advisories, complete the distribution/license inventory and release signing before publishing an Android release.

## Documentation and Release Workflow

- [x] Complete the current pre-release confidence inventory, final two-Metasploitable CONNECT/structured-output regression and changelog/known-limit review; retain preliminary failures and incomplete network coverage in [release readiness](docs/RELEASE_READINESS.md). This does not promote `main` or publish a release.
- [ ] Add more lab-based examples for authorized environments.
- [x] Keep README language focused on controlled-rate scanning, structured output, and automation-friendly workflows.
- [x] Document a repeatable local-lab release regression/benchmark procedure, reporting template and explicit known limitations in [release readiness](docs/RELEASE_READINESS.md); executing the procedure is distinct from achieving complete network coverage.

Completed:

- Document APT/GHCR release workflow.
- Add initial CLI, output format, and service detection regression tests.
