# Disconnected Native Transport Lab

These opt-in Linux tests exercise production SYN discovery and native netlink
address management against the kernel, not an external scanner or live LAN.
They require Go from `go.mod`, util-linux `unshare`, and enabled unprivileged
user/network namespaces. No VM, sudo, external route or Docker daemon is needed.

## Run

From the repository root:

```bash
GOMAP_RUN_ISOLATED_TESTS=1 GOTOOLCHAIN=go1.26.12 \
  go test -race ./pkg/scanner \
  -run '^Test(IsolatedNative(SYN|Permission|Netlink|SignalCleanup)|NativeNamespace(ProofRejectsUnsafeDescriptors|LauncherRejectsForgedChildMode))$' \
  -count=5 -timeout=3m -v
```

Each native test launches its own disposable `unshare -Urn` subprocess. The
launcher passes descriptors for the original network and user namespaces.
Before enabling loopback, the child checks namespace filesystem/type, verifies
both current namespaces differ from those descriptors, requires loopback as its
only interface and rejects any main-table route. It does not depend on access
to `/proc/1/ns`, which can be denied inside an unprivileged user namespace.

Do not set the internal `GOMAP_NATIVE_LAB_CHILD` or signal-helper variables
manually. A child marker without changed namespaces is rejected. Missing
namespace support or capabilities fails the opted-in run: there is no sudo,
host-network fallback, firewall edit or automatic sysctl change. Ordinary unit
tests skip native execution and still exercise the isolation rejection guards.

## Covered Cases

| Area | Kernel-Level Check |
| --- | --- |
| SYN discovery | Two listening loopback TCP ports and two independently refused ports; sorted/deduplicated opens and unchanged caller input |
| SYN settings | Zero/one configured retry, per-host pacing and shared attempt limiter |
| SYN boundaries | Closed-only scope returns no opens; idle raw reads leave pending probes unresolved |
| SYN resources | No completed TCP accepts from SYN-only probes; repeated discovery restores the warmed descriptor count |
| Permissions | Removing effective `CAP_NET_RAW` from a locked child thread produces the production privilege error; original capabilities are restored |
| Native address setup | Actual add/list/delete on isolated loopback; pre-existing addresses retained; repeated close is idempotent |
| Partial rollback | A deterministic concurrent-owner fixture adds a conflicting address before the manager's add, producing a real kernel `EEXIST`; rollback removes only manager-owned addresses |
| Signals | Actual `SIGINT`/`SIGTERM` subprocess cleanup, expected exit codes, exact restoration of the kernel address set and explicit removal reporting |

All added addresses are `127.0.0.0/8` loopback fixtures inside the disconnected
namespace. A namespace exit also releases its kernel resources; successful
cleanup assertions inspect the address set before that exit, rather than
mistaking namespace destruction for working application cleanup.

## Validation Record

On December 17, 2026, the suite passed five repetitions with the race detector
using Go 1.26.12 on Linux `7.2.15+kali-amd64`. Each repetition executes seven
production SYN discovery calls and both signal paths, plus native successful
cleanup, genuine duplicate-address failure/rollback and privilege denial.
No external host, host NIC address, route or firewall was changed. This is a
bounded interoperability/resource result, not a scan-speed benchmark.

## Remaining Limits

This establishes the loopback-only kernel workflows on the recorded system.
It does not certify every Linux distribution/kernel, two-node routing, packet
loss/filtering, IPv6 SYN discovery, container restrictions or every driver.
Malformed/unrelated TCP replies remain covered separately by deterministic
packet fixtures. The SYN API still returns confirmed opens only; missing ports
are not confirmed closed. Full-range VirtualBox/VPN stability and broader
platform validation remain separate roadmap work.
