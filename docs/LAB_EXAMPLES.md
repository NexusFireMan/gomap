# Authorized Lab Examples

Run these examples only on dedicated systems and address ranges you own or
have explicit authorization to assess. The private addresses below are example
fixtures, not permission to scan a similarly numbered corporate/home network.
Check scope and reachability before running commands. No target needs to be
accessible to read or parser-test these recipes.

## Two-VM TCP Triage

For Windows/Linux fixtures with stable, documented services:

```bash
gomap -s --workers 16 --timeout 1000 --adaptive-timeout=false --retries 0 \
  --rate 25 --global-rate 50 -p 21,22,80,135,139,445,3306,3389,5985 \
  10.0.11.6,10.0.11.9
```

Fixed deadlines and explicit zero retries make the chosen policy reproducible;
they do not guarantee identical network outcomes. Compare the observed open set
and coverage, not just duration. A refusal confirms closed; silence does not.

## CIDR Discovery And Structured Output

After authorizing the entire private lab subnet:

```bash
gomap -s --top-ports 100 --max-hosts 16 --workers 8 --global-rate 20 \
  --rate 20 --timeout 1000 --adaptive-timeout=false --retries 0 \
  --format json --out lab-cidr.json 10.0.11.0/24
```

Host discovery still examines the requested subnet. `--max-hosts` limits the
subsequent port-scan set, not discovery scope. Responding hosts selected for
scanning and skipped/no-response candidates are different observations. Keep
the JSON and exact command privately; do not commit scan exports or treat
hosts omitted by discovery as confirmed down.

## Small UDP Survey

For an explicitly authorized fixture providing DNS/NTP/SNMP test services:

```bash
gomap -u -s -p 53,123,161 --workers 4 --timeout 750 --retries 0 \
  --global-rate 10 --format json --out lab-udp.json 10.0.11.9
```

Expect service-dependent results, not guaranteed versions. An actual reply,
correlated port-unreachable and silence support different states. UDP silence
remains `open|filtered`; it is not proof of an open service or a closed port.
This recipe does not supply SNMP credentials or authenticate to a server.
See [SNMP sessions](SNMP_SESSIONS.md) for private credential handling.

## Fully Disconnected Native Validation

The [native kernel lab](NATIVE_LAB.md) tests SYN responses, permission denial,
netlink rollback and signal cleanup entirely inside disposable namespaces.
It needs no LAN/VM target. Use that procedure for native transport changes;
use the [release regression](RELEASE_READINESS.md#two-vm-regression) for the
separate authorized two-VM service/format gate. Neither replaces field
validation under VPN loss, changing hosts or device power restrictions.

These command examples are covered by no-network CLI parser regressions.
