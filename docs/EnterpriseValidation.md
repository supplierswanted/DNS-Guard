# Enterprise validation workflow

These checks require a real Windows host with the Guard service, an elevated
PowerShell session, and the relevant external test infrastructure. They are
not simulated by CTest.

## Local UDP/TCP load

```powershell
Get-NetUDPEndpoint -LocalPort 5354
Get-NetTCPConnection -LocalPort 5354
PowerShell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\Test-DNSGuardPort.ps1 -Port 5354
.\build-current\Release\dns_network_load_bench.exe 5354 example.com 30000 64 udp
.\build-current\Release\dns_network_load_bench.exe 5354 example.com 30000 64 tcp
```

Record the executable hash, host CPU/RAM, service configuration, sent,
received, failed, QPS and p50/p95/p99 values. These are real socket results;
do not substitute component benchmark output for them.

## DoT and DNSSEC

The Guard binary currently rejects `upstream_transport=dot`; no DoT claim is
made for the binary. DNSSEC requires an independently configured validator
such as Unbound with trust anchors. Until those are installed and exercised
against known secure, insecure and bogus zones, the corresponding features
remain unsupported in Guard and must stay disabled there.

## Backend deployment

`docker-compose.yml` provides an isolated Guard plus Unbound backend stack.
Validate it with `docker compose config`. The stack publishes no host ports,
uses a static private backend address, and does not change Windows DNS or
firewall settings. A successful Compose config check is not proof of host-level
DNS enforcement or LAN availability. The actual image build and container
tests must be recorded separately; a Docker BuildKit permission error is an
environment failure, not a passed build.

## WFP and VPN

Run WFP changes only from an elevated console using the Guard-owned rollback
workflow. Capture the initial firewall/routing state, apply the policy, verify
allowed and blocked traffic, then remove only Guard-owned rules and verify
state recovery. Test VPN routing separately with WireGuard, OpenVPN and
Windows Native VPN adapters; a detected adapter alone is not enforcement.

If `5354` bind fails, use the native Winsock error from the service log. A
Windows host can reserve a port even when endpoint enumeration is empty. Verify
the port from an elevated PowerShell session on the target machine; do not
silently change the configured production port to bypass a reservation.

The Docker test image has been built and run successfully with 19/19 Linux
compatible CTest cases passing. Windows service, WFP, and PowerShell tests are
intentionally excluded from that container result and require a Windows host.

Run the container validation with:

```powershell
docker run --rm --name dnsguard-test dnsguard:test
```

The Windows host validation confirmed the `RogerfabDNSGuard` service in
`Running` state with one UDP and one TCP listener on port `5354`. A 30-second,
64-client TCP run completed with 532,554 responses from 543,625 sent queries;
the harness reported 17,751.8 QPS and a 50.091 ms p99.
