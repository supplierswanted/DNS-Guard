# Phase 3 progress

This is the shared Phase 3 handoff. Agent 2's changes are limited to browser
policy inventory, policy-state runtime behavior, tests, and documentation; DNS
proxy networking, caching, and load-balancing internals remain with Agent 1.
No live host DNS, firewall, browser registry, or Service Control Manager
settings were changed during this work.

## Agent 2 — completed

- Removed Yandex Browser policy entries, runtime fields/serialization, tests,
  and priority claims.
- Added managed DoH policy inventory entries for Brave and Opera alongside
  Chrome, Edge, and Firefox. These are policy declarations, not proof that
  every browser version honors them; verify in each browser's policy page.
- Extended `PolicyRuntime` persistence for Brave and Opera, and made rollback
  produce a new monotonically increasing version/epoch instead of restoring
  stale counters. Added coverage for persisted browser selection and rollback.
- Kept HTTPS interception rejected and did not add a browser proxy or TLS
  interception.

## Agent 2 — remaining priorities / blockers

- The C++ `PolicyRuntime` remains a local state/persistence component, not a
  bridge to Windows policy application. A real integration needs a designed
  management interface and end-to-end tests that can run against isolated
  test state without changing the host registry.
- Browser policy backup/restore and a durable audit trail are not implemented.
  Existing policy values are refused rather than overwritten; partial
  installation removes matching Guard-owned values.
- Authentication/RBAC, a hardened IPC boundary, and signature-verified
  updates need a defined trust/identity model, installer/update format, and
  Windows integration testing.
- Threat-feed review/hardening and broader Phase 3 work remain open; see
  `DNSService.md` for current feed limits and validation behavior.
- WFP is intentionally not implemented. Any future filtering design must be
  justified as a user-mode-safe architecture and tested without changing live
  host firewall state.

## Verification

Run the CMake build and CTest suite for the current host. Windows-only
registry/service behavior still requires Windows integration validation in an
isolated test environment; no such live-host changes are part of this phase
progress update.

Current verification:

- Fresh MSVC `build-phase3` Release build succeeded.
- CTest passed 23/23 tests after mutual-review fixes.
- WinHTTP DoH timeout values now use the configured DNS timeout.
- DoH CNAME answers now reject duplicate CNAME owners consistently with the
  UDP/TCP path.
- Policy rollback now consumes its rollback snapshot and rejects repeated
  rollback operations.
- The Windows fuzz target now links the BCrypt library.

## Agent 1 — completed

- Added real RFC 8484 (DNS over HTTPS) configuration and a WinHTTP implementation
  on Windows. WinHTTP provides the OS-trusted TLS chain and hostname
  verification; DNS-Guard sends `application/dns-message` POST requests through
  a process session and persistent per-worker connection handles. CNAME policy
  and rebind protection are applied to DoH responses before forwarding.
- Preserved the existing secondary-upstream balancing and timeout fallback path;
  a verified health/circuit-breaker state was deferred after integration
  instability, rather than adding a fake or untested implementation.
- Corrected wildcard-domain suffix matching and retained the suffix-at-label
  lookup complexity, avoiding scans across the full rule set. Wildcard rules
  now match each DNS label boundary rather than only a whole-name hit.
- Added configuration tests that accept RFC 8484 HTTPS endpoints and explicitly
  reject unimplemented RFC 7858 DoT instead of presenting fake validation.

## Agent 1 — remaining priorities / blockers

- RFC 7858 DoT is not implemented. A real implementation requires an audited
  TLS stack and `SNI`/hostname certificate verification (for example an existing
  Schannel-backed library path), plus persistent TLS pool and stress coverage.
- RFC 8484 live certificate/hostname integration and the circuit-breaker path
  need an isolated Windows test resolver with controlled DNS and TLS fixtures.
- DNSSEC validating resolution remains blocked because the current upstream
  forwarding path has no validated trust-anchor, chain, and signature stack.
- Cache capacity remains fixed at 256 entries per shard (1024 total); make it
  configurable only with a safe production limit and benchmark evidence.
- Verified upstream health tracking and circuit-breaker behavior are still
  open: the existing secondary fallback remains functional, but failure state
  and half-open retries should be introduced behind isolated tests.
- Benchmark/stress coverage should expand from 40,000-rule tests toward a
  1,000,000-rule fixture and sustained concurrent UDP/TCP/DoH load.

## 2026-12-02 continuation: DNS correlation, Python removal, and UI prerequisites

- Fixed UDP upstream correlation in `src/DNSProxy.cpp`: malformed or mismatched
  replies are ignored until the query deadline instead of immediately failing
  the client query. The PowerShell regression sends a wrong-ID datagram before
  the valid reply; the independent reviewer confirmed it distinguishes the old
  behavior.
- Added loopback PowerShell integration coverage for wrong-question rejection,
  UDP truncation with TCP retry, timeout and late-response recovery, and
  secondary-upstream failover. Existing C++ unit tests continue covering parser,
  cache, policy, list limits, and bounded collector behavior.
- Added a C++ loopback integration target for wrong-ID/wrong-question replies,
  block/allow precedence, timeout, and late-reply recovery. It is registered
  with non-Windows CTest; on Windows, the same built target was run directly,
  while the broader PowerShell integration remains the registered test.
- Removed all `.py` sources and CMake's Python discovery. CMake now registers
  Windows PowerShell integration/update/management tests; the Docker test image
  no longer installs Python. PowerShell drivers replace the removed allocation
  and forwarding benchmarks. Historical JSON results and their methodology
  notes remain as provenance, not as build/test dependencies.
- Removed the previous local web-controller prototype. An optional WinUI 3 C++
  source tree now lives under `app/WinUI3/`; it is kept outside the portable
  CMake target and requires a separate Visual Studio restore/build workflow.
- Latest verification: fresh MSVC 19.52 / Windows SDK 10.0.26100 Release
  configure and build succeeded with Python discovery disabled; CTest passed
  23/23 and the C++ loopback target passed when run directly. PowerShell syntax
  checks and the focused loopback integration,
  updater/manager, forwarding-benchmark, and allocation-probe smoke checks
  passed. The independent DNS review found no significant issue.
- During the follow-up, the loopback target was also built and run with MinGW
  GCC 16.2. It passed; GCC reported non-fatal signed-conversion and ignored
  MSVC pragma warnings in existing sources. No MSVC configure/build was run
  while the SDK installation is in progress.
- Added a reusable C++ SCM controller that requests only query-status,
  start, and stop rights, plus installer logic to grant those rights to the
  installing user's SID. The ACL helper test passed using an in-memory service
  descriptor, including a group-deny case; the C++ controller test passed under
  MinGW without starting, stopping, or installing a service. The host's current
  service ACL remains unchanged.
- The WinUI source has not been freshly built in this verification environment,
  and DNSSEC, DoT, WFP, controlled
  DoH certificate/hostname integration, live Windows policy/service validation,
  and sustained-load testing remain open. DNS Guard is not production-ready.

## 2026-12-02 post-install verification

- The user confirmed the Visual Studio component installation had finished.
- A fresh MSVC 19.52 / Windows SDK 10.0.26100 Release configure and build
  succeeded. CTest passed 25/25, and the Windows-built C++ proxy loopback test
  passed when run directly.
- The installed Visual Studio state includes
  `Microsoft.VisualStudio.Component.WindowsAppSdkSupport.Cpp`,
  `Microsoft.VisualStudio.ComponentGroup.WindowsAppDevelopment.VC`, and WinUI
  C++ project templates. The NuGet package cache is empty before project
  creation/restore; this is not a missing Visual Studio prerequisite.
- The WinUI source is present, but package restore, UI build/run, and end-to-end
  UI block/unblock verification are still required.
