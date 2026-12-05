# Reproducible performance checks

Build optimized binaries without sanitizers when measuring performance:

```powershell
cmake -S . -B build-perf -DDNS_BENCHMARKS=ON -DCMAKE_BUILD_TYPE=Release
cmake --build build-perf --config Release --parallel
.\build-perf\Release\dns_component_bench.exe > components.csv
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\bench\Measure-ProxyAllocations.ps1 -Executable .\build-perf\Release\dns_allocation_probe.exe > allocations.json
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\bench\Measure-ProxyForwarding.ps1 -Executable .\build-perf\Release\dns_guard.exe -Requests 2000 > forwarding.json
```

With Ninja or Linux, remove the Release subdirectory from C++ executable paths.
The benchmark drivers use Windows PowerShell and are Windows-only.
These programs use separate random loopback ports and do not change adapter DNS
or contact a public resolver. Production builds have no allocation instrumentation.
The PowerShell drivers use only local fake DNS peers and require no Python runtime.

For a focused local block-path measurement without Python, start `dns_guard.exe`
with a loopback-only config and a blocked domain, then run:

```powershell
.\build-perf\Release\dns_loopback_bench.exe 5354 blocked.example 10000
```

This sequential UDP probe requires every reply to match its request ID and
return `REFUSED`. It reports p50/p95/p99, throughput and zero failures only
after all replies pass. It excludes upstream latency, TCP and concurrency.
Running the executable without arguments prints usage and exits successfully;
the measurement itself still requires the live loopback proxy arguments shown above.

For concurrent real UDP socket load against a running loopback proxy, build with
`DNS_BENCHMARKS=ON` and run:

```powershell
.\build-perf\Release\dns_network_load_bench.exe 5354 example.com 30000 64
```

Arguments are `PORT NAME DURATION_MS CLIENTS [udp|tcp]`. The tool reports sent/received/
failed requests, achieved response QPS, and p50/p95/p99 latency. It does not
claim 50K/100K QPS, and it must be run on a real host with the proxy listening;
the sandbox's socket restrictions make a failed run an environment result, not
a successful network benchmark.
DNS-over-TCP upstream sockets are reused by each proxy worker while the
connection remains healthy.

## What each measurement means

- component-performance.cpp reports five runs of component CPU cost and requested
  allocation totals for list sizes 0/64/4096/10728, cache size 1024, rate keys 4096 and
  bounded sequential/concurrent collector traffic. Fixture construction is outside
  measurement. The four-producer collector reports attempted enqueues, including
  legitimate capacity drops; read stderr accepted/drop counts before comparing.
- proxy-allocation.cpp replaces ordinary new only in an isolated profiling host.
  It reports requested bytes and allocation calls for a fixed workload, excluding
  startup. These bytes are cumulative allocation traffic, not retained RAM.
- Measure-ProxyForwarding.ps1 measures sequential IPv4 UDP request/response
  latency against a loopback fake upstream and validates each transaction ID,
  question, and RCODE. It reports p50/p95/p99, throughput and executable hash.
  It does not measure TCP, concurrency, queue pressure, or resident memory.
- Measure-ProxyAllocations.ps1 drives the isolated allocation probe for
  sequential blocked and forwarded UDP requests. It reports the probe's
  requested allocations, not RSS or kernel socket memory.
- dns_loopback_bench measures only the blocked UDP path; it does not represent
  upstream latency, TCP, concurrent clients, or queue capacity.

These focused C++/PowerShell measurements are not equivalent to historical
network benchmark scenarios described in `../docs/Performance.md`. Do not
compare their numbers as if the client, fake peer, concurrency, or sampling
method were unchanged. Queue overload and sustained-load behavior remain
separate tests; the benchmark scripts do not claim endurance coverage.

Use the same compiler, flags, machine, fixture and benchmark revision for before
and after. Preserve the original source and executable hashes. Run without
concurrent compilers and compare medians across repeated scenarios. Short-run
RSS differences are not proof of leak absence; long-running load and leak
instrumentation remain separate checks. Parser-only historical throughput is
not end-to-end forwarding throughput. Measurements from Windows and Linux must
not be presented as interchangeable.
