# DNS Guard 4.3.7

DNS Guard is a production-oriented Windows DNS filtering service. It runs as a LocalService Windows service, routes ordinary Windows DNS through a local endpoint, blocks configured domains with `REFUSED`, and forwards allowed queries to the selected upstream resolver.

## Features

- UDP/TCP DNS filtering with IPv4 and IPv6 support
- Allowlist, blocklist, wildcard rules, and threat-feed updates
- Atomic policy reloads, bounded queues, caching, timeouts, and upstream failover
- Persistent Windows DNS routing through NRPT
- Managed browser DoH policies for Chrome, Edge, Firefox, Brave, and Opera
- Automatic service startup, recovery, rollback, and uninstall support

## Build and test

Requires CMake 3.20+ and a C++20 compiler.

```powershell
cmake -S . -B build -DBUILD_TESTING=ON
cmake --build build --config Release --parallel
ctest --test-dir build -C Release --output-on-failure
```

The Docker test image builds the project and runs CTest:

```powershell
docker build -f Dockerfile.test -t rogerfab-dns-guard:test .
docker run --rm rogerfab-dns-guard:test
```

## Install on Windows

Run PowerShell as Administrator:

```powershell
.\dns-guard.ps1 install -Config .\config\loopback.conf
.\dns-guard.ps1 status
```

Use `start`, `stop`, `repair`, and `uninstall` to manage the service. Review browser policy pages after enabling managed DoH policies.

```powershell
.\dns-guard.ps1 start
.\dns-guard.ps1 stop
.\dns-guard.ps1 repair -UpdateFeeds
.\dns-guard.ps1 uninstall
```

