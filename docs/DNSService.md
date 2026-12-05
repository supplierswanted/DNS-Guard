# DNS service operation

The service accepts DNS over UDP and TCP on configured loopback listeners, checks the queried name against the allowlist, blocklist, and optional feed, then either returns `REFUSED` or forwards the request to the configured upstream resolver. It is not an open resolver: configuration accepts loopback listener addresses only.

## Local test

The sample configuration listens on `127.0.0.1:5354` and uses `1.1.1.1` as an example upstream. Replace the numeric upstream address if needed.

```powershell
cmake -S . -B build -DBUILD_TESTING=ON
cmake --build build --config Release --parallel
ctest --test-dir build -C Release --output-on-failure
.\build\Release\dns_guard.exe .\config\loopback.conf
```

In another PowerShell window:

```powershell
.\scripts\Test-DNSGuard.ps1 -Name example.com
.\scripts\Test-DNSGuard.ps1 -Name blocked.example
.\scripts\Test-DNSGuard.ps1 -Tcp -Name example.com
```

The first query should be forwarded if the upstream is reachable. The second is blocked only if the name is in an active blocklist and not allowlisted. The test script reports the actual DNS response code.

## Native management UI status

This checkout does not include a WinUI 3 management application. The earlier
local web-controller prototype has been removed; there is no HTTP admin
server. C++ service-control groundwork now requests only query-status, start,
and stop rights. A fresh install grants those rights to the installing user's
SID; no rights on the currently installed service were changed. The host now has
the Windows App SDK C++ developer component and WinUI C++ templates, but the
management application has not been created or built. See
[WinUI 3 prerequisites](WinUI3.md). The UI must use the
direct SCM API; `dns-guard.ps1 start/stop` also changes Guard-owned DNS routing
and is not a suitable UI action.

## Lists and feed

`config/blocked.txt` and `config/allowed.txt` are local lists. `config/feed.txt` is a separate downloaded list. Use one ASCII domain per line; use punycode for internationalized names. A plain domain matches itself and its subdomains; `*.example.com` matches only subdomains. Allowlist entries take precedence. The HTTPS updater currently accepts plain domains; place wildcard entries in manually managed lists.

Optional `category_malware`, `category_phishing`, `category_ads_trackers`, `category_adult`, `category_social_media`, `category_gambling`, `category_newly_registered`, and `category_cryptomining` keys each name a domain-list file relative to the configuration. A category is active only when its key is present. The allowlist overrides both manual blocks and categories; manual blocklist/feed entries are checked before category entries. Categories are labels for separately curated input files, not an automatic classification claim. The same 1,000,000-entry total limit and atomic reload behavior apply across all lists.

Run `dns_guard.exe config\loopback.conf --check-config` to validate configuration syntax, list contents, and the combined entry limit without binding a socket. This does not test upstream reachability or the listener port. To enable a category, add a `category_<name>=<name>.txt` line and create the file beside the configuration. For one-file Windows installation, category filenames must contain only ASCII letters, digits, `_`, `-`, or `.`, end in `.txt`, and differ from the three standard list filenames. The installer copies those files. Add `-AutoUpdateCategories` to `dns-guard.ps1 install` or `repair` only if the configured category files should be replaced daily from the built-in HTTPS sources. The single category task runs at 03:15, after the standard feed task, and updates configured categories sequentially. Without that switch, category files remain manually managed.

The category updater uses [URLhaus](https://urlhaus.abuse.ch/) and [ShadowWhisperer](https://github.com/ShadowWhisperer/BlockLists) for malware, [Malware Filter](https://gitlab.com/malware-filter/malware-filter) for phishing, ShadowWhisperer for ads/trackers and cryptomining, and [HaGeZi](https://github.com/hagezi/dns-blocklists) for adult, social-media, gambling, and high-entropy newly registered domains. The last category uses the seven-day DGA subset, not every newly registered domain. Review source terms and false positives before enabling these optional lists. HaGeZi publishes its lists under GPL-3.0; this repository does not bundle downloaded lists. `Update-DNSBlocklist.ps1 -AllConfiguredCategories -Config CONFIG -Executable DNS_GUARD_EXE` performs a manual update of configured categories. Each replacement is validated against the complete configuration before it becomes active; failures preserve that list's previous version. Roll back one list with `-Destination FILE -Rollback`. Updates are atomic per file, not as a group across all categories.

Optional `block_response=refused|nxdomain|null_ip` selects the blocklist response; the default remains `refused`. `null_ip` returns a zero A or AAAA address with TTL 0 for IN-class queries and `REFUSED` for other types. This is DNS filtering, not an HTTP or HTTPS block page.

The updater's default sources are [HaGeZi Fake](https://github.com/hagezi/dns-blocklists), [URLhaus](https://urlhaus.abuse.ch/), and the [Malware Filter phishing list](https://gitlab.com/malware-filter/phishing-filter). Review each source's usage terms before redistributing its data. The updater requires HTTPS, validates the downloaded domain data, bounds its size and entry count, removes duplicates, and replaces the feed atomically. On failure it retains the last valid feed. The installed service can refresh through the scheduled task managed by `dns-guard.ps1`.

Each loaded list is limited to 64 MiB, and all lists together are limited to 1,000,000 entries. The updater also limits each source to 32 MiB and rejects output above 64 MiB. Files up to 4 MiB are checked by content every second. Larger files are checked by size and modification time every second, plus a full content check every 30 seconds to catch replacements with unchanged metadata. An invalid replacement leaves the last accepted rules active. Large lists can require substantial RAM during reload; the limit is a safety ceiling, not a throughput or latency guarantee.

The running proxy polls configured list files every second and atomically
activates a fully validated replacement. List-only changes therefore take
effect without restarting the service; non-list configuration changes require
a restart.

## Windows service management

Run these commands in elevated PowerShell:

```powershell
.\dns-guard.ps1 install -Config .\config\loopback.conf
.\dns-guard.ps1 status
.\dns-guard.ps1 start
.\dns-guard.ps1 stop
.\dns-guard.ps1 repair -UpdateFeeds
.\dns-guard.ps1 uninstall
```

Installation requires the reviewed sample listener settings and asks before enabling Guard-owned Windows DNS routing. The service runs as LocalService and has automatic restart recovery configured. `stop` removes the Guard-owned routing first. `uninstall` restores ordinary DNS routing, removes Guard-owned browser policies and the update task, then moves installed files to a recovery directory. Adapter DNS settings and the configured upstream are not changed.

The `status` action reports the service, routing, and update-task state. Feed updates can also be requested with `repair -UpdateFeeds`.

## Browser DNS limits

Optional managed policies can disable DoH for Chrome, Edge, Brave, and Opera,
and disable Firefox DNS-over-HTTPS. Install or repair with `-BrowserPolicies`
and confirm the prompt. Verify Chrome, Edge, Brave, and Opera at their
`<browser>://policy` pages and Firefox at `about:policies`, then test a fresh
browser session. The implementation never enables HTTPS interception, TLS
decryption, certificate installation, or a browser proxy.

These policies do not control every application-specific encrypted DNS resolver, VPN resolver, direct-IP connection, or an already cached browser connection. Do not claim browser protection without verifying that browser's live DNS route.

