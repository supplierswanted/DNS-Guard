# Router and DHCP DNS Deployment

This guide is deployment-only. It does not change router, DHCP, Windows DNS,
firewall, or adapter settings automatically.

## Single-node LAN deployment

1. Assign the Windows host a stable LAN address, for example `192.168.1.4`.
2. Use `config/lan.example.conf` and replace the address with the actual host
   address.
3. Keep `allowed_clients` limited to the LAN CIDRs that should use the resolver.
4. Verify UDP and TCP binding on the selected port. Port 53 requires an
   administrator deployment and must not displace an existing Windows service.
   Generate the scoped firewall plan first:

   ```powershell
   .\scripts\Manage-DNSGuardLanFirewall.ps1 -Action Plan -Config .\config\lan.example.conf
   ```

The default firewall profile scope is `Domain,Private`. If Windows reports no
usable network category, review the CIDR list and explicitly choose `-Profiles
Any`; the remote-address ACL remains enforced.

   Applying it is an explicit administrator action:

   ```powershell
   .\scripts\Manage-DNSGuardLanFirewall.ps1 -Action Install -Apply -Config .\config\lan.example.conf
   ```

For the Docker deployment, host port 53 is intentionally not published by the
default Compose file. After confirming that port 53 is free and the host
firewall plan is approved, opt in explicitly:

```powershell
$env:DNS_GUARD_BIND_ADDRESS = '192.168.1.4'
docker compose -f docker-compose.yml -f docker-compose.lan.yml config
docker compose -f docker-compose.yml -f docker-compose.lan.yml up -d
```

The override defaults to `127.0.0.1`; set the variable only to a verified LAN
address. Do not use the LAN override if another DNS service owns port 53. Stop and
remove the override with `docker compose -f docker-compose.yml -f
docker-compose.lan.yml down`; it does not change adapter DNS settings.

On Windows Docker Desktop, host-IP UDP forwarding to a published DNS port must
be validated on the target machine. The private Compose network and localhost
mapping are verified, but a LAN-interface UDP allow query is not treated as
production evidence. Use the native Windows service and its scoped firewall
workflow for LAN UDP/TCP deployment when Docker Desktop's UDP path does not
pass the live test.
5. Configure the router DHCP server's IPv4 DNS Server / Option 6 value to the
   RCS DNS host address. Keep a reviewed secondary DNS policy; an unrestricted
   public resolver can bypass filtering.
6. Renew a client lease and verify with `ipconfig /all` and `nslookup`.

## IPv6 deployment

Advertise the host's reachable IPv6 address through DHCPv6 DNS or Router
Advertisement RDNSS only after configuring `listen_ipv6` and
`allowed_clients_ipv6`. Do not advertise a documentation address or a
link-local address outside its interface scope.

Use `config/lan-ipv6.example.conf` as a dual-stack template and replace its
documentation IPv6 prefix with the address and prefix assigned on the LAN.

The same firewall plan/install command reads both `allowed_clients` and
`allowed_clients_ipv6`; review the combined address list before applying it.

## Validation

From an authorized LAN client, verify both transports:

```powershell
nslookup -port=53 example.com 192.168.1.4
nslookup -vc -port=53 example.com 192.168.1.4
nslookup -port=53 blocked.example 192.168.1.4
```

The read-only matrix helper runs allow/block checks over UDP and TCP:

```powershell
.\scripts\Test-DNSGuardLan.ps1 -Server 192.168.1.4 -Port 53
```

For dual-stack validation, pass both addresses:

```powershell
.\scripts\Test-DNSGuardLan.ps1 -Server 192.168.1.4,2001:db8:1234::10 -Port 53
```

The allowed name must resolve and the blocked name must return the configured
deny response. Test an address outside `allowed_clients` separately; it must
not receive a recursive response.

## Rollback

Restore the router's previous DHCP DNS values, renew client leases, stop the
Guard listener, and restore the previous service configuration. Do not stop
`svchost.exe` or disable Windows DNS services to resolve a port conflict.
Remove only rules owned by Guard:

```powershell
.\scripts\Manage-DNSGuardLanFirewall.ps1 -Action Remove -Apply -Config .\config\lan.example.conf
```
