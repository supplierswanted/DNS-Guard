# Network DNS Deployment

The repository now includes a controlled Docker Compose deployment with two roles:

- `dns-guard`: the existing policy/filter front-end.
- `recursive-backend`: Unbound, used as the recursive and DNSSEC-capable backend.

The Compose stack publishes no host ports and does not change Windows DNS, firewall, adapter, or service settings. The Guard listener remains loopback-only inside its container. LAN exposure is intentionally not enabled by default. Two private Unbound nodes are configured; Guard uses the second node as a bounded failover path.

Both containers use an `unless-stopped` restart policy and explicit CPU/RAM
limits. The backend health check validates its configuration; it is not a
substitute for an end-to-end DNS query test.

## Validate and run

```powershell
docker compose config
docker compose build dns-guard
docker compose up -d
docker compose ps
docker compose logs --tail=50 dns-guard recursive-backend
docker compose down
```

## Verified container runtime

With the default private-network Compose stack, the following checks have been
run successfully: both Unbound nodes and Guard report `healthy`; an allowed
name resolves over Guard UDP and TCP; `blocked.example` returns `REFUSED` over
both transports; and stopping the primary backend causes the secondary backend
to answer while filtering remains active. These checks do not validate Windows
adapter DNS, router DHCP, or an external LAN client.

The backend is configured for iterative resolution from the DNS root rather than
being dependent on a public recursive forwarder. This does not make the Guard
binary itself a recursive resolver or prove host-level DNS enforcement. To
expose DNS to a LAN, use a reviewed deployment-specific listener, firewall rule,
and access-control change; do not publish the loopback service blindly.

## Explicit LAN listener

LAN mode is disabled by default. Enable it only on a specific interface and
with an IPv4 client subnet allowlist:

```ini
listen_ipv4=192.168.1.4
listen_port=53
allow_lan=1
allowed_clients=192.168.1.0/24
```

The process rejects a non-loopback listener without `allow_lan=1` and a valid
CIDR. Clients outside the configured subnet are discarded. This does not
change Windows adapter DNS settings or create a firewall rule; those remain
explicit administrator deployment steps with rollback.

For an IPv6 LAN listener, configure an address assigned to the host and an
IPv6 client CIDR as well:

```ini
listen_ipv6=2001:db8:1234::10
listen_ipv6_port=53
allow_lan=1
allowed_clients_ipv6=2001:db8:1234::/64
```

The documentation address is an example only; it must be replaced with an
actual local IPv6 address before starting the service.
