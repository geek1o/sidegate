<p><a href="../README.md">← README</a> · <strong>English</strong> · <a href="operate.ru.md">Русский</a></p>

# Operations & troubleshooting

Run all CLI commands over SSH on the gateway as `root`. Lifecycle commands dry-run by default — pass `--yes` to apply.

- [What it changes on the gateway](#what-it-changes-on-the-gateway)
- [Verify the installation](#verify-the-installation)
- [Update](#update)
- [Build from source & manual install](#build-from-source--manual-install)
- [DNS with split routes](#dns-with-split-routes)
- [Troubleshooting & recovery](#troubleshooting--recovery)
- [Uninstall](#uninstall)

## What it changes on the gateway

- **`/data/sidegate`** stores releases, Xray, settings, analytics, and your UniFi API key (`0600`). Runtime state lives under `/run/sidegate` and `/run/sidegate-http`.
- **Systemd units:** `sidegated.service` (enabled at boot) and `sidegate-core.service` (Xray, started on demand).
- **Nginx hook:** `/data/unifi-core/config/http/shared-runnable-sidegate.conf`, serving `/sidegate/` behind UniFi's login.
- **UniFi VPN Clients:** sidegate only touches the clients it creates. It reads Policy Table routes to block deleting active clients and never modifies your routes.
- **Optional UniFi OS client:** when turned on from the Dashboard, adds `/etc/systemd/system/unifi-core.service.d/sidegate.conf` (`Group=unifi-core`, `SupplementaryGroups=root`). Removed automatically when turned off or uninstalled.

Each VPN Client slot (`1`–`8`) reserves WireGuard interface `pxaN`, subnet `10.70.N.0/30`, UDP port `5183N`, and loopback port `1234N`. The optional UniFi OS client uses loopback port `12349`. All slots share `ip rule` preferences `98`–`100`, routing table `100`, and iptables chains prefixed with `sidegate-`.

## Verify the installation

```sh
/data/sidegate/current/sidegated status
curl -sk -o /dev/null -w '%{http_code}\n' https://127.0.0.1/sidegate/api/state
```

`status` should report `sidegated.service: enabled, active` and `nginx hook: present`. The `curl` check should print `401` (unauthenticated).

## Update

Open **Settings → Updates** in the web UI. When a newer release is available, click **Update** and confirm — active connections stay up unless Xray itself changed, and the page reloads once the new version is running.

The UI checks GitHub releases at most once every 24 hours; turn off **Automatic checks** to disable background checks. If GitHub doesn't answer over the direct WAN, the check and the download retry through a working server.

From SSH:

```sh
/data/sidegate/current/sidegated update --yes
```

Inspect updater logs with `journalctl -u sidegate-update`.

### Downgrading

Downgrades work via [manual installation](#manual-installation) only between releases that share the same database schema. If the older build doesn't understand the newer database, it refuses to start and rolls back to what you had.

## Build from source & manual install

Self-built bundles work like official releases, except the **Updates** card is hidden because no release feed is baked in.

Requires Git, Go 1.27+, Node 22.22+ with npm, `curl`, and `unzip` on macOS or Linux. The script downloads the Xray version pinned in [deploy/xray.pin](../deploy/xray.pin) and checks its SHA-256 hash.

```sh
git clone https://github.com/MeafQ/sidegate && cd sidegate
bundle=$(scripts/build-bundle.sh)
scp "$bundle" root@GATEWAY:sidegate.tar.gz
```

### Manual installation

Download `sidegate-vX.Y.Z-arm64.tar.gz` and `SHA256SUMS` from a release (or copy the bundle you built above), then run on the gateway:

```sh
sha256sum -c SHA256SUMS
tar -xzf sidegate-vX.Y.Z-arm64.tar.gz sidegated
./sidegated install --bundle sidegate-vX.Y.Z-arm64.tar.gz --yes
```

- Always run the **new** bundle's extracted `./sidegated`.
- To upgrade an existing install (or move from a self-built bundle to an official release), use `upgrade` instead of `install`.
- To pass the UniFi API key during CLI install instead of in the web UI, add `--api-key-stdin`.

## DNS with split routes

By default, devices resolve names through the DNS server assigned in UniFi. With ordinary split routes, Xray matches a connection's hostname and dials the IP address returned by the client's resolver.

### FakeIP DNS

FakeIP DNS answers for proxied domains with addresses from `198.18.0.0/15`. Xray recovers the domain when it receives a connection to one of those addresses and passes the name to the proxy. Direct domains get the upstream resolver's answer. When only the FakeIP range is routed through Sidegate, connections to those real addresses follow normal UniFi routing and bypass WireGuard and Xray.

1. Add an IP-based route in the UniFi Policy Table for the target devices or network. Set destination `198.18.0.0/15`, choose a Sidegate VPN Client with a proxy exit, and enable **Kill Switch**. Remove any existing whole-traffic Sidegate policy for those clients. [UniFi routing guide](https://help.ui.com/hc/en-us/articles/12566175125783-UniFi-Gateway-Policy-Based-Routing).
2. In **Settings → FakeIP DNS**, enter an IPv4 address assigned to the gateway and the client CIDR on that interface. A client's `/32` limits the first test to that device. Sidegate redirects TCP and UDP port 53 for the selected source and destination. Clients already using this address for DNS will use the mode when you save.
3. Set the upstream resolver to an IP address, a `udp://` or `tcp://` URL, `https://cloudflare-dns.com/dns-query` for example DoH, or `tls://one.one.one.one` for example DoT. The gateway's own address can be an upstream if you need UniFi's local DNS records. Under **Domain rules**, choose an existing route and assign it to the Sidegate VPN Client in the UniFi policy. The manual option takes one proxied domain suffix per line.
4. Advertise the gateway IPv4 address as DNS in the UniFi network's DHCP settings and renew the client's lease. Use a single DNS server for clients in FakeIP mode. [UniFi DHCP DNS guide](https://help.ui.com/hc/en-us/articles/15179064940439-UniFi-DNS-Records-and-Local-Hostnames).
5. From a client, use `dig @GATEWAY PROXIED_DOMAIN A` and repeat with `+tcp`. Both should return an address from `198.18.0.0/15`. Test a direct domain's real answer as well and compare the VPN Client's traffic counters while accessing both sites.

Route mode applies the first matching domain rule, including linked rule lists and GeoSite tags. Direct forwards the query to the upstream resolver, Block returns `REFUSED`, and proxy exits return a FakeIP for A queries. Other names follow the route's default. Proxied domains get empty AAAA, SVCB and HTTPS answers to keep clients on the synthetic IPv4 path. Saved route and list updates apply without an Xray restart. Add separate UniFi policies if you also want destination IPs or subnets routed into Sidegate.

One client IPv4 subnet is supported. Client-side DoH, Private DNS and other resolvers can bypass DHCP. Enabling, disabling, or changing the gateway address or client subnet restarts Xray. Reconnect a client or flush its DNS cache if it retains old answers. To roll back, turn off FakeIP DNS and restore the UniFi policies and DHCP DNS as needed.

### Mixed proxy

In **Settings → Mixed proxy**, enable the HTTP and SOCKS5 proxy, enter the gateway's LAN IPv4 address, choose a TCP port (default `10808`) and select a server from Sidegate's catalogue. Use the same address and port in an HTTP or SOCKS5 client. Use `socks5h` in clients that offer it to resolve names through the proxy.

The listener is for TCP and accepts clients on the selected address's subnet without a separate password. New connections use the selected server once the setting is applied. The proxy works independently of FakeIP and UniFi routing policies.

## Troubleshooting & recovery

### Failed or interrupted update

If a new release fails to start, sidegate automatically rolls back and reports **Rolled back** in **Settings → Updates**. If power was lost mid-switch, recovery runs automatically on the next daemon start.

To trigger rollback recovery manually (for example, if the UI reports **Recovery needed** or doesn't come back):

```sh
/data/sidegate/current/sidegated status
/data/sidegate/rollback/sidegated recover --yes && systemctl restart sidegated.service
```

- If `/data/sidegate/rollback/sidegated` doesn't exist, no rollback is pending.
- Do not delete `/data/sidegate/rollback/state.db` or run an older release bundle while `rollback/` is present — it holds your pre-upgrade database backup.
- If recovery still can't finish, manually run `upgrade --bundle` with the same or a newer release. Only move `/data/sidegate/rollback` aside (`mv /data/sidegate/rollback /data/sidegate/rollback.damaged`) if the rollback record itself is corrupt on disk.

### After a UniFi OS firmware update

Firmware updates can clear `/etc/systemd/system`, leaving sidegate stopped after reboot. Your configuration and binaries in `/data/sidegate` remain intact — re-register the units with:

```sh
/data/sidegate/current/sidegated install --yes
```

If you use the **UniFi OS** client and its `unifi-core` drop-in was cleared, click **Re-apply** on its Dashboard tile.

### Remove the nginx hook

If the UniFi web UI has trouble loading and you want to take `/sidegate/` out of nginx right away, stop `sidegated` first so it doesn't recreate the file:

```sh
systemctl disable --now sidegated.service
rm /data/unifi-core/config/http/shared-runnable-sidegate.conf
nginx -t && nginx -s reload
```

Active Xray connections keep running without failover until you restore the service with `/data/sidegate/current/sidegated install --yes`.

## Uninstall

Move or remove any UniFi Policy Table routes pointing at sidegate VPN Clients first. Avoid deleting sidegate's VPN Clients inside UniFi manually, as UniFi removes attached traffic routes along with them.

```sh
/data/sidegate/current/sidegated uninstall --yes          # keep config, API key, and VPN Clients
/data/sidegate/current/sidegated uninstall --purge --yes  # remove everything
```

- **`uninstall --yes`** removes services, binaries, the nginx hook, the optional `unifi-core` drop-in, and analytics, keeping your settings, API key, and VPN Clients for a reinstall.
- **`uninstall --purge --yes`** also deletes `/data/sidegate` and any sidegate-owned VPN Clients with no Policy Table routes pointing at them (still-routed clients are left untouched and listed in the output).
