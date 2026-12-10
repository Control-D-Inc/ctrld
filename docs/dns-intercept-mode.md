# DNS Intercept Mode

## Overview

DNS intercept mode is an alternative approach to DNS management that uses OS-level packet interception instead of modifying network interface DNS settings. This eliminates race conditions with VPN software, endpoint security tools, and other programs that also manage DNS.

## The Problem

By default, ctrld sets DNS to `127.0.0.1` on network interfaces so all queries go through ctrld's local listener. However, VPN software (F5 BIG-IP, Cisco AnyConnect, Palo Alto GlobalProtect, etc.) also overwrites interface DNS settings, creating conflicts:

1. **DNS Setting War**: ctrld sets DNS to `127.0.0.1`, VPN overwrites to its DNS servers, ctrld's watchdog detects the change and restores `127.0.0.1`, VPN overwrites again — infinitely.

2. **Bypass Window**: During the watchdog polling interval (up to 20 seconds), DNS queries may go to the VPN's DNS servers, bypassing ctrld's filtering profiles (malware blocking, content filtering, etc.).

3. **Resolution Failures**: During the brief moments when DNS is being rewritten, queries may fail entirely, causing intermittent connectivity loss.

## The Solution

DNS intercept mode works at a lower level than interface settings:

- **Windows**: Uses NRPT (Name Resolution Policy Table) to route all DNS queries to `127.0.0.1` (ctrld's listener) via the Windows DNS Client service. In `hard` mode, additionally uses WFP (Windows Filtering Platform) to block all outbound DNS (port 53) except to localhost and private ranges, preventing any bypass. VPN software can set interface DNS freely — NRPT's most-specific-match ensures VPN-specific domains still resolve correctly while ctrld handles everything else.

- **macOS**: Uses pf (packet filter) to redirect all outbound DNS (port 53) traffic to ctrld's listener at `127.0.0.1:53`. Any DNS query, regardless of which DNS server the OS thinks it's using, gets transparently redirected to ctrld.

## Usage

On macOS and Windows desktop editions, `dns` is the default mode for new installations: a fresh
start that selects no mode, by flag or by `service.intercept_mode`, intercepts. An existing
Standard installation keeps interface DNS mode across upgrades. `--intercept-mode off`
selects interface DNS mode and is persisted. See
[Intercept Mode Default](intercept-mode-default.md) for the full precedence.

```bash
# Start ctrld with DNS intercept mode (the default on macOS and Windows desktop editions)
ctrld start --cd <resolver-uid>
ctrld start --intercept-mode dns --cd <resolver-uid>

# Hard intercept: all DNS through ctrld, no VPN split routing
ctrld start --intercept-mode hard --cd <resolver-uid>

# Or with a config file
ctrld start --intercept-mode dns -c /path/to/ctrld.toml

# Run in foreground (debug)
ctrld run --intercept-mode dns --cd <resolver-uid>
ctrld run --intercept-mode hard --cd <resolver-uid>

# Interface DNS mode instead (persisted as intercept_mode = "off")
ctrld start --intercept-mode off --cd <resolver-uid>
```

### Intercept Modes

| Flag | DNS Interception | VPN Split Routing | Captive Portal Recovery |
|------|-----------------|-------------------|------------------------|
| `--intercept-mode dns` | ✅ WFP/pf | ✅ Auto-detect & forward | ✅ Active |
| `--intercept-mode hard` | ✅ WFP/pf | ❌ All through ctrld | ✅ Active |

**`--intercept-mode dns`** (recommended): Intercepts all DNS via WFP/pf, but automatically discovers search domains from VPN and virtual network adapters (Tailscale, F5, Cisco AnyConnect, etc.) and forwards matching queries to the DNS server on that interface. This allows VPN internal resources (e.g., `*.corp.local`) to resolve correctly while ctrld handles everything else.

**`--intercept-mode hard`**: Same OS-level interception, but does NOT forward any queries to VPN DNS servers. Every DNS query goes through ctrld's configured upstreams. Use this when you want total DNS control and don't need VPN internal domain resolution. Captive portal recovery still works — network authentication pages are handled automatically.

## How It Works

### Windows (NRPT + WFP)

Windows DNS intercept uses a two-tier architecture with mode-dependent enforcement:

- **`dns` mode**: NRPT + loopback WFP protect — graceful DNS routing through the Windows DNS Client service, with proactive WFP permit filters that protect the NRPT → localhost path from third-party DNS block filters (e.g., OpenVPN's `block-outside-dns`).
- **`hard` mode**: NRPT + WFP — same NRPT routing, plus WFP kernel-level block filters that prevent any outbound DNS bypass. Equivalent enforcement to macOS pf.

#### Why This Design?

WFP can only **block** or **permit** connections — it **cannot redirect** them (redirection requires kernel-mode callout drivers). Without NRPT, WFP blocks outbound DNS but doesn't tell applications where to send queries instead — they see DNS failures. NRPT provides the "positive routing" while WFP provides enforcement.

Separating them into modes means most users get `dns` mode (safe, can never break DNS) while high-security deployments use `hard` mode (full enforcement, same guarantees as macOS pf).

#### Startup Sequence (dns mode)

1. Checks for a non-ctrld GP child whose only namespace is `.` and whose only nameserver is ctrld's actual listener IP.
2. When that candidate exists, preserves adapter DNS, sends a DNS Client probe before any NRPT mutation, and re-reads the same GP child. A matching before/after rule plus a received probe enters **GP-managed mode**; ctrld does not write NRPT, call `RefreshPolicyEx`/`paramchange`, or flush DNS for policy activation.
3. Without a still-matching GP candidate, creates the normal ctrld-owned catch-all, signals DNS Client, and flushes stale cache entries.
4. **Activates loopback WFP protect** — adds 4 permit filters (IPv4/IPv6 × UDP/TCP) for DNS to localhost with `FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT`. These prevent third-party WFP block filters from blocking the NRPT → listener path (see [Loopback WFP Protect](#loopback-wfp-protect) below). Non-fatal if this fails.
5. Starts the 30-second ownership-aware NRPT health monitor.
6. Re-verifies an initially ineffective GP candidate synchronously after WFP setup; ctrld-owned NRPT uses the asynchronous probe-and-heal sequence.

#### Startup Sequence (hard mode)

1. Establishes NRPT routing using the same GP-managed adoption or ctrld-owned fallback sequence as `dns` mode.
2. Opens WFP engine with `RPC_C_AUTHN_DEFAULT` (0xFFFFFFFF).
3. Cleans up any stale sublayer from a previous unclean shutdown.
4. Creates sublayer with maximum weight (0xFFFF).
5. Adds **permit** filters (weight 10) for DNS to localhost (`127.0.0.1`/`::1` port 53).
6. Adds **permit** filters (weight 10) for DNS to RFC1918 + CGNAT subnets (10/8, 172.16/12, 192.168/16, 100.64/10).
7. Adds **block** filters (weight 1) for all other outbound DNS (port 53 UDP+TCP).
8. Starts the NRPT/WFP health monitor.

**Atomic guarantee:** NRPT routing must exist before WFP starts. If WFP setup fails, ctrld rolls back only a rule it owns. A GP-managed child is never deleted, rewritten, or replaced with interface DNS merely because ctrld's WFP setup failed.

On shutdown, ctrld stops its monitor and WFP session. It removes and signals only ctrld-owned NRPT state; a GP-managed catch-all remains untouched.

#### NRPT Details

The **Name Resolution Policy Table** is a Windows feature (originally for DirectAccess) that tells the DNS Client service to route queries matching specific namespace patterns to specific DNS servers. ctrld adds a catch-all rule:

| Registry Value | Type | Value | Purpose |
|---|---|---|---|
| `Name` | REG_MULTI_SZ | `.` | Namespace pattern (`.` = catch-all, matches everything) |
| `GenericDNSServers` | REG_SZ | `127.0.0.1` | DNS server to use for matching queries |
| `ConfigOptions` | REG_DWORD | `0x8` | Standard DNS resolution (no DirectAccess) |
| `Version` | REG_DWORD | `0x2` | NRPT rule version 2 |

**Registry path**: the primary key is the local store, written on every start:
`HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig\{B2E9A3C1-7F4D-4A8E-9D6B-5C1E0F3A2B8D}`.
The GP-store key
`HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig\CtrldCatchAll`
is written only when foreign GP rules would otherwise hide the local store, and never when
the foreign rule is an administrator catch-all for this listener.

**Group Policy refresh**: The DNS Client service only reads NRPT from registry during Group Policy processing cycles (default: every 90 minutes). ctrld calls `RefreshPolicyEx(bMachine=TRUE, dwOptions=RP_FORCE)` when activating or repairing rules it owns. While Group Policy remains the owner, ctrld does not run NRPT activation/heal signaling. For the transition that removes a ctrld fallback, ctrld signals once after removing its keys and then probes. If the proof finds no route, ctrld writes back only its local key and signals again.

#### GP-managed NRPT ownership

Enterprise deployments may install a computer-scoped GP child before starting ctrld with:

- exactly one namespace: `.`;
- exactly one `GenericDNSServers` value; and
- that nameserver equal to ctrld's actual loopback listener (`127.0.0.1` or the alternate loopback selected on an AD DNS server).

At service startup ctrld reads that candidate before the normal adapter reset, probes through Windows DNS Client while its listener is already bound, and re-reads the same child. When the rule remains present and the probe arrives, ctrld records **Group Policy** as the NRPT owner. Adapter DNS stays on the organization's resolvers, and ctrld does not create, delete, refresh, or flush NRPT policy.

The health monitor keeps using functional probes:

- matching GP rule + successful probe: observe only;
- matching GP rule + failed probe: retry loopback WFP protection, then report the external policy as ineffective without running NRPT heal signals;
- matching GP rule disappears: create the normal ctrld-owned fallback and verify it, unless another GP catch-all targets a different resolver;
- GP catch-all targets another resolver: report the conflict and do not create a second ambiguous catch-all;
- matching GP rule returns: prove it with a probe, remove only ctrld's deterministic fallback keys, and return ownership to Group Policy. If the proof finds no route while the same rule stays on disk, ctrld puts back only its local-store key, keeps ownership, and does not write its GP-store rule adjacent to the administrator's rule.

Deploy the GPO **before** starting or restarting ctrld if adapter DNS must remain completely untouched. Remove or unlink the GP rule before intentionally removing the ctrld service. A GP catch-all that remains pointed at loopback while no listener is running causes DNS failure by design; ctrld cannot safely delete an administrator-owned policy during uninstall.

**Deployment prerequisite for registry-written rules:** Windows only loads a GP-store NRPT key during Group Policy processing. Tooling that writes the matching child straight into the registry (an MDM script or a registry deployment) instead of shipping it as real Group Policy must load it itself, for example with `gpupdate /target:computer /force`, before it starts or restarts ctrld. A Dnscache `paramchange` with a cache flush does not load the key. ctrld does not refresh machine policy for an administrator rule it has not proven: until Windows loads the rule, ctrld reports the external policy as ineffective and sends no refresh, `paramchange` or flush for it. Once the rule is loaded, the next health-monitor cycle proves it and records Group Policy as the owner. `gpupdate` does not raise the network-change event behind the delayed re-checks, so detection waits for the periodic monitor.

#### WFP Filter Architecture

**Filter priority**: Permit filters have weight 10, block filters have weight 1. WFP evaluates higher-weight filters first, so localhost and private-range DNS is always permitted.

**RFC1918 + CGNAT permits**: Static subnet permit filters allow DNS to private IP ranges (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10). This means VPN DNS servers on private IPs (Tailscale MagicDNS on 100.100.100.100, corporate VPN DNS on 10.x.x.x, etc.) work without needing dynamic per-server exemptions.

**VPN coexistence**: VPN software can set DNS to whatever it wants on the interface — for public IPs, the WFP block filter prevents those servers from being reached on port 53. For private IPs, the subnet permits allow it. ctrld handles all DNS routing through NRPT and can forward VPN-specific domains to VPN DNS servers through its own upstream mechanism.

#### Loopback WFP Protect (dns mode)

Third-party VPN software (e.g., OpenVPN, Securepoint SSL VPN) can install WFP block filters via `block-outside-dns` that block **all** DNS traffic to non-tunnel interfaces — including loopback. This breaks the NRPT → `127.0.0.1:53` path that ctrld depends on, causing DNS resolution to time out.

ctrld proactively adds 4 WFP "hard permit" filters at startup:

| Filter | Layer | Protocol |
|---|---|---|
| Permit DNS to localhost (IPv4/UDP) | ALE_AUTH_CONNECT_V4 | UDP |
| Permit DNS to localhost (IPv4/TCP) | ALE_AUTH_CONNECT_V4 | TCP |
| Permit DNS to localhost (IPv6/UDP) | ALE_AUTH_CONNECT_V6 | UDP |
| Permit DNS to localhost (IPv6/TCP) | ALE_AUTH_CONNECT_V6 | TCP |

**Key properties:**
- **Scope**: Port 53 to `127.0.0.1` (or configured listener IP) and `::1` only
- **Flag**: `FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT` (0x08) — "hard permit" that overrides BLOCK decisions from other sublayers regardless of weight or insertion order
- **Weight**: 15 (above hard mode's permit=10)
- **Sublayer**: ctrld's sublayer at maximum priority (0xFFFF)
- **Lifetime**: Process lifetime — added at startup, removed on shutdown/uninstall

Because `CLEAR_ACTION_RIGHT` is a cross-sublayer override, the order of filter installation doesn't matter — even if a VPN connects hours later and adds its own WFP block filters, ctrld's hard permit for loopback DNS is never overridden.

The reactive fallback in `nrptProbeAndHeal()` is preserved as defense-in-depth for edge cases where proactive activation fails at startup.

See: [Issue #526](https://gitlab.int.windscribe.com/controld/clients/ctrld/-/issues/526)

#### NRPT Probe and Auto-Heal

`RefreshPolicyEx` returns immediately — it does NOT wait for the DNS Client service to actually load the NRPT rule. On cold machines (first boot, fresh install), the DNS Client may take several seconds to process the policy refresh. During this window, the NRPT rule exists in the registry but isn't active.

ctrld verifies NRPT is actually working by sending a probe DNS query (`_nrpt-probe-<hex>.nrpt-probe.ctrld.test`) through Go's `net.Resolver` (which calls `GetAddrInfoW` → DNS Client → NRPT path). If ctrld receives the probe on its listener, NRPT is active.

**Startup probes:** A matching GP candidate is probed synchronously before any NRPT mutation and re-read afterward. ctrld-owned rules keep the asynchronous activation/heal sequence: immediate probe, bounded policy signaling retries, then two-phase delete/re-add recovery. Only one probe sequence runs at a time.

**Ownership boundary:** When the active owner is Group Policy, a failed probe never enters ctrld's NRPT refresh/delete/re-add sequence. ctrld may repair its narrowly scoped loopback WFP permits, but leaves the external registry child and DNS Client policy signaling to the administrator.

#### NRPT Health Monitor

A dedicated background goroutine (`nrptHealthMonitor`) runs every 30 seconds and now performs active probing:

1. **Ownership check:** Distinguish a matching external GP child from ctrld's deterministic local/GP keys.
2. **Active probe:** Verify Windows DNS Client still routes to the listener.
3. **Transition:** If the external child disappears, activate ctrld's normal fallback. If it returns while the fallback is active, prove it before removing only ctrld's keys. If the proof finds no route while the same rule stays on disk, ctrld puts back only its local-store key, keeps ownership, and does not write its GP-store rule adjacent to the administrator's rule.
4. **Owned recovery:** Restore/heal only when ctrld owns the NRPT rule.
5. **(hard mode)** Verify the WFP sublayer exists and fully restart intercept state on loss.

This is periodic (not just network-event-driven) because VPN software can clear NRPT at any time. Additionally, `scheduleDelayedRechecks()` (called on network change events) performs immediate NRPT verification at 2s and 4s after changes.

#### LAN Names from NetBIOS and mDNS

Without ctrld, the Windows DNS Client tries NetBIOS (single-label names) and mDNS (`<name>.local`) after DNS answers NXDOMAIN. Any NRPT rule that matches a name stops that fallback, and NRPT cannot exclude names from the catch-all rule. On a network with no local DNS server, devices that are known only by NetBIOS or mDNS (a PC, NAS or printer) would then stop resolving in Intercept mode.

ctrld does the fallback itself, only where Windows would have:

- **When:** Windows, Intercept mode (`dns` or `hard`). The query is an A/AAAA LAN hostname lookup, and the OS resolver answered NXDOMAIN. Every other answer and every other upstream is unchanged.
- **Which names:** a single label (`nas`), `<label>.local`, or `<label>.<suffix>` where `<suffix>` is a DNS suffix an adapter uses (connection suffix, primary suffix or search list). The DNS Client appends the suffix before asking DNS, so `NAS` reaches ctrld as `nas.lan`. Other multi-label names never qualify. `<label>.local` is asked over mDNS only; NetBIOS is used only for labels of 15 characters or fewer.
- **Windows settings are followed:** NetBIOS is used only on adapters where NetBIOS over TCP/IP is in effect. mDNS is off when `EnableMDNS=0` is set (local or policy) or the "Turn off multicast name resolution" policy (`EnableMulticast=0`) is set, and is used only on adapters that send multicast. If Windows would not fall back, ctrld does not either.
- **LAN only:** queries go from an ephemeral port on the adapter's own IPv4 address, to the subnet broadcast address for NetBIOS and to `224.0.0.251:5353` for mDNS. Answers from outside the adapter's subnet are dropped, and point-to-point adapters (/31, /32, most VPN tunnels) are skipped. ctrld does not listen on ports 137 or 5353.
- **Bounded:** at most 1.5 s per lookup, with NetBIOS resent every 750 ms. A/AAAA pairs and DNS Client retries for the same name share one lookup, and a name nobody answered is not asked again for 10 s.
- **Answer:** an A record with a 60 s TTL under the exact name asked. AAAA gets NODATA, because NetBIOS and the mDNS A lookup only return IPv4. If nobody answers, the original NXDOMAIN is returned.
- **Log line** (debug): `lan name fallback: <name> answered by NetBIOS: <address>` (or `mDNS`).

In Interface DNS mode Windows does its own fallback, so ctrld does not. On macOS, mDNSResponder resolves `.local` names before DNS, so no fallback is needed there.

#### Source Address for VPN DNS Servers

The Windows DNS Client sends a query from the adapter that lists the DNS server. A route lookup can pick a different source: with an IPsec tunnel that carries traffic by source address rather than by route (FortiClient IPsec, for example), the route to the corporate resolver leaves from the physical address and the tunnel never carries the query.

So in Intercept mode, a query from ctrld to a server that a VPN adapter lists leaves from that adapter's address when the route would not. This covers VPN DNS, Internal Domain resolvers at the same address, and the OS resolver.

- **Which servers:** only servers listed on an adapter that VPN DNS discovery finds (non-physical, up, with a routable address). LAN DNS on the physical adapter and public resolvers keep the route-selected source.
- **Route already right:** when the route leaves from an adapter that lists the server, nothing is bound. Route-based VPNs (WireGuard, Tailscale, SSL VPNs) are unchanged.
- **Address:** the adapter's first preferred address of the server's family. If the adapter has none, the route-selected source is used.
- **No other path after the send leaves:** like the Windows DNS Client, ctrld does not resend from another path when the server doesn't reply. Behind an IPsec tunnel the physical path never reaches the server; it answers REFUSED, or a router's NXDOMAIN, within a millisecond. A no-reply is reported as it is, so ctrld tries the next VPN DNS server or fails closed.
- **Fallback:** only when the send can't leave from the adapter's address at all (the address is no longer on the host, or no route leaves from it) is the query sent again from the route-selected source, as before the source was bound.
- **Refresh:** the adapter addresses are read with VPN DNS discovery, on every network change.
- **Log line** (debug): `VPN DNS server <server> on <adapter>: sending from <address>`.

#### Known Caveats

- **`nslookup` bypasses NRPT**: `nslookup.exe` uses its own DNS resolver implementation and does NOT go through the Windows DNS Client service, so it ignores NRPT rules entirely. Use `Resolve-DnsName` (PowerShell) or `ping` to verify DNS resolution through NRPT. This is a well-known Windows behavior, not a ctrld bug.
- **`RPC_C_AUTHN_DEFAULT`**: `FwpmEngineOpen0` requires `RPC_C_AUTHN_DEFAULT` (0xFFFFFFFF) for the authentication service parameter. Using `RPC_C_AUTHN_NONE` (0) returns `ERROR_NOT_SUPPORTED` on some configurations (e.g., Parallels VMs).
- **FWP_DATA_TYPE enum**: The `FWP_DATA_TYPE` enum starts at `FWP_EMPTY=0`, making `FWP_UINT8=1`, `FWP_UINT16=2`, etc. Some documentation examples incorrectly start at 0.

### macOS (pf)

1. ctrld writes a pf anchor file at `/etc/pf.anchors/com.controld.ctrld`
2. Adds the anchor reference to `/etc/pf.conf` (if not present)
3. Loads the anchor with `pfctl -a com.controld.ctrld -f <file>`
4. Enables pf with `pfctl -e` (if not already enabled)
5. The anchor redirects all outbound DNS (port 53) on non-loopback interfaces to `127.0.0.1:53`
6. On shutdown, the anchor is flushed, the file removed, and references cleaned from `pf.conf`

**ctrld's own traffic**: ctrld's upstream queries use DoH (HTTPS on port 443), not plain DNS on port 53, so the pf redirect does not create a loop for DoH upstreams. **Warning:** If an "os" upstream is configured (which uses plain DNS on port 53 to external servers), the pf redirect will capture ctrld's own outbound queries and create a loop. ctrld will log a warning at startup if this is detected. Use DoH upstreams when DNS intercept mode is active.

## What Changes vs Interface DNS Mode

| Behavior | Interface DNS Mode | DNS Intercept Mode |
|----------|-------------|-------------------|
| Interface DNS settings | Set to `127.0.0.1` | **Not modified** |
| DNS watchdog | Active (polls every 20s) | **Disabled** |
| VPN DNS conflict | Race condition possible | **Eliminated** |
| Profile bypass window | Up to 20 seconds | **Zero** |
| Requires admin/root | Yes | Yes |
| Additional OS requirements | None | WFP (Windows), pf (macOS) |

At startup in DNS intercept mode, ctrld resets an adapter's DNS to DHCP only when its static DNS still names a loopback listener, which is the setting an earlier interface DNS mode run (or a crash in that mode) leaves behind. DNS that a VPN client pushed to its adapter, or static DNS an administrator set on a physical adapter, is left as it is. If an adapter's DNS cannot be read, ctrld resets it, because a leftover listener cannot be ruled out.

The same applies to `ctrld restart` and to upgrades, which stop the service and clean up DNS before starting it again: when the stopped service reported an intercept mode, only a leftover listener is cleared.

## Logging

DNS intercept mode produces detailed logs for troubleshooting:

```
DNS intercept: initializing Windows Filtering Platform (WFP)
DNS intercept: WFP engine opened (handle: 0x1a2b3c)
DNS intercept: WFP sublayer created (weight: 0xFFFF — maximum priority)
DNS intercept: added permit filter "Permit DNS to localhost (IPv4/UDP)" (ID: 12345)
DNS intercept: added block filter "Block outbound DNS (IPv4/UDP)" (ID: 12349)
DNS intercept: WFP filters active — all outbound DNS (port 53) blocked except to localhost
```

On macOS:
```
DNS intercept: initializing macOS packet filter (pf) redirect
DNS intercept: wrote pf anchor file: /etc/pf.anchors/com.controld.ctrld
DNS intercept: loaded pf anchor "com.controld.ctrld"
DNS intercept: pf anchor "com.controld.ctrld" active with 3 rules
DNS intercept: pf redirect active — all outbound DNS (port 53) redirected to 127.0.0.1:53
```

DNS intercept mode on macOS also runs the wake detector. That detector reports a `Host woke` journal event with the source `detector` and the length of the sleep.
Outside DNS intercept mode the netmon delta is the only wake source, and it reports no length of its own.
The events of the journal are listed in [Network-recovery diagnostics](network-recovery-diagnostics.md#journal-events).

## Troubleshooting

### Windows

```powershell
# Check NRPT rules (should show ctrld's catch-all, . → 127.0.0.1; the primary key is the
# local-store GUID rule, and CtrldCatchAll appears only when ctrld also wrote the GP store)
Get-DnsClientNrptRule

# Check NRPT registry directly
Get-ChildItem "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig"

# Force Group Policy refresh (if NRPT not taking effect)
gpupdate /target:computer /force

# Check if WFP filters are active
netsh wfp show filters

# Check ctrld's specific filters (look for "ctrld" in output)
netsh wfp show filters | Select-String "ctrld"

# Test DNS resolution (use Resolve-DnsName, NOT nslookup!)
# nslookup bypasses DNS Client / NRPT — it will NOT reflect NRPT routing
Resolve-DnsName example.com
ping example.com

# If you must use nslookup, specify localhost explicitly:
nslookup example.com 127.0.0.1
```

### macOS

```bash
# Check if pf is enabled
sudo pfctl -si

# Check ctrld's anchor rules
sudo pfctl -a com.controld.ctrld -sr
sudo pfctl -a com.controld.ctrld -sn

# Check pf.conf for anchor reference
cat /etc/pf.conf | grep ctrld

# Test DNS is going through ctrld
dig @127.0.0.1 example.com
```

## Limitations

- **Linux**: Not supported. Linux uses `systemd-resolved` or `/etc/resolv.conf` which don't have the same VPN conflict issues. If needed in the future, `iptables`/`nftables` REDIRECT could be used.

- **Split DNS for VPN internal domains**: In `--intercept-mode dns` mode, VPN search domains are auto-detected from virtual network adapters and forwarded to the VPN's DNS servers automatically. In `--intercept-mode hard` mode, VPN internal domains (e.g., `*.corp.local`) will NOT resolve unless configured as explicit upstream rules in ctrld's configuration.

- **Tailscale Split DNS and App Connectors (macOS)**: The sandboxed Tailscale app keeps Split DNS routes with custom resolvers and App Connector domains inside its own resolver (`100.100.100.100`); they do not appear in `scutil --dns`. When a discovered resolver is Tailscale's, ctrld also reads Tailscale's route list from its LocalAPI (`/localapi/v0/dns-config`, Tailscale v1.98.0 or later) and routes those suffixes to `100.100.100.100`. The list is read on each VPN DNS refresh; after changing Split DNS or App Connectors, reconnect Tailscale to apply them. Names routed this way are resolved by the tailnet and not filtered by Control D, as in standard mode. If the LocalAPI is unavailable, only `scutil --dns` domains are used.
  - **Loop guard**: a route is taken only when quad-100 can reach its resolvers without crossing pf's port-53 redirect. DoH and App Connector (peerAPI) resolvers always qualify. A plain port-53 IPv4 resolver qualifies only in non-exit mode, where the VPN DNS interface passthrough exists (section 9), and only when its traffic leaves on the Tailscale interface: either a Tailscale address (100.64.0.0/10), or another address that the route table sends to the Tailscale interface, such as a cloud VPC resolver behind a subnet router. ctrld looks those up in the route table once per refresh, and again whenever the route table changes or the pf watchdog runs (every 30 seconds), so a subnet route withdrawn while the tunnel stays up (`--accept-routes=false`, or the subnet router stops advertising) moves the domain back to Control D instead of looping. Routes with any other resolver (one reached on the LAN or another interface, IPv6, or any port-53 resolver in exit-node mode) keep going to Control D; routing them to quad-100 would loop back to ctrld. The debug log names the skipped domains.
  - **Endpoint trust**: root-owned credentials are tried first (Standalone `/Library/Tailscale`, then `/var/run/tailscaled.socket`). The App Store extension is used last, and only when the process holding the `sameuserproof` file is named exactly `IPNExtension`, the file sits in a user's `Library/Group Containers/*.tailscale.ipn.macos/`, and the running process passes a Tailscale code-signature check.
  - **Failed reads**: a failed LocalAPI read (for example a 503 while Tailscale starts) keeps the last good route set while quad-100 is still discovered, and retries after 5 s, 15 s and 60 s, then stops until the next network change.

- **macOS mDNSResponder interaction**: On macOS, ctrld uses a workaround ("mDNSResponder hack") that binds to `0.0.0.0:53` instead of `127.0.0.1:53` and refuses queries from non-localhost sources. In dns-intercept mode, pf's `rdr` rewrites the destination IP to `127.0.0.1:53` but preserves the original source IP (e.g., `192.168.2.73`). The mDNSResponder source-IP check is automatically bypassed in dns-intercept mode because the pf/WFP rules already ensure only legitimate intercepted DNS traffic reaches ctrld's listener.

- **Other WFP/pf users**: If other software (VPN, firewall, endpoint security) also uses WFP or pf for DNS interception, there may be priority conflicts. ctrld uses maximum sublayer weight on Windows and a named anchor on macOS to minimize this risk. See "VPN App Coexistence" below for macOS-specific defenses.

## VPN App Coexistence (macOS)

VPN apps (Windscribe, Cisco AnyConnect, F5 BIG-IP, etc.) often manage pf rules themselves, which can interfere with ctrld's DNS intercept. ctrld uses a multi-layered defense strategy:

### 1. Anchor Priority Enforcement

When injecting our anchor reference into the running pf ruleset, ctrld **prepends** both the `rdr-anchor` and `anchor` references before all other anchors. pf evaluates rules top-to-bottom, so our DNS intercept `quick` rules match port 53 traffic before a VPN app's broader rules in their own anchor.

### 2. Interface-Specific Tunnel Rules

VPN apps commonly add rules like `pass out quick on ipsec0 inet all` that match ALL traffic on the VPN interface. If their anchor is evaluated before ours (e.g., after a ruleset reload), these broad rules capture DNS. ctrld counters this by adding explicit DNS intercept rules for each active tunnel interface (ipsec*, utun*, ppp*, tap*, tun*). These interface-specific rules match port 53 only, so they take priority over the VPN app's broader "all" match even within the same anchor evaluation pass.

### 3. Dynamic Tunnel Interface Detection

The network change monitor (`validInterfacesMap()`) only tracks physical hardware ports (en0, bridge0, etc.) — it doesn't see tunnel interfaces (utun*, ipsec*, etc.) created by VPN software. When a VPN connects and creates a new interface (e.g., utun420 for WireGuard), ctrld detects this through a separate tunnel interface change check and rebuilds the pf anchor to include explicit intercept rules for the new interface. This runs on every network change event that is not noise, even if no physical interface changed. A delta that touches AirDrop or virtual adapters alone is noise, and ctrld skips the handler for it, so no tunnel discovery runs.

### 4. pf Watchdog + Network Change Hooks

A background watchdog (30s interval) plus immediate checks on network change events detect when another program replaces the entire pf ruleset (e.g., Windscribe's `pfctl -f /etc/pf.conf`). When detected, ctrld rebuilds its anchor with up-to-date tunnel interface rules and re-injects the anchor reference at the top of the ruleset. A 2-second delayed re-check catches race conditions where the other program clears rules slightly after the network event.

A noise delta starts no immediate check and no delayed re-check. The watchdog keeps its own 30 s cadence, so it still restores a missing anchor during a delta storm.

### 4a. Active Interception Probe (pf Translation State Corruption)

Programs like Parallels Desktop reload `/etc/pf.conf` when creating/destroying virtual network interfaces (bridge100, vmenet0). This can corrupt pf's internal translation engine — rdr rules survive in text form but stop evaluating, causing DNS interception to silently fail while the watchdog reports "intact."

ctrld detects interface appearance/disappearance and spawns an async probe monitor:

1. **Probe mechanism:** A subprocess runs with GID=0 (wheel, not `_ctrld`) and sends a DNS query to the OS resolver. If pf interception is working, the query gets redirected to ctrld (127.0.0.1:53) and is detected in the DNS handler. A confirmed send without local receipt within 1s gives `not_intercepted`.
2. **Backoff schedule:** Probes at 0, 0.5, 1, 2, 4 seconds (~8s window) to win the race against async pf reloads by the hypervisor. Only one monitor runs at a time (atomic singleton).
3. **Auto-heal:** Only after `not_intercepted`, `forceReloadPFMainRuleset()` dumps the running ruleset and pipes it back through `pfctl -f -`, resetting pf's translation engine. VPN-safe because it reassembles from the current running state.
4. **Watchdog integration:** The 30s watchdog also runs the probe when rule text checks pass, as a safety net for unknown corruption causes.

The probe uses IPv4 only. Missing targets and helper failures give `indeterminate`, which does not cause a reload.
See [target selection and diagnostics](network-recovery-diagnostics.md#pf-probes-macos).
A successful probe proves local interception delivery, not remote DNS health.

### 5. Proactive DoH Connection Pool Reset

When the watchdog detects a pf ruleset replacement, it force-rebootstraps all upstream transports via `ForceReBootstrap()`. This is necessary because `pfctl -f` flushes the entire pf state table, which kills existing TCP connections (including ctrld's DoH connections to upstream DNS servers like 76.76.2.22:443).

The force-rebootstrap does two things that the lazy `ReBootstrap()` cannot:
1. **Closes idle connections on the old transport** (`CloseIdleConnections()`), causing in-flight HTTP/2 requests on dead connections to fail immediately instead of waiting for the 5s context deadline
2. **Creates the new transport synchronously**, so it's ready before any DNS queries arrive post-wipe

Without this, Go's `http.Transport` keeps trying dead connections until each request's context deadline expires (~5s), then the lazy rebootstrap creates a new transport for the *next* request. With force-rebootstrap, the blackout is reduced from ~5s to ~100ms (one fresh TLS handshake).

### 6. Blanket Process Exemption (group _ctrld)

ctrld creates a macOS system group (`_ctrld`) and sets its effective GID at startup via `syscall.Setegid()`. The pf anchor includes a blanket rule:

```
pass out quick group _ctrld
```

This exempts **all** outbound traffic from the ctrld process — not just DNS (port 53), but also DoH (TCP 443), DoT (TCP 853), health checks, and any other connections. This is essential because VPN firewalls like Windscribe load `block drop all` rulesets that would otherwise block ctrld's upstream connections even after the pf anchor is restored.

Because ctrld's anchor is prepended before all other anchors, and this rule uses `quick`, it evaluates before any VPN firewall rules. The result: ctrld's traffic is never blocked regardless of what other pf rulesets are loaded.

The per-IP exemptions (OS resolver, VPN DNS) remain as defense-in-depth for the DNS redirect loop prevention — the blanket rule handles everything else.

### 7. Loopback Outbound Pass Rule

When `route-to lo0` redirects a DNS packet to loopback, pf re-evaluates the packet **outbound on lo0**. None of the existing route-to rules match on lo0 (they're all `on ! lo0` or `on utunX`), so without an explicit pass rule, the packet falls through to the main ruleset where VPN firewalls' `block drop all` drops it — before it ever reaches the inbound rdr rule.

```
pass out quick on lo0 inet proto udp from any to ! 127.0.0.1 port 53
pass out quick on lo0 inet proto tcp from any to ! 127.0.0.1 port 53
```

This bridges the route-to → rdr gap: route-to sends outbound on lo0 → this rule passes it → loopback reflects it inbound → rdr rewrites destination to 127.0.0.1:53 → ctrld receives the query. Without this rule, DNS intercept fails whenever a `block drop all` firewall (Windscribe, etc.) is active.

### 8. Response Routing via `reply-to lo0`

After rdr redirects DNS to 127.0.0.1:53, ctrld responds to the original client source IP (e.g., 100.94.163.168 — a VPN tunnel IP). Without intervention, the kernel routes this response through the VPN tunnel interface (utun420) based on its routing table, and the response is lost.

```
pass in quick on lo0 reply-to lo0 inet proto { udp, tcp } from any to 127.0.0.1 port 53
```

`reply-to lo0` tells pf to force response packets for this connection back through lo0, overriding the kernel routing table. The response stays local, rdr reverse NAT rewrites the source from 127.0.0.1 back to the original DNS server IP (e.g., 10.255.255.3), and the client process receives a correctly-addressed response.

### 9. VPN DNS Split Routing and Exit Mode Detection

When a VPN like Tailscale MagicDNS is active, two distinct modes require different pf handling:

#### The Problem: DNS Proxy Loop

VPN DNS handlers like Tailscale's MagicDNS run as macOS Network Extensions. MagicDNS
listens on 100.100.100.100 and forwards queries to internal upstream nameservers
(e.g., 10.0.0.11, 10.0.0.12) via the VPN tunnel interface (utun13).

Without special handling, pf's generic `pass out quick on ! lo0 route-to lo0` rule
intercepts MagicDNS's upstream queries on the tunnel interface, routing them back
to ctrld → which matches VPN DNS split routing → forwards to MagicDNS → loop:

```
┌──────────────────────────────────────────────────────────────────────┐
│  THE LOOP (without passthrough rules)                                │
│                                                                      │
│  1. dig vpn-internal.example.com                                    │
│     → pf intercepts → route-to lo0 → rdr → ctrld (127.0.0.1:53)    │
│                                                                      │
│  2. ctrld: VPN DNS match → forward to 100.100.100.100:53            │
│     → group _ctrld exempts → reaches MagicDNS                       │
│                                                                      │
│  3. MagicDNS: forward to upstream 10.0.0.11:53 via utun13         │
│     → pf generic rule matches (utun13 ≠ lo0, 10.0.0.11 ≠ skip)   │
│     → route-to lo0 → rdr → back to ctrld ← LOOP!                   │
└──────────────────────────────────────────────────────────────────────┘
```

#### The Fix: Interface Passthrough + Exit Mode Detection

**Split DNS mode** (VPN handles only specific domains):

ctrld adds passthrough rules for VPN DNS interfaces that let MagicDNS's upstream
queries flow without interception. A `<vpn_dns>` table contains the VPN DNS server
IPs (e.g., 100.100.100.100) — traffic TO those IPs is NOT passed through (still
intercepted by pf → ctrld enforces profile):

```
table <vpn_dns> { 100.100.100.100 }

# MagicDNS upstream queries (to 10.0.0.11 etc.) — pass through
pass out quick on utun13 inet proto udp from any to ! <vpn_dns> port 53
pass out quick on utun13 inet proto tcp from any to ! <vpn_dns> port 53

# Queries TO MagicDNS (100.100.100.100) — not matched above,
# falls through to generic rule → intercepted → ctrld → profile enforced
```

```
┌──────────────────────────────────────────────────────────────────────┐
│  SPLIT DNS MODE (with passthrough rules)                             │
│                                                                      │
│  Non-VPN domain (popads.net):                                        │
│  dig popads.net → system routes to 100.100.100.100 on utun13        │
│  → passthrough rule: dest IS in <vpn_dns> → NOT matched             │
│  → generic rule: route-to lo0 → rdr → ctrld → profile blocks it ✅  │
│                                                                      │
│  VPN domain (vpn-internal.example.com):                             │
│  dig vpn-internal.example.com → pf intercepts → ctrld                          │
│  → VPN DNS match → forward to 100.100.100.100 (group exempt)        │
│  → MagicDNS → upstream 10.0.0.11 on utun13                        │
│  → passthrough rule: dest NOT in <vpn_dns> → MATCHED → passes ✅    │
│  → 10.0.0.11 returns correct internal answer (10.0.0.113)        │
└──────────────────────────────────────────────────────────────────────┘
```

**Exit mode** (all traffic through VPN):

When Tailscale exit node is enabled, MagicDNS becomes the system's **default**
resolver (not just supplemental). If we added passthrough rules, ALL DNS would
bypass ctrld — losing profile enforcement.

Exit mode is detected using two independent signals (either triggers exit mode):

**1. Default route detection (primary, most reliable):**
Uses `netmon.DefaultRouteInterface()` to check if the system's default route
(0.0.0.0/0) goes through a VPN DNS interface. If `DefaultRouteInterface` matches
a VPN DNS interface name (e.g., utun13), the VPN owns the default route — it's
exit mode. This is the ground truth: the routing table directly reflects whether
all traffic flows through the VPN, regardless of how the VPN presents itself in
scutil.

**2. scutil flag detection (secondary, fallback):**
If the VPN DNS server IP appears in a `scutil --dns` resolver entry that has
**no search domains** and **no Supplemental flag**, it's acting as the system's
default resolver (exit mode). This catches edge cases where the default route
hasn't changed yet but scutil already shows the VPN as the default DNS.

```
# Non-exit mode — default route on en0, 100.100.100.100 is Supplemental:
$ route -n get 0.0.0.0 | grep interface
  interface: en0                        ← physical NIC, not VPN
resolver #1
  search domain[0] : vpn.example.com
  nameserver[0] : 100.100.100.100
  flags    : Supplemental, Request A records

# Exit mode — default route on utun13, 100.100.100.100 is default resolver:
$ route -n get 0.0.0.0 | grep interface
  interface: utun13                     ← VPN interface!
resolver #2
  nameserver[0] : 100.100.100.100      ← MagicDNS is default
  flags    : Request A records          ← no Supplemental!
```

In exit mode, NO passthrough rules are generated. pf intercepts all DNS → ctrld
enforces its profile on everything. VPN search domains still resolve correctly
via ctrld's VPN DNS split routing (forwarded to MagicDNS through the group
exemption).

#### Summary Table

| Scenario | Passthrough | Profile Enforced | VPN Domains |
|----------|-------------|-----------------|-------------|
| No VPN | None | ✅ All traffic | N/A |
| Split DNS (Tailscale non-exit) | ✅ VPN interface | ✅ Non-VPN domains | ✅ Via MagicDNS |
| Exit mode (Tailscale exit node) | ❌ None | ✅ All traffic | ✅ Via ctrld split routing |
| Zscaler Private Access | None | ✅ All traffic except one health-check name | ✅ Via Client Connector |
| Windscribe | None (different flow) | ✅ All traffic | N/A |
| Hard intercept | None | ✅ All traffic | ❌ Not forwarded |

### 10. DNS Routing Changes Flush the DNS Caches

When ctrld changes which server answers a name, an answer handed out before
the change can still be held by a cache in front of ctrld. That cache is
mDNSResponder on macOS, the DNS Client on Windows, and ctrld's own response
cache when `cache_enable` is on. Apps keep that answer, often a negative one,
for its TTL, even though ctrld now answers every lookup that reaches it
correctly. `dig` works and apps don't. Without ctrld, macOS empties its cache
whenever its own DNS settings change, so the same event costs nothing.

Each field report had a different window in which ctrld gave such an answer:

- an Internal Domain resolver still marked down after the VPN came back
  (#708, #739, #786);
- a VPN that publishes its DNS settings a few seconds after its tunnel
  (Tailscale, #787);
- the recovery bypass while the upstreams were unreachable (#487).

Closing each window does not close the next one, so ctrld flushes on the
change itself. On each of these events it purges its response cache and
flushes the OS DNS cache (`killall -HUP mDNSResponder` and
`dscacheutil -flushcache` on macOS, `DnsFlushResolverCache` on Windows), the
same flush that a Network Bound state change runs:

| Event | Reason logged |
|---|---|
| A VPN DNS refresh changes the routes (domain to servers) or the domainless VPN DNS servers. Full and route-only refreshes, Tailscale routes included. | `vpn_dns_routes` |
| A fallback-mode Internal Domain resolver that was down is marked up (an answer, a background re-check, or the reset on a new network or a wake). | `internal_domain_up` |
| An Intercept-mode recovery completes and the recovery bypass ends. | `recovery_completed` |

Journal line: `Flushed DNS caches after a DNS routing change` with `reason`.

A flush makes every app ask once more, so it is kept narrow:

- **Only on a real change.** A refresh that finds the same routes and servers
  does not flush; that is most refreshes (a VPN can refresh every few
  seconds). Servers listed in another order count as the same.
- **At most once every 5 seconds.** The first change flushes at once. Changes
  within the next 5 seconds get one flush at the end of that window, so the
  final routing is always flushed and a flapping VPN costs one flush per 5
  seconds.
- **Not on a reload**, which closes outages without changing routing, and not
  when an ordinary upstream answers again (its recovery completion flushes).

The flush does not stop ctrld from giving a stand-in answer in the window; the
fixes for each window still apply (#708, #739, #778, #786) and keep it short.
It bounds the damage of a window nobody has found yet: the wrong answer lasts
until the change ctrld is waiting for, not for its TTL.

### Nuclear Option (Future)

If anchor ordering + interface rules prove insufficient, an alternative approach is available: inject DNS intercept rules directly into the **main pf ruleset** (not inside an anchor). Main ruleset rules are evaluated before ALL anchors, making them impossible for another app to override without explicitly removing them. This is more invasive and not currently implemented, but documented here as a known escalation path.

## Known VPN Conflicts

### F5 BIG-IP APM

F5 BIG-IP APM VPN is a known source of DNS conflicts with ctrld (a known support scenario). The conflict occurs because F5's VPN client aggressively manages DNS:

**How the conflict manifests:**

1. ctrld sets system DNS to `127.0.0.1` / `::1` for local forwarding
2. F5 VPN connects and **overwrites DNS on all interfaces** by prepending its own servers (e.g., `10.20.30.1`, `10.20.30.2`)
3. F5 enforces split DNS patterns (e.g., `*.corp.example.com`) and activates its DNS Relay Proxy (`F5FltSrv.exe` / `F5FltSrv.sys`)
4. ctrld's watchdog detects the change and restores `127.0.0.1` — F5 overwrites again
5. This loop causes intermittent resolution failures, slow responses, and VPN disconnects

**Why `--intercept-mode dns` solves this:**

- ctrld no longer modifies interface DNS settings — there is nothing for F5 to overwrite
- WFP (Windows) blocks all outbound DNS except to localhost, so F5's prepended DNS servers are unreachable on port 53
- F5's DNS Relay Proxy (`F5FltSrv`) becomes irrelevant since no queries reach it
- In `--intercept-mode dns` mode, F5's split DNS domains (e.g., `*.corp.example.com`) are auto-detected from the VPN adapter and forwarded to F5's DNS servers through ctrld's upstream mechanism

**F5-side mitigations (if `--intercept-mode dns` is not available):**

- In APM Network Access DNS settings, enable **"Allow Local DNS Servers"** (`AllowLocalDNSServersAccess = 1`)
- Disable **"Enforce DNS Name Resolution Order"**
- Switch to IP-based split tunneling instead of DNS-pattern-based to avoid activating F5's relay proxy
- Update F5 to version 17.x+ which includes DNS handling fixes (see F5 KB K80231353)

**Additional considerations:**

- CrowdStrike Falcon and similar endpoint security with network inspection can compound the conflict (three-way DNS stomping)
- F5's relay proxy (`F5FltSrv`) performs similar functions to ctrld — they are in direct conflict when both active
- The seemingly random failure pattern is caused by timing-dependent race conditions between ctrld's watchdog, F5's DNS enforcement, and (optionally) endpoint security inspection

### Zscaler Private Access (macOS)

Zscaler Client Connector will not synthesize addresses for Private Access
applications until it has confirmed that DNS answers reach it on its own DNS
path. It confirms this by resolving one fixed public name,
`dnsechotest.zscaler.com`, and observing the answer.

**How the conflict manifests:**

1. `--intercept-mode dns` is active, so pf redirects port 53 to ctrld
2. Client Connector's query for `dnsechotest.zscaler.com` is redirected into ctrld
3. ctrld answers it from the Control D upstream, so Client Connector never sees the
   answer arrive on its own DNS path
4. Client Connector treats domain validation as failed and keeps Private Access
   disabled — while ordinary Control D DNS stays perfectly healthy, which is why the
   symptom looks like "ZPA is broken" rather than "DNS is broken"

**How ctrld handles it:**

On macOS in `dns` mode, ctrld routes that one exact name the same way a Control D
"bypass" rule does: with an empty upstream list, which resolves through
`upstream.os` — the system resolver set, which under Intercept Mode still includes
Client Connector's own DNS servers. Because the decision is made on the name alone,
it covers every record type.

The answer is **not cached**. Client Connector enables Private Access only after it
observes the echo answer arrive on its own DNS path, so an answer ctrld served from
its cache reads as silence to Client Connector — the query has to reach the OS
resolver on every poll. This matters most on reconnect: an answer cached while ZPA
was disconnected would otherwise outlive `InitializeOsResolver()` and keep Private
Access disabled for the rest of that entry's TTL (or `cache_ttl_override`).

The scope is deliberately narrow — a single fixed public health-check name:

- Private Access **application** domains are not special-cased. Once Client Connector
  has validated its DNS path it answers them itself, so they never need a ctrld
  routing exception; anything it does not claim stays on Control D.
- No interface, resolver range, or pf rule is exempted. There is no ZPA interface
  detection, no CGNAT probing, and no passthrough rule.
- Everything else, including every other `zscaler.com` name, stays intercepted and
  filtered by Control D.
- `--intercept-mode hard` opts out, the same as it opts out of VPN DNS split
  routing: all DNS goes through ctrld and ZPA is not accommodated.
- The route does **not** authorize the query. A `Restricted` listener still answers
  only sources that match its policy, so the built-in route is not a hole in
  source authorization.
- An explicit listener **domain rule** that routes this name to a specific upstream
  outranks the built-in route, and is the supported way to opt out without leaving
  Intercept Mode. Network- and MAC-policy targets do not: they route every name
  from a source and so state nothing about this one.
- A rule that itself selects the OS path — empty targets, which is how a Control D
  profile's bypass list reaches ctrld — keeps its own routing and labels but is still
  treated as the health check, so it gets the no-cache behavior too. A machine
  upgraded while still carrying the bypass-folder workaround therefore gets the full
  fix rather than just the routing half.

Adding `dnsechotest.zscaler.com` to a Control D bypass folder produces the same
routing and remains a valid workaround on releases without this fix. Disabling
Intercept Mode entirely (`ctrld start --intercept-mode off`) also restores ZPA, at
the cost of interface-based DNS handling.

**Status:** the routing decision is confirmed by a customer running the bypass-folder
equivalent. It has not yet been verified against a real ZPA tenant with a compiled
build; see the implementation tracker for the outstanding smoke test.

### Cisco AnyConnect

Cisco AnyConnect exhibits similar DNS override behavior. `--intercept-mode dns` mode prevents the conflict by operating at the packet filter level rather than competing for interface DNS settings.

### Windscribe Desktop App

Windscribe's macOS firewall implementation (`FirewallController_mac`) replaces the entire pf ruleset when connecting/disconnecting via `pfctl -f`, which wipes ctrld's anchor references and flushes the pf state table (killing active DoH connections). ctrld handles this with multiple defenses:

1. **pf watchdog** detects the wipe and restores anchor rules immediately on network change events (or within 30s via periodic check)
2. **DoH transport force-reset** immediately replaces upstream transports when a pf wipe is detected (closing old connections + creating new ones synchronously), reducing the DNS blackout from ~5s to ~100ms
3. **Tunnel interface detection** adds explicit intercept rules for Windscribe's WireGuard interface (e.g., utun420) when it appears
4. **Dual delayed re-checks** (2s + 4s after network event) catch race conditions where VPN apps modify pf rules and DNS settings asynchronously after the initial network change
5. **Deferred pf restore** waits for VPN to finish its pf modifications before restoring ctrld's rules, preventing the reconnect death spiral
6. **Blanket group exemption** (`pass out quick group _ctrld`) ensures all ctrld traffic (including DoH on port 443) passes through VPN firewalls like Windscribe's `block drop all`

## 7. VPN DNS Lifecycle

When VPN software connects or disconnects, ctrld must track DNS state changes to ensure correct routing and avoid stale state.

### Network Change Event Flow (macOS)

```
Network change detected (netmon callback)
    │
    ├─ Immediate actions:
    │   ├─ ensurePFAnchorActive()      — verify/restore pf anchor references
    │   ├─ checkTunnelInterfaceChanges() — detect new/removed VPN interfaces
    │   │   ├─ New tunnel → pfStartStabilization() (wait for VPN to finish pf changes)
    │   │   └─ Removed tunnel → rebuild anchor immediately (with VPN DNS exemptions)
    │   └─ vpnDNS.Refresh()            — re-discover VPN DNS from scutil --dns
    │
    ├─ Delayed re-check at 2s:
    │   ├─ ensurePFAnchorActive()      — catch async pf wipes
    │   ├─ checkTunnelInterfaceChanges()
    │   ├─ InitializeOsResolver()      — clear stale DNS from scutil
    │   └─ vpnDNS.Refresh()            — clear stale VPN DNS routes
    │
    └─ Delayed re-check at 4s:
        └─ (same as 2s — catches slower VPN teardowns)
```

A noise delta skips this whole chain. ctrld runs no pf read, no tunnel discovery, no OS resolver read, and no VPN DNS refresh for it. The noise class holds the AirDrop interfaces (`awdl*`, `llw*`) and the virtual adapters. The pf watchdog keeps its own 30 s cadence, so it still tests the rules during a delta storm.

### VPN Connect Sequence

1. VPN creates tunnel interface (e.g., utun420)
2. Network change fires → `checkTunnelInterfaceChanges()` detects new tunnel
3. **Stabilization mode** activates — suppresses pf restores while VPN modifies rules
4. Stabilization loop polls `pfctl -sr` hash every 1.5s
5. When hash stable for 6s → VPN finished → restore ctrld's pf anchor
6. `vpnDNS.Refresh()` discovers VPN's search domains and DNS servers from `scutil --dns`
7. Anchor rebuild includes VPN DNS exemptions (so ctrld can reach VPN DNS on port 53)

### VPN Disconnect Sequence

1. VPN removes tunnel interface
2. Network change fires → `checkTunnelInterfaceChanges()` detects removal
3. Anchor rebuilt immediately (no stabilization needed for removals)
4. VPN app may asynchronously wipe pf rules (`pfctl -f /etc/pf.conf`)
5. VPN app may asynchronously clean up DNS settings from `scutil --dns`
6. **2s delayed re-check**: restores pf anchor if wiped, refreshes OS resolver
7. **4s delayed re-check**: catches slower VPN teardowns
8. `vpnDNS.Refresh()` returns empty → `onServersChanged(nil)` clears stale exemptions
9. `InitializeOsResolver()` re-reads `scutil --dns` → clears stale LAN nameservers

### Key Design Decisions

- **`buildPFAnchorRules()` receives VPN DNS servers**: All call sites (tunnel rebuild, watchdog restore, stabilization exit) pass `vpnDNS.CurrentServers()` so exemptions are preserved for still-active VPNs.
- **`onServersChanged` called even when server list is empty**: Ensures stale pf exemptions from a previous VPN session are cleaned up on disconnect.
- **OS resolver refresh in delayed re-checks**: VPN apps often finish DNS cleanup 1-3s after the network change event. The delayed `InitializeOsResolver()` call ensures stale LAN nameservers (e.g., a VPN's DNS IP (e.g., 10.255.255.3)) don't cause 2s query timeouts.
- **Ordering: tunnel checks → VPN DNS refresh → delayed re-checks**: Ensures anchor rebuilds from tunnel changes include current VPN DNS exemptions.

## Related

- F5 BIG-IP APM VPN DNS conflict (a known support scenario)
