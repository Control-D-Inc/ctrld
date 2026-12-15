# Configuration File
The config file allows for advanced configuration of the `ctrld` utility to cover a vast array of use cases. 
1. Source IP based DNS routing policies
2. Destination IP based DNS routing policies 
3. Split horizon DNS

- [Config Location](#config-location)
- [Example Config](#example-config)
  - [Service](#service) - general configurations 
  - [Upstreams](#upstream) - where to send DNS queries
  - [Networks](#network) - where did the DNS queries come from
  - [Listeners](#listener) - what receives DNS queries and defines policies
      - [Policies](#policy) - what receives DNS queries and defines policies


## Config Location
`ctrld` uses [TOML][toml_link] format for its configuration file. Default configuration file is `ctrld.toml` found in following order:

 - `/etc/controld` on *nix.
 - User's home directory on Windows.
 - Same directory with `ctrld` binary on these routers:
   - `ddwrt`
   - `merlin`
   - `freshtomato`
 - Current directory.

The user can choose to override default value using command line `--config` or `-c`:

```shell
ctrld run --config /path/to/myconfig.toml
```

If no configuration files found, a default `ctrld.toml` file will be created in the current directory.

The mobile library (iOS and Android) looks for the configuration file in `HomeDir`, the folder that the app gives at start. If it finds no file, it creates the default `ctrld.toml` in `HomeDir`.

In pre v1.1.0, `config.toml` file was used, so for compatibility, `ctrld` will still read `config.toml`
if it's existed.

# Example Config

```toml
[service]
    log_level = "info"
    log_path = ""
    cache_enable = true
    cache_size = 4096
    cache_ttl_override = 60
    cache_serve_stale = true

[network.0]
    cidrs = ["0.0.0.0/0"]
    name = "Everyone"

[network.1]
    cidrs = ["10.10.10.0/24"]
    name = "Admins"

[upstream.0]
    bootstrap_ip = "76.76.2.11"
    endpoint = "https://freedns.controld.com/p1"
    name = "Control D - Anti-Malware"
    timeout = 5000
    type = "doh"
    ip_stack = "both"

[upstream.1]
    bootstrap_ip = "76.76.2.11"
    endpoint = "p2.freedns.controld.com"
    name = "Control D - No Ads"
    timeout = 5000
    type = "doq"
    ip_stack = "split"

[upstream.2]
    bootstrap_ip = "76.76.2.22"
    endpoint = "private.dns.controld.com"
    name = "Control D - Private"
    timeout = 5000
    type = "dot"
    ip_stack = "v4"

[listener.0]
    ip = "127.0.0.1"
    port = 53

[listener.0.policy]
    name = "My Policy"
    networks = [
        {"network.0" = ["upstream.1"]},
    ]
    rules = [
        {"*.local" = ["upstream.1"]},
        {"test.com" = ["upstream.2", "upstream.1"]},
    ]

[listener.1]
    ip = "127.0.0.69"
    port = 53
    restricted = true
```

See below for details on each configuration block.

## Service
The `[service]` section controls general behaviors. 

```toml
[service]
    log_level = "debug"
    log_path = "log.txt"
```

### allow_unprivileged_log_send

macOS only. Default: `false`. The configuration that ctrld generates from the
Control D API never enables it. An administrator opts in through the device's
custom ctrld configuration in the Control D dashboard, which ctrld writes to its
root-owned configuration file:

```toml
[service]
    allow_unprivileged_log_send = true
```

Restart the service as administrator after enabling, on a new or an existing
install. At startup ctrld rewrites the configuration file whenever the API answer
differs from it, so a custom config added, changed or removed after installation
reaches the file. Standard users can then run
`ctrld log send` without `sudo`. **Every local-user process can trigger a
machine-wide diagnostic upload to Control D**, not just the interactive user.
This grants upload permission, not permission to read logs or administer ctrld.
`--full`, `log view`, `log tail`, and other privileged commands remain restricted.
Other platforms retain their existing behavior.

This requires Control D mode (`--cd`) with a custom configuration, and file-backed logs.
The config, log files, rotated logs, and every parent directory must be root-owned,
not group/world writable, and free of extended ACLs. Symlinks and hard-linked log
files are refused; only the standard macOS `/var`, `/etc`, and `/tmp` aliases are
canonicalized. A user-owned home directory is not a safe service log location.
Do not loosen log permissions or the administrative control socket to enable this
feature. The service does not repair unsafe directories automatically.

The setting and source paths are captured at startup. Reload does not activate a
previously disabled socket or change its sources. Removing the setting or setting
it to `false` in the protected config causes the next upload to be refused even
before restart; an upload already in progress may finish. Restart after disabling
to remove the socket. Service stop cancels and joins active delegated requests.

See [Standard-user uploads on macOS](runtime-internal-logging.md#standard-user-uploads-on-macos)
for bounds, refusal messages, and the native QA release gate.

### log_level
Logging level you wish to enable.

When `log_level` is not set, the `--log-level` flag of `ctrld run` and `ctrld start` sets it. A `log_level` in the config, including the custom config of a Control D Endpoint, wins over the flag. `-v` and `-vv` win over both. With `--log` and neither `log_level` nor `--log-level`, the level is `debug`.

`QUERY` and `REPLY` lines are logged at `info`, so `notice` or a higher level keeps DNS query names out of the log file.

 - Type: string
 - Required: no
 - Valid values: `debug`, `info`, `warn`, `notice`, `error`, `fatal`, `panic`
 - Default: `notice`


### log_path
Relative or absolute path of the log file. 

Point `log_path` at a file that no other program rotates. ctrld renames `<log_path>.1` to `<log_path>.N` and uploads these files. A lower `log_max_backups` leaves the older numbered `log_path` files in place, but ctrld removes the extra numbered files of its internal logs.

ctrld removes the secrets, the URL paths, and the resolver IDs from each line of this file, as [Redaction](runtime-internal-logging.md#redaction) describes.

- Type: string
- Required: no
- Default: ""

### log_max_size_mb
Maximum size of the debug log file in MB. When the file reaches this size, ctrld rotates it. This limit also applies to the `log_path` file.

- Type: integer
- Required: no
- Valid values: 1 to 1024
- Default: 10 on desktop platforms, 5 on routers

### log_max_backups
Number of rotated debug log files that ctrld keeps. If the value is 0, ctrld keeps no rotated file. This number also applies to the `log_path` file.

- Type: integer
- Required: no
- Valid values: 0 to 64
- Default: 4 on desktop platforms, 1 on routers

### cache_enable
When `cache_enable = true`, all resolved DNS query responses will be cached for duration of the upstream record TTLs.
A response is cached for the smallest TTL among its records (for example, the address record TTL rather than a longer CNAME TTL).
For a negative response, the SOA `MINIMUM` field also limits this lifetime (RFC 2308). Records served from the cache never have a TTL
longer than the upstream gave them.

In DNS intercept mode, an answer from a VPN DNS server takes the same lifetime, except that a negative response is cached
for at most 60 seconds when `cache_negative_ttl` and `cache_ttl_override` are not set. The cache is not cleared when a VPN connects
or disconnects, so a short limit keeps an `NXDOMAIN` seen while the VPN comes up from lasting for the SOA TTL (often an hour).

- Type: boolean
- Required: no
- Default: false

### cache_size
The number of cached records, must be a positive integer. Tweaking this value with care depends on your available RAM. 
A minimum value `4096` should be enough for most use cases.

An invalid `cache_size` value will disable the cache, regardless of `cache_enable` value.

- Type: int
- Required: no
- Default: 4096

### cache_ttl_override
When `cache_ttl_override` is set to a positive value (in seconds), TTLs are overridden to this value and cached for this long.

- Type: int
- Required: no
- Default: 0

### cache_negative_ttl
When `cache_negative_ttl` is set to a positive value (in seconds), negative answers are cached for this long, in place
of `cache_ttl_override` and of the TTL in the answer. A negative answer is an `NXDOMAIN`, or a `NOERROR` with no record
of the asked type (`NODATA`), including one with only a CNAME chain. `SERVFAIL` answers also take this value, unless `cache_servfail_ttl` is set.

Use it with `cache_ttl_override` to keep positive answers for a long time while a name that did not resolve is asked
again soon. For example, a record created a moment after the first lookup, or an `NXDOMAIN` from a local resolver
during a domain controller failover.

When it is not set, a negative answer is cached the same as any other answer: for `cache_ttl_override` if that is set,
else for the TTL in the answer.

- Type: int
- Required: no
- Default: 0

### cache_servfail_ttl
When `cache_servfail_ttl` is set to a positive value (in seconds), `SERVFAIL` answers are cached for this long, in place
of `cache_negative_ttl` and `cache_ttl_override`. RFC 2308 section 7.1 does not allow a `SERVFAIL` to be cached for
more than 5 minutes. ctrld does not cap the value.

When neither `cache_servfail_ttl` nor `cache_negative_ttl` is set, a `SERVFAIL` is cached for `cache_ttl_override`
if that is set. Without it, a `SERVFAIL` carries no TTL and is not served from the cache.

- Type: int
- Required: no
- Default: 0

`cache_serve_stale` is not changed by these values: when every upstream fails, an expired negative answer is served
the same as an expired positive answer.

These options replace `cache_ttl_override` for matching answers. They do not clamp the remaining TTL.

### cache_ttl_min
When `cache_ttl_min` is set to a positive value (in seconds), a positive answer whose TTL is lower is cached for
`cache_ttl_min` seconds, and its records are served with that TTL. A longer TTL is not changed.

The minimum applies only to a NOERROR answer with a record of the type that was asked for. NXDOMAIN, NODATA and SERVFAIL
answers keep their own TTL, so a short negative answer is not kept for longer. NODATA includes a NOERROR answer with an
empty answer section, and a CNAME chain to a name that has no record of the asked type.

The minimum also applies to a blocked or redirected name when the resolver answers it with an address record (for
example `0.0.0.0` or a block page IP) rather than `NXDOMAIN`. With `cache_ttl_min = 3600`, a name unblocked in the
dashboard can stay blocked on the endpoint for up to an hour. `cache_ttl_override` behaves the same way.

- Type: int
- Required: no
- Default: 0

### cache_ttl_max
When `cache_ttl_max` is set to a positive value (in seconds), an answer whose TTL is higher is cached for
`cache_ttl_max` seconds, and its records are served with that TTL. A shorter TTL is not changed. The maximum applies
to positive and negative answers.

When both bounds are set and `cache_ttl_min` is higher than `cache_ttl_max`, `cache_ttl_max` wins.

```toml
[service]
    cache_enable = true
    # Keep answers for at least 5 minutes, and at most 1 day.
    cache_ttl_min = 300
    cache_ttl_max = 86400
```

- Type: int
- Required: no
- Default: 0

`cache_ttl_min` and `cache_ttl_max` apply only to an answer whose lifetime comes from its own TTL. When
`cache_ttl_override`, `cache_negative_ttl` or `cache_servfail_ttl` sets the lifetime of an answer, both bounds are
ignored for it. In DNS intercept mode they also apply to answers from a VPN DNS server, after the 60 second limit on
negative answers described under `cache_enable`.

### cache_serve_stale
When `cache_serve_stale = true`, in cases of upstream failures (upstreams not reachable), `ctrld` will keep serving
stale cached records (regardless of their TTLs) until upstream comes online.

- Type: boolean
- Required: no
- Default: false

### cache_flush_domains
When `ctrld` receives query with domain name in `cache_flush_domains`, the local cache will be discarded
before serving the query.

- Type: array of strings
- Required: no

### max_concurrent_requests
The number of concurrent requests that will be handled, must be a non-negative integer. 

- Type: number
- Required: no
- Default: 256

### discover_mdns
Perform LAN client discovery using mDNS. This will spawn a listener on port 5353. 

- Type: boolean
- Required: no
- Default: true

This config is ignored, and always set to `false` on Windows Desktop and Macos.

### discover_arp
Perform LAN client discovery using ARP.  

- Type: boolean
- Required: no
- Default: true

This config is ignored, and always set to `false` on Windows Desktop and Macos.

### discover_dhcp
Perform LAN client discovery using DHCP leases files. Common file locations are auto-discovered.  

- Type: boolean
- Required: no
- Default: true

This config is ignored, and always set to `false` on Windows Desktop and Macos.

### discover_ptr
Perform LAN client discovery using PTR queries.  

- Type: boolean
- Required: no
- Default: true

This config is ignored, and always set to `false` on Windows Desktop and Macos.

### discover_hosts
Perform LAN client discovery using hosts file.

- Type: boolean
- Required: no
- Default: true

This config is ignored, and always set to `false` on Windows Desktop and Macos.

### discover_refresh_interval
Time in seconds between each discovery refresh loop to update new client information data. 
The default value is 120 seconds, lower this value to make the discovery process run more aggressively.

- Type: integer
- Required: no
- Default: 120

### dhcp_lease_file_path
Relative or absolute path to a custom DHCP leases file location. 

The file does not need to exist when ctrld starts. If DHCP discovery is on, ctrld logs a warning and reads the file once the DHCP server creates it. A path that is a directory, or that ctrld cannot access, is rejected.

- Type: string
- Required: no
- Default: ""

### dhcp_lease_file_format
DHCP leases file format. 

- Type: string
- Required: no
- Valid values: `dnsmasq`, `isc-dhcp`, `kea-dhcp4`
- Default: ""

### client_id_preference
Decide how the client ID is generated. By default client ID will use both MAC address and Hostname i.e. `hash(mac + host)`. To override this behavior, select one of the 2 allowed values to scope client ID to just MAC address OR Hostname.  

- Type: string
- Required: no
- Valid values: `mac`, `host`
- Default: ""

### metrics_query_stats
If set to `true`, collect and export the query counters, and show them in `clients list` command.

- Type: boolean
- Required: no
- Default: false

### metrics_listener
Specifying the `ip` and `port` of the Prometheus metrics server. The Prometheus metrics will be available on: `http://ip:port/metrics`. You can also append `/metrics/json` to get the same data in json format. 

- Type: string
- Required: no
- Default: ""

### intercept_mode
How ctrld captures the host's DNS traffic. `dns` intercepts it in the OS packet filter (WFP on Windows, pf on macOS) and
forwards VPN internal domains to the VPN's DNS server; `hard` intercepts it with no VPN split routing; `off` uses interface
DNS mode, setting ctrld's listener as the DNS server of the network interfaces.

The `--intercept-mode` flag takes precedence over this value. When neither is set, the default applies: `dns` on macOS and
Windows desktop editions, interface DNS mode elsewhere, Windows Server included. An installed service that predates the
default keeps interface DNS mode. `ctrld start --intercept-mode off` writes `off` here, because an unset value means the
default. See [Intercept Mode Default](intercept-mode-default.md).

- Type: string
- Required: no
- Valid values: `off`, `dns`, `hard`
- Default: `dns` for new installations on macOS and Windows desktop editions; interface DNS mode elsewhere, Windows Server included, and for services installed before this default

### dns_watchdog_enabled
Watches all physical interfaces for DNS changes and reverts them to ctrld's settings.The DNS watchdog process only runs on Windows and MacOS.

- Type: boolean
- Required: no
- Default: true

### dns_watchdog_interval
Time duration between each DNS watchdog iteration.

A duration string is a possibly signed sequence of decimal numbers, each with optional fraction and a unit suffix,
such as "300ms", "-1.5h" or "2h45m". Valid time units are "ns", "us" (or "µs"), "ms", "s", "m", "h".

If the time duration is non-positive, default value will be used.

- Type: time duration string
- Required: no
- Default: 20s

### refetch_time
Time in seconds between each iteration that reloads custom config from the API.

The value must be a positive number, any invalid value will be ignored and default value will be used.
- Type: number
- Required: no
- Default: 3600

### leak_on_upstream_failure
If a remote upstream fails to resolve a query or is unreachable, `ctrld` will forward the queries to the default DNS resolver on the network. If failures persist, `ctrld` will remove itself from all networking interfaces until connectivity is restored. 

- Type: boolean
- Required: no
- Default: true on Windows, MacOS and non-router Linux.

### nrpt_recovery_max_attempts
Windows DNS intercept mode uses NRPT health probes and recovery when Windows stops routing queries to the local `ctrld` listener. This limits how many consecutive recovery flows can run before `ctrld` enters a cooldown and stops making policy/Dnscache changes.

Set to `0` to disable this circuit breaker and keep retrying indefinitely.

- Type: integer
- Required: no
- Default: 0 (unlimited, current behavior)

### nrpt_recovery_cooldown
Cooldown duration after `nrpt_recovery_max_attempts` consecutive Windows NRPT recovery flows. During cooldown, `ctrld` logs the suppressed recovery and avoids additional `RefreshPolicyEx`, Dnscache `paramchange`, and DNS cache flush calls.

- Type: time duration string
- Required: no
- Default: 30m

## Upstream
The `[upstream]` section specifies the DNS upstream servers that `ctrld` will forward DNS requests to.

```toml
[upstream.0]
  bootstrap_ip = ""
  endpoint = "https://freedns.controld.com/p1"
  name = "Control D - DOH"
  timeout = 5000
  type = "doh"
  ip_stack = "split"
  
[upstream.1]
  bootstrap_ip = ""
  endpoint = "https://freedns.controld.com/p1"
  name = "Control D - DOH3"
  timeout = 5000
  type = "doh3"
  ip_stack = "both"
  
[upstream.2]
  bootstrap_ip = ""
  endpoint = "p1.freedns.controld.com"
  name = "Controld D - DOT"
  timeout = 5000
  type = "dot"
  ip_stack = "v4"
  
[upstream.3]
  bootstrap_ip = ""
  endpoint = "p1.freedns.controld.com"
  name = "Controld D - DOT"
  timeout = 5000
  type = "doq"
  ip_stack = "v6"
  
[upstream.4]
  bootstrap_ip = ""
  endpoint = "76.76.2.2"
  name = "Control D - Ad Blocking"
  timeout = 5000
  type = "legacy"
  ip_stack = "both"
```

### bootstrap_ip
IP address of upstream DNS server when hostname or URL is used. This exists to prevent the bootstrapping cycle problem.
For example, if the `Endpoint` is set to `https://freedns.controld.com/p1`, `ctrld` needs to know the ip address of `freedns.controld.com` to be able to do communication. To do that, `ctrld` may need to use OS resolver, which may or may not be set.

If `bootstrap_ip` is empty, `ctrld` will resolve this itself using its own bootstrap DNS, normal users should not care about `bootstrap_ip` and just leave it empty.

 - type: ip address string
 - required: no
 - Default: ""

### endpoint
IP address, hostname or URL of upstream DNS. Used together with `Type` of the endpoint.

 - Type: string
 - Required: yes

 Default ports are implied for each protocol, but can be overriden. ie. `p1.freedns.controld.com:1024`

### name
Human-readable name of the upstream.

- Type: string
- Required: no
- Default: ""

### timeout
Timeout in milliseconds before request failsover to the next upstream (if defined). 

When a query to a DoH, DoH3, DoQ or DoT upstream reaches this timeout, ctrld opens new connections to the upstream for the next queries. The other queries already sent on the old connections are not cancelled: each still gets its answer, or fails at its own timeout. The old connections are closed after one more `timeout` (5 seconds when `timeout` is `0`). A network change or sleep still closes the old connections at once.

Value `0` means no timeout.

 - Type: number
 - Required: no
 - Default: 0

### type
The protocol that `ctrld` will use to send DNS requests to upstream.

 - Type: string
 - Required: yes
 - Valid values: `doh`, `doh3`, `dot`, `doq`, `legacy`

### ip_stack
Specifying what kind of ip stack that `ctrld` will use to connect to upstream.

 - Type: string
 - Required: no
 - Valid values:
   - `both`: using either ipv4 or ipv6.
   - `v4`:   only dial upstream via IPv4, never dial IPv6.
   - `v6`:   only dial upstream via IPv6, never dial IPv4.
   - `split`:
     - If `A` record is requested -> dial via ipv4.
     - If `AAAA` or any other record is requested -> dial ipv6 (if available, otherwise ipv4)

If `ip_stack` is empty, or undefined:

 - Default value is `both` for non-Control D resolvers.
 - Default value is `split` for Control D resolvers.

### send_client_info
Specifying whether to include client info when sending query to upstream. **This will only work with `doh` or `doh3` type upstreams.** 

- Type: boolean
- Required: no
- Default:
  - `true` for ControlD upstreams.
  - `false` for other upstreams.

### discoverable
Specifying whether the upstream can be used for PTR discovery.

- Type: boolean
- Required: no
- Default:
    - `true` for loopback/RFC1918/CGNAT IP address.
    - `false` for public IP address.

### os_fallback
Specifies whether a query this upstream failed may be retried through the OS resolver.

When every upstream a query is sent to fails, `ctrld` normally retries the query through the OS resolver as a catch-all
(see [leak_on_upstream_failure](#leak_on_upstream_failure)). The OS resolver can use a public nameserver, and `76.76.2.0`
when the network gives none. So a private name meant for a private upstream, such as a Tailscale MagicDNS name or a home
lab or corporate suffix, can be sent to a public resolver, and the client can get, and cache, a public `NXDOMAIN`.

Set `os_fallback = false` on such an upstream. A query sent only to upstreams with `os_fallback = false` then gets
`SERVFAIL` when they all fail, and is not sent to the OS resolver:

- The query does not take the OS-resolver catch-all.
- In Intercept mode, the query is not sent to the OS resolver while recovery is active. It goes to its upstreams.
- The failure does not start the recovery flow of [leak_on_upstream_failure](#leak_on_upstream_failure). The recovery
  flow exists for the loss of general DNS, not for one unavailable private upstream.

A query sent to a mix of upstreams, some with `os_fallback = false` and some without, keeps the usual behaviour: the
OS-resolver catch-all and the recovery flow apply as before.

The upstream with the same number as a listener is that listener's default upstream: it serves every query that matches
no policy rule. Set `os_fallback = false` on it only if you want every such query to get `SERVFAIL` when it fails, instead
of an answer from the OS resolver, and with no recovery flow.

`ctrld` does not cache this `SERVFAIL`, so the next query asks the upstreams again. A `SERVFAIL` that an upstream
answers itself is an answer, not a failure: it is cached as set by [cache_servfail_ttl](#cache_servfail_ttl).

Configurations that Control D generates never set this option.

```toml
[upstream.3]
  type = "legacy"
  endpoint = "100.100.100.100:53"
  os_fallback = false
```

- Type: boolean
- Required: no
- Default: true

## Network
The `[network]` section defines networks from which DNS queries can originate from. These are used in policies. You can define multiple networks, and each one can have multiple cidrs.

```toml
[network.0]
  cidrs = ["0.0.0.0/0"]
  name = "Any Network"
  
[network.1]
  cidrs = ["192.168.1.0/24"]
  name = "Home Wifi "
```

### name
Name of the network.

 - Type: string
 - Required: no
 - Default: ""

### cidrs
Specifies the network addresses that the `listener` will accept requests from. You will see more details in the listener policy section.

 - Type: array of network CIDR string
 - Required: no
 - Default: []


## listener
The `[listener]` section specifies the ip and port of the local DNS server. You can have multiple listeners, and attached policies.

A reload does not start, stop, or move a listener. If the new configuration adds a listener, removes a listener, or changes the address of a listener, `ctrld reload` restarts the service. A reload from the Control D API or from the `SIGUSR1` signal refuses a configuration that removes a running listener. ctrld then keeps the running configuration and logs the listener that is missing.

On iOS and Android in Control D mode, ctrld serves only the first listener of the configuration, which is the listener with the lowest number, at a fixed address. A reload there keeps that address and serves the first listener of the new configuration, with its settings and its default upstream. For example, if the new configuration has only `listener.1`, the running DNS server serves `listener.1`, and requests that match no policy rule go to `upstream.1`. So a reload on mobile gives the same listener as a restart, and it does not refuse a configuration for a missing listener.

```toml
[listener.0]
  ip = "127.0.0.1"
  port = 53
  
[listener.1]
  ip = "10.10.10.1"
  port = 53
  restricted = true
```

Each listener key is a number: `0`, `1`, `2`, and so on. A key has no sign and no leading zero. The number also selects the default upstream of the listener. For example, `listener.1` sends a request that matches no policy rule to `upstream.1`.

ctrld rejects a configuration that has any other listener key, such as `[listener.main]`, `[listener.01]`, or `[listener.-1]`. A valid key such as `[listener.0]` next to the bad key does not change this. Earlier versions of ctrld started with some of these configurations. Now a bad key has these results:

- On desktop and routers, ctrld does not start. It exits with code 59 (`UNCLASSIFIED`). The log and `provision_result.json` in the home directory of ctrld name the bad key. See [Provisioning failure codes](provisioning-failure-codes.md).
- A reload of the configuration file does not apply it. ctrld keeps the running configuration, and the log names the bad key.
- A custom configuration from the Control D API with a bad key does not apply. At start, and at a reload from `ctrld reload` or the `SIGUSR1` signal, ctrld uses the configuration that it generates for the resolver. The periodic check of the API keeps the running configuration.

To fix the configuration file:

1. Change each listener key that is not a number to a number that no other listener uses. For example, change `[listener.main]` to `[listener.1]`.
2. Change the tables of that listener too. For example, change `[listener.main.policy]` to `[listener.1.policy]`.
3. Make sure that an upstream with the same number exists, for example `[upstream.1]`. A policy rule can also send the requests of the listener to other upstreams.
4. Start ctrld again, for example with `ctrld start`.

### ip
IP address that serves the incoming requests. If `ip` is empty, ctrld will listen on all available addresses.

- Type: ip address string
- Required: no
- Default: "0.0.0.0" or RFC1918 addess or "127.0.0.1" (depending on platform)

### port
Port number that the listener will listen on for incoming requests. If `port` is `0`, a random available port will be chosen.

- Type: number
- Required: no
- Default: 0 or 53 or 5354 (depending on platform)

### restricted
If set to `true`, makes the listener `REFUSED` DNS queries from all source IP addresses that are not explicitly defined in the policy using a `network`. 

- Type: bool
- Required: no
- Default: false

### allow_wan_clients
The listener will refuse DNS queries from WAN IPs using `REFUSED` RCODE by default. Set to `true` to disable this behavior, but this is not recommended. 

- Type: bool
- Required: no
- Default: false

### policy
Allows `ctrld` to set policy rules to determine which upstreams the requests will be forwarded to.
If no `policy` is defined or the requests do not match any policy rules, it will be forwarded to corresponding upstream of the listener. For example, the request to `listener.0` will be forwarded to `upstream.0`.

The policy `rule` syntax is a simple `toml` inline table with exactly one key/value pair per rule. `key` is either:

 - Network.
 - Domain.
 - Mac Address.

Value is the list of the upstreams.

For example:

```toml
[listener.0.policy]
name = "My Policy"

networks = [
    {"network.0" = ["upstream.1"]},
]

rules = [
    {"*.local" = ["upstream.1"]},
    {"test.com" = ["upstream.2", "upstream.1"]},
]

macs = [
    {"14:54:4a:8e:08:2d" = ["upstream.3"]},
]
```

Above policy will:

- Forward requests on `listener.0` for `.local` suffixed domains to `upstream.1`.
- Forward requests on `listener.0` for `test.com` to `upstream.2`. If timeout is reached, retry on `upstream.1`.
- Forward requests on `listener.0` from client with Mac `14:54:4a:8e:08:2d` to `upstream.3`.
- Forward requests on `listener.0` from `network.0` to `upstream.1`.
- All other requests on `listener.0` that do not match above conditions will be forwarded to `upstream.0`.

An empty upstream would not route the request to any defined upstreams, and use the OS default resolver.

```toml
[listener.0.policy]
name = "OS Resolver"

rules = [
    {"*.local" = []},
]
```

If there is no explicitly defined rules, LAN queries will be handled solely by the OS resolver.

These following domains are considered LAN queries:

- Queries does not have dot `.` in domain name, like `machine1`, `example`, ... (1)
- Queries have domain ends with: `.domain`, `.lan`, `.local`, `.home.arpa` (RFC 8375). (2)
- All `SRV` queries of LAN hostname (1) + (2).
- `PTR` queries with private IPs.

A LAN hostname query that ctrld can't answer from its client table goes to the OS resolver only.

A private `PTR` query that the client table can't answer goes to the private resolver, or to the configured upstreams with a private IP, then to the first upstream of the policy. A negative answer from that upstream is served as is: the other upstreams are not asked, so the private IP is not sent to more resolvers. An upstream that does not answer is skipped as usual.

---

Note that the order of matching preference:

```
rules => macs => networks
```

And within each policy, the rules are processed from top to bottom.

---

#### name
`name` is the name for the policy.

- Type: string
- Required: no
- Default: ""

### networks:
`networks` is the list of network rules of the policy.

- Type: array of networks
- Required: no
- Default: []

### rules:
`rules` is the list of domain rules within the policy. Domain can be either FQDN or wildcard domain.

- Type: array of rule
- Required: no
- Default: []

---

Note that the domain comparisons are done in case in-sensitive manner following [RFC 1034](https://datatracker.ietf.org/doc/html/rfc1034#section-3.1)

---

### macs:
`macs` is the list of mac rules within the policy. Mac address value is case-insensitive.

- Type: array of macs
- Required: no
- Default: []

### failover_rcodes
For non success response, `failover_rcodes` allows the request to be forwarded to next upstream, if the response `RCODE` matches any value defined in `failover_rcodes`.

- Type: array of strings
- Required: no
- Default: []
- 
For example:

```toml
[listener.0.policy]
name = "My Policy"
failover_rcodes = ["NXDOMAIN", "SERVFAIL"]
networks = [
	{"network.0" = ["upstream.0", "upstream.1"]},
]
```

If `upstream.0` returns a NXDOMAIN response, the request will be forwarded to `upstream.1` instead of returning immediately to the client.

If every upstream answers with an `RCODE` in `failover_rcodes`, the client gets the last upstream's answer.

Control D can answer a blocked query with `REFUSED` (for example, an `HTTPS` query for a blocked name). With `REFUSED` in `failover_rcodes`, such a block is forwarded to the next upstream, and an upstream that does not apply the same profile can answer it instead.

See all available DNS Rcodes value [here][rcode_link].

[toml_link]: https://toml.io/en
[rcode_link]: https://www.iana.org/assignments/dns-parameters/dns-parameters.xhtml#dns-parameters-6
