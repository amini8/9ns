# 9NS Feature Reference

9NS is a Windows system DNS client, proxy, and routing engine. It listens for system DNS traffic on local port 53 and routes requests through configured upstreams, pools, rules, and optional security integrations. This page describes the application’s main capabilities; see [README.md](README.md) for the project overview and [install.md](install.md) for installation, repair, and removal instructions.

## DNS protocols and resolver stamps

9NS supports these upstream protocols:

- **Plain DNS:** Traditional UDP and TCP on port 53, with fallback and timeout controls.
- **DNS over HTTPS (DoH):** Encrypted DNS over HTTP/2. Configurable bootstrap IPs can avoid a DNS bootstrap dependency when reaching a resolver by hostname.
- **DNS over TLS (DoT):** TLS on TCP port 853, with Server Name Indication (SNI) and Windows Root Certificate Store verification.
- **DNSCrypt v2:** Authenticated, encrypted DNS using DNSCrypt v2.
- **Anonymized DNSCrypt:** Two-hop DNSCrypt routing through relays. DNS stamps use protocol identifier `0x81`.
- **Oblivious DoH (ODoH):** HPKE-encrypted queries sent through ODoH relays so the target and relay divide knowledge of the client and query. Stamps use identifier `0x85`; direct-to-target operation is also supported where configured.
- **DNS over QUIC (DoQ):** QUIC streams over UDP port 853, using TLS 1.3 and ALPN `doq`.

DNS stamps (`sdns://`) can be imported and decoded across supported encrypted protocols. Resolver protocol information is derived from the stamp.

## Upstreams, pools, and balancing

Configure individual upstream servers, group them into pools, and choose a default target. Pool strategies include:

- **Failover:** Try servers in priority order, moving to another server when one fails.
- **Fastest:** Prefer the server with the lowest measured round-trip latency.
- **Round robin:** Distribute requests evenly across healthy members.
- **Random:** Select among active pool members randomly.

The Servers & Pools interface supports inline upstream tests and pool management.

## Rules, hosts files, and filtering

The rules engine evaluates rules in order, using the first matching rule. Patterns support wildcards such as `*.example.com`, `*`, and `ad*.domain.org`; a rule can contain multiple hostnames separated by commas, semicolons, or newlines.

Rules can be constrained by DNS query type (such as A, AAAA, PTR, or ANY) or network interface. Actions include:

- **Process:** Route the query to a chosen upstream or pool.
- **Block:** Return NXDOMAIN, a null IP (`0.0.0.0` or `::`), REFUSED, or silently drop the request.
- **Bypass:** Resolve directly through the system network adapter rather than the configured proxy path.
- **Local:** Return a configured static IPv4 or IPv6 address.

Hosts-formatted files and blocklists can be imported into the rules workflow.

## DNSSEC validation

For supported secure upstream responses, 9NS validates the Authenticated Data (AD) bit and checks RRSIG validity against inception and expiration times. Results are reported as **Secure**, **Insecure**, **Bogus**, or **Indeterminate**. Bogus replies are returned as SERVFAIL to avoid accepting responses that fail validation.

## Privacy, adapter DNS, and recovery

9NS configures dual-stack loopback DNS addresses (`127.0.0.1` and `::1`) on active network adapters and mitigates Windows multi-homed DNS leaks by managing the `DisableSmartNameResolution` policy.

An isolated crash-recovery watchdog monitors the main proxy and can restore original adapter DNS settings after an unexpected termination. The application also provides an explicit DNS restoration command, `9ns.exe --restore-dns`.

## Interface and diagnostics

The application provides these primary views through the sidebar (`Ctrl+1`–`Ctrl+5`):

- **Query Log:** Bounded query history with domain search (`Ctrl+F`), status filtering, numeric latency sorting, and right-click actions to block, bypass, or inspect.
- **Servers & Pools:** Upstream servers, pools, default target, and inline latency tests. Search pool members by name or protocol and select or clear all members at once.
- **Rules:** First-match routing and blocking rules, with keyboard reordering.
- **Settings:** Listener and cache options, security, background operation, logging, and optional local forwarding proxy settings.
- **System Log:** Diagnostics and operational messages.

The status bar shows live query totals, blocked queries, queries per second, and the cache hit rate.

The DNS Query Inspector separates the event summary, request, and response. It shows decoded fields—including CNAME targets, MX preference and exchange, and SRV priority, weight, port, and target—alongside raw hexadecimal data. Missing and malformed packet sections are identified explicitly. Users can search decoded fields and filter packet hex, ASCII, and offset lines; hex filtering is debounced and highlights the first match on each visible line.

## Public resolver and relay browser

The browser synchronizes with the official [DNSCrypt resolvers repository](https://github.com/DNSCrypt/dnscrypt-resolvers), including public resolvers, relays, ODoH servers, and ODoH relays. It supports search by name, country, and protocol; capability filters for DNSSEC, no logs, and no filter; and live RTT benchmarking. Click a row or its checkbox to select it, or use Ctrl/Shift-click to select multiple rows. Latency sorts numerically by default and is indicated with threshold-based colors.

Users can import resolver or relay lists from Markdown (`.md` or `.markdown`), CSV, and TXT files up to 8 MiB. Imports replace the currently displayed catalog; **Refresh from Web** restores the built-in repository list. Items with malformed stamps are marked **Invalid** in the browser, and importing an invalid stamp into the resolver configuration is rejected. Relay stamps are not accepted as standalone resolver upstreams. The browser also supports one-click server import and server-pool generation.

The importer accepts case-insensitive extensions, with or without a leading dot, and strips a leading UTF-8 byte-order mark. Markdown entries use `##` headings and a stamp on its own line. CSV recognizes normalized header names (case, spaces, underscores, and hyphens are ignored), including `stamp` and aliases such as `sdns` or `resolverstamp`; headerless rows are also accepted when a field begins with `sdns://`. Quoted CSV fields can contain commas, doubled quotes, and line breaks. Optional capability fields and descriptions can provide DNSSEC, no-log, and non-filtering flags. TXT files ignore blank lines and lines beginning with `#` or `//`; a stamp may appear by itself or after an entry name. A TXT file containing Markdown `##` headings is parsed as Markdown.

Read and parse failures use stable `ListErrorCode` values rather than requiring the UI to match English diagnostic text. The codes distinguish the 8 MiB size limit, empty input, read failure, a read that makes no progress, an unterminated quoted CSV field, no entries, and an unsupported extension. The UI localizes these known conditions and retains OS-provided read detail as supplemental text. File-open failures from `QFile::open()` still display Qt's `errorString()` directly; they are not yet classified through this enum.

## Windows background service

9NS can run as a Windows background service when no user is logged in. Service commands include:

```cmd
9ns.exe --install-service
9ns.exe --uninstall-service
9ns.exe --start-service
9ns.exe --stop-service
9ns.exe --enable-service-autostart
9ns.exe --disable-service-autostart
9ns.exe --service
```

Disabling automatic startup changes the service to Manual; it does not stop an already running service or prevent a later explicit start. Start and stop commands wait for the Service Control Manager to confirm the requested state. For installation component choices and service upgrade behavior, see [install.md](install.md).

## Optional kernel DNS guard driver

The NineNsFlt Windows Filtering Platform callout driver blocks DNS traffic (UDP/TCP port 53) to non-loopback addresses, enforcing DNS resolution through 9NS at the kernel level. It is included in the portable package and native installer, but is optional. It installs as a kernel service that depends on the Base Filtering Engine (BFE).

The driver is test-signed by default. Use it only on a test machine with test-signing mode enabled and trust the certificate used to sign the package, or use a trusted code-signing certificate. While the guard is active, it also blocks 9NS’s own plain-DNS upstream traffic; use an encrypted upstream such as DoH, DoT, DoQ, ODoH, or DNSCrypt instead.

## Local forwarding proxy

The optional local forwarding proxy accepts **SOCKS5**, **SOCKS4/4a**, and **HTTP CONNECT** on one auto-detecting TCP port. It listens only on loopback (`127.0.0.1` and, when available, `::1`), is disabled by default, and works in GUI and service modes. The default port is `1080`; settings take effect on the next engine start. An occupied proxy port is logged without stopping DNS.

Use SOCKS5 remote hostname resolution (often called `socks5h`) or SOCKS4a to send hostnames through 9NS rather than having the client resolve them itself. These lookups follow the normal DNS rules, cache, pools, and DNSSEC pipeline and appear in the Query Log. Block rules refuse connections; Local rules use the configured static address. A Bypass rule does not bypass DNS resolution for forwarding targets, and numeric addresses cannot recover a hostname already resolved by the client.

Optional username/password authentication supports SOCKS5 and HTTP Basic; both credentials must be configured together. SOCKS4/4a is refused when authentication is enabled. Credentials are stored in the protected configuration file but are not encrypted separately. The proxy supports TCP CONNECT only—not SOCKS BIND, UDP ASSOCIATE, or ordinary HTTP forwarding. Connections are capped at 128 with a 120-second relay idle timeout.

## Outbound DNS upstream proxy

The separate `upstream_proxy` configuration block routes supported **DNS upstream transports** through an HTTP CONNECT or SOCKS5 proxy. It does not route application connections accepted by the local forwarding proxy through the outbound proxy.

Port `0` selects `1080` for SOCKS5 or `8080` for HTTP. DoH and ODoH use WinHTTP and require an HTTP proxy, not SOCKS5; bootstrap-IP pinning is skipped because the proxy reaches the destination. Plain DNS uses TCP when proxied, and DoT uses a tunnel. Unsupported combinations are rejected rather than silently falling back to direct DNS, and a DNS query failure does not trigger a direct-connection fallback. The proxy hostname itself may be resolved by the system outside the tunnel. DoQ and DNSCrypt upstreams are not supported with an upstream proxy.

## Configuration

Configuration is stored in `%ProgramData%\9NS\config.json`. The optional `forward_proxy` and `upstream_proxy` blocks are disabled by default; omitting them preserves DNS-only behavior. See [`src/config/config.example.json`](src/config/config.example.json) for a complete example.
