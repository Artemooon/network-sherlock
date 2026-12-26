# Network Sherlock

GUI Application to analyze the state of the network and clearly understand what is happening

Network Sherlock is a local-first macOS app for investigating internet access that drops after normal use. Its SwiftUI dashboard runs a small Go helper on demand and keeps the current session in memory.

## Watch an intermittent outage

1. Select **Start Watching** and review the external check destinations. Starting while online gives useful before evidence, but monitoring can also begin during an outage.
2. Use the apps that usually precede the problem. Two concrete failures to the fixed IPv4 TCP destinations open an incident automatically on the first measured failed sample, even if there is no baseline. **Mark Internet Down** is available for problems the automatic checks miss. The watch samples every 15 seconds until you stop it or close the app.
3. Check **What happened** above the current status cards, and expand **Traceback**. It shows the previous observation (labelled working only if both IPv4 destinations and DNS worked), first failed sample, up to six recent evidence changes, and the first recovery sample. First/last observed times are sample start times, not exact onset/end or a guarantee of continuous failure. Recovery requires both failed IPv4 destinations to succeed; DNS and VPN remain independent. If an outage you marked remains unexplained, select **Mark Recovered** when connectivity returns.
4. Use **Refresh Activity** to sample visible per-process TCP/UDP activity and recently observed LAN IPs separately from the outage watch.

**Replay Demo** starts with a synthetic offline capture: two IPv4 TCP timeouts with tunnel routes, DNS timeout, no IPv6 route, a simulated local gateway reply, an unavailable sample, a physical-link/configuration change, and IPv4 TCP recovery. It then demonstrates partial IPv4 loss followed by a dual-target outage, a next-hop change and recovery, retaining the exact earlier fully working sample, then shows a DNS failure, a tunnel route change, a separate TCP reachability interruption, and recovery. It also shows simulated traffic with positive, zero and unavailable retransmission metrics, unavailable interval counters, and LAN observations. The GUI replay includes a tunnel path with unknown provider/protocol and a synthetic identified WireGuard peer endpoint and handshake. Demo and activity refreshes make no external connections.

## Reading the dashboard

- **VPN** summarizes matched tunnel route and TCP evidence independently of the short **VPN status** block. Service/provider, selected tunnel interfaces and observed protocol are separate; provider identification uses documented macOS service subtype metadata, never configurable names. A known bundle identifier is still service metadata, not proof of a route match; a tunnel-like name or connected service does not establish the VPN's actual path or encryption.
- **DNS** summarizes the system lookup, which can hit cache. An app may use a different resolver.
- **Internet** reports TCP and UDP separately. TCP summarizes the two literal IPv4 checks, distinguishing both reached, partial success, failure and unavailable; IPv6 is separate and no-route is not counted as an IPv4 failure. Per-destination route, next hop, TCP latency, DNS configuration and named-site stages are shown together only in **Probe evidence**. The fixed IPs are test destinations, not VPN servers. Route changes are labelled with before and after observations; a TCP result cannot establish which route the socket actually used. UDP shows whether a configured resolver returned a validated UDP DNS reply or a fixed HTTP/3 endpoint returned a response. A DNS error reply still demonstrates a UDP response from that resolver. System resolution alone supplies no UDP transport evidence.
- **Process network activity** shows one table per read-only refresh, with process/PID, sent bytes, received bytes and TCP retransmitted bytes. It uses per-process summaries from numeric CSV delta-mode nettop, discarding the first sample and displaying the second of two observations (~1 second). The default TCP+UDP scope includes visible local/loopback traffic; the parallel explicit TCP-only summary supplies retransmitted-byte counters matched by exact process name and PID (including kernel_task PID 0). An isolated unrecognized owner in a structurally valid CSV sample is omitted and the sample marked partial; inconsistent schema or nested connection rows are rejected. The windows are approximate, not cumulative totals or bytes/sec; app traffic is not connection latency. Measured zero is `0 B`; an absent/unparseable counter is `—` (unavailable), never zero. A retransmissions-only toggle filters measured positive values without hiding normal traffic by default. If all-protocol counters fail, available TCP-only counters are explicitly labelled; if nettop fails, read-only socket-state observations are shown without byte values. TCP retransmitted bytes are not application-level packet loss, and QUIC/UDP loss is not measured. At most 250 rows; omitted count displayed.
- **Recently observed on LAN** shows IPs in passive IPv4 ARP and IPv6 neighbor caches on the identified active LAN interface. Caches can be stale and omit devices. A gateway mapping change compares recent unambiguous IPv4 observations on the same apparent interface, local link-layer address, subnet and gateway. Roaming, router failover or a different LAN can explain the change. The cache cannot establish poisoning or a man-in-the-middle attack.
- **IPv4 address assignment** appears only when the Mac has a link-local IPv4 address with a missing usable sampled IPv4 route. It is a clue to check address assignment and DHCP, not a DHCP health test.

The watch retains the most recent working observation and a separate exact sample with both IPv4 TCP targets and DNS successful, unresolved interruptions, eight completed interruptions and up to 120 timeline events. Each concrete dual-IPv4 incident keeps its first failure, real prior observations if known, six most recent changed samples, counts and last measured failure time, and recovery rows. Unavailable/canceled checks do not count as failed or recovered; an IPv6 no-route is not a failed IPv4 target. Local IP/gateway and summarized peer context are retained only in the in-memory capture; no raw peer or link-layer identifiers are retained for the outage. A new interruption can be shown while an earlier one remains unresolved. A newer local activity refresh after stopping updates the local readings and keeps earlier measured TCP and DNS results labelled with their check time. The watch keeps running through long sessions while the app is open. It samples when macOS lets the app run, so sleep and short interruptions can leave gaps. Starting a new watch replaces the old capture. Closing the app drops all capture and activity details. There are no diagnostic files, telemetry, packet captures, LAN scans, background services or automatic network changes.

## Locate the interruption

The traceback reuses the numeric route table and interface observations already collected on every watch sample. It shows an identifiable physical IPv4 default candidate (including a scoped LAN default beneath a tunnel), physical link status, configured local IPv4 and gateway, bracketed tunnel route observations, macOS VPN service/optional WireGuard evidence, ordinary TCP error classes and system name lookup. A missing, inactive, ambiguous or unavailable physical path is labelled accordingly; the candidate is not proof of the VPN's own underlay. Physical link/IP/gateway and observed route/resolver changes are correlations, not causes. Timestamped route rows retain sanitized numeric next hops or kernel link indexes; unavailable values are never filled from older samples. During an incident the helper reads only the relevant gateway's passive ARP cache status; a cached mapping is not a response or proof of safety.

**Check local gateway on outage (optional)** is off by default and disclosed again when starting a watch with external checks. If selected, Sherlock sends at most one ICMP echo to the identified private/link-local on-link IPv4 gateway in the first failing sample and one on IPv4 TCP recovery. It verifies an active candidate and ordinary route to that gateway, binds the built-in macOS ping socket to that interface with `-b`, restricts TTL to one, and drops the check if context, route, binding or time budget is unavailable. No unbound retry or privileged command. A reply is positive LAN evidence only; no reply may mean ICMP filtering, policy or a missing response. These observations cannot independently verify remote VPN/router/provider forwarding or mobile 5G signal. Timeouts and ordinary ARP observations cannot establish that the Mac was hacked.

### Optional outside-VPN TCP comparison

**Compare TCP outside the VPN on outage** is off by default. Enabling it and confirming external checks for the watch allows a separate comparison when both IPv4 TCP checks first fail or when you report an outage. Sherlock tries up to one TCP handshake per fixed IPv4 target (Cloudflare at `1.1.1.1:443` and Google at `8.8.8.8:443`) on an identified active Wi-Fi or Ethernet interface in parallel. Those destinations may see the physical connection’s public IP. The comparison sends no DNS, TLS, UDP or application data. **Watch Without Checks** and **Replay Demo** generate no probe traffic.

This comparison requires ordinary routes to both targets to select the same stable tunnel, one identifiable active physical IPv4 default, and a matching interface-scoped kernel route to each destination through the same on-link gateway before either connection starts. Sherlock refreshes the IPv4 default table, interface observations, scoped routes and macOS VPN service list before and after the comparison. A service list that omits the VPN can still be used alongside stable tunnel routes. It binds IPv4 TCP sockets to that interface using Darwin `IP_BOUND_IF`. Missing or changed scope is skipped or reported as inconclusive. The app leaves system routes, VPN and kill-switch settings alone. Policy may block the check, and there is no retry on an unbound socket. Results appear in **Probe evidence** and the incident traceback, separately from ordinary TCP. If a scoped TCP check succeeds while ordinary checks fail, the sampled paths or policies behaved differently. Two failed paths cannot establish which shared component failed, and the comparison cannot establish a VPN server or ISP outage.

### Resolver and named-site comparison

The default DNS row identifies the first configured resolver, interface/scope and the numeric kernel route when available. This is configuration, not proof that a browser used that resolver. The normal system query can hit the Mac cache. **Compare DNS directly to configured resolver** is separately opt-in and sends one A question for `one.one.one.one` over UDP to the unambiguously identified configured IPv4 resolver at the first measured or user-reported incident. It does not flush caches: the query bypasses the Mac resolver's lookup cache but the recursive resolver can reply from its own cache. DNS response codes, timeout, truncated/unmatched response and unavailable are distinct; the reported answer count is not a claim about returned addresses or DNSSEC. The resolver and both IPv4 routes must agree on the interface. On a stable tunnel the socket is bound to that tunnel. On an ordinary connection the app requires matching physical routes, a stable disconnected or absent VPN service state, and no observed active tunnel across three snapshots. The query then follows ordinary OS routing. Ambiguous paths are skipped. A validated UDP response is transport evidence, including truncated and error replies.

**Compare named TCP/TLS and HTTP/3 paths on an incident** is independently selectable and disclosed before external checks. Once on a measured dual-IPv4/DNS incident or a manual outage report, Sherlock compares `github.com`, `www.google.com` and `www.wikipedia.org` concurrently within a 2.3-second shared budget. Each uses the macOS system DNS result (cache possible), at most one eligible public IPv4 address, numeric route lookup, TCP:443, then TLS with normal hostname and certificate validation if the budget allows. A failed stage stops that site's subsequent stages. Local/special-use returned addresses and unmatched routes are skipped; VPN-mode TCP sockets must bind to the matched tunnel. These three TCP/TLS checks stop at the handshake. The same consented incident option starts up to two HTTP/3-only HEAD requests to `cloudflare-dns.com` (1.1.1.1) and `dns.google` (8.8.8.8) in parallel within the existing helper budget. The targets are numeric and require no preparatory name lookup. The request uses standard certificate validation and sends no DNS question. Both selected IPv4 routes must consistently match the same tunnel, and a fresh route and service check must agree before the Darwin UDP socket is bound to that interface. HTTP/3 is skipped on physical, split, changing or unverifiable paths. Ordinary connections can still use the optional configured-resolver UDP check under its own scope requirements. Responses and errors are retained in Probe evidence and the incident traceback. The check uses a fresh QUIC connection, with no proxy, redirect, application retry or TCP fallback. Endpoint and resolver results describe their sampled paths. They cannot establish global UDP availability or VPN integrity. TLS success is not browser/HTTP success; operators can share resolver and upstream paths. Named results are samples, not provider attribution. An isolated site problem can be captured with **Mark Internet Down** even when the ordinary checks are green.

## Verify WireGuard and NordLynx

**VPN status** summarizes the API-observed provider/service state, tunnel route interface(s), actual observed protocol and matching peer telemetry where available. Configured or expected protocol (from your selection in **VPN inspection settings and help**) is separate from observed protocol. A connected service or tunnel name alone does not identify protocol or server; if the client does not expose server data, the status explicitly says so. Route and TCP test diagnostics are in **Probe evidence**.

WireGuard inspection is off by default. Select **Inspect local WireGuard peers and reported endpoints** in the VPN settings disclosure to enable it for subsequent watches or activity refreshes. The CLI equivalent is `-inspect-wg`. The helper uses only the filtered `show interfaces`, `show <interface> allowed-ips`, `show <interface> latest-handshakes` and `show <interface> endpoints` selectors of an already installed local wg tool on supported paths. The upstream wg implementation prints numeric endpoints, avoiding name lookups. The helper requires matching selected tunnel routes before/after measurement, consistent peer prefixes, a unique longest-prefix matching peer and a valid observed handshake to display that peer's numeric reported endpoint and age at sample time. Unrelated, ambiguous, invalid or unavailable telemetry does not establish a peer match; a stale handshake is labelled older than three minutes. The reported endpoint may be a relay or stale peer configuration; it is not a provider's exit IP, verified server identity, proof of traffic path or current connectivity. It is visible only in the current local report/display, never copied into capture state or incident history. No raw peer identifiers, keys, credentials or config dumps are emitted; no endpoint or public-IP lookup / extra test traffic. The local wg executable itself may clean stale UAPI sockets when inspecting them. Network Sherlock does not install tools, elevate privileges or change VPN settings.

For NordVPN, use the provider's own panel to check the connected server, and **Settings → General → VPN Protocol** to confirm the selected protocol. NordLynx is based on WireGuard, but an ordinary macOS app cannot query another app's private Network Extension configuration using `loadAllFromPreferences`. A private NordVPN session may not be exposed by macOS or wg, in which case the server/protocol stay unknown. For the official WireGuard macOS app, open the active tunnel and inspect the peer's **Last Handshake Time**. No keys or logs are needed.

The DNS indicator remains a system lookup result that may be cached. These fixed-target checks do not determine whether all app traffic is encrypted, whether DNS went through the tunnel, or whether a different destination follows the same route.

Sources: [NordVPN macOS NordLynx instructions](https://support.nordvpn.com/hc/en-us/articles/19925285940497-How-can-I-use-NordLynx-in-the-NordVPN-app-for-macOS), [Apple Network Extension configuration scope](https://developer.apple.com/documentation/networkextension/netunnelprovidermanager), [Apple scutil service-list format](https://github.com/apple-oss-distributions/configd/blob/main/scutil.tproj/nc.c#L671-L706), [WireGuard documented macOS VPN subtype](https://git.zx2c4.com/wireguard-apple/about/MOBILECONFIG.md), [WireGuard command manual](https://github.com/WireGuard/wireguard-tools/blob/master/src/man/wg.8), [WireGuard numeric endpoint formatting](https://github.com/WireGuard/wireguard-tools/blob/master/src/show.c), [WireGuard protocol](https://www.wireguard.com/protocol/), [WireGuard macOS peer details](https://github.com/WireGuard/wireguard-apple/blob/master/Sources/WireGuardApp/UI/macOS/ViewController/TunnelDetailTableViewController.swift#L32-L41), [WireGuard local socket handling](https://github.com/WireGuard/wireguard-tools/blob/master/src/ipc-uapi-unix.h).

## External connectivity checks

The checkbox starts selected. Starting with it selected requires confirmation for each watch. Uncheck it or select **Watch Without Checks** to use local observations alone. Ordinary TCP attempts open and close a connection without sending application data. Ordinary TCP and system DNS follow macOS routing and can use the physical connection when that path is selected. Probe destinations can see the source IP of the traffic they receive.

| Check | Target |
| --- | --- |
| Cloudflare IPv4 | `1.1.1.1:443` |
| Google IPv4 | `8.8.8.8:443` |
| Cloudflare IPv6 | `[2606:4700:4700::1111]:443` |
| macOS system name lookup | `one.one.one.one` |

The TCP attempts and DNS lookup have a 2.5-second budget within the bounded helper sample. Recognized socket results distinguish timeout, network down, network/host unreachable and refusal from a canceled or unavailable measurement. Refusal is not proof of lack of network reachability. The macOS resolver may answer from cache. The app makes no uploads of diagnostic data. It sends only the explicitly disclosed check traffic. Stop and window close cancel the in-flight helper and suppress checks which have not begun. Already-issued network requests may have reached their destination. The worker reaps the terminated helper and discards canceled results.

## Install a release

Download `Network-Sherlock-macOS-universal.zip` and its `.sha256` file from the repository’s **Releases** page. The app supports Apple silicon and Intel Macs running macOS 13 or later. You do not need Go or Xcode to run it.

To check the download, put both files in the same folder and run:

```sh
shasum -a 256 -c Network-Sherlock-macOS-universal.zip.sha256
```

Unzip it, move **Network Sherlock.app** to Applications, and open it. The release is ad-hoc signed and has not been notarized by Apple. Gatekeeper may block the initial launch. If you trust the release and verified the download, follow [Apple’s instructions for allowing an app](https://support.apple.com/en-us/102445). Do not disable Gatekeeper. License notices are in the app bundle under `Contents/Resources/Notices`.

### Validate and publish a release

Pull requests to `main` and manual runs of **macOS universal ZIP** build and test the app, exercise Replay Demo offline, and upload a temporary workflow artifact. They do not publish GitHub releases. On a Mac with the build prerequisites and Python 3, the same packaging step can also run locally:

```sh
./scripts/package-macos-release.sh
```

It writes the ZIP and checksum under `build/release/`. A release requires a version tag such as `v0.2.0` that points to a commit already on `main`. After the validation workflow passes, tag the intended commit and push only that tag:

```sh
git fetch origin main
git tag -a v0.2.0 origin/main -m "Network Sherlock v0.2.0"
git push origin refs/tags/v0.2.0
```

The tagged run builds again before publishing the ZIP and checksum. Use a new version tag for a new release.

## Build the macOS app

Use macOS 13 or newer, the Xcode Command Line Tools or Xcode with a macOS SDK, and Go 1.26.12 or newer. Use the latest patch release for your Go version. The app uses SwiftUI, existing macOS diagnostic tools, and pinned quic-go v0.66.0 for HTTP/3. The minimum Go patch version includes standard-library security fixes.

```sh
./scripts/build-macos.sh
open "build/macos-$(uname -m)/Network Sherlock.app"
```

Pass `universal` for Apple silicon and Intel, or `arm64` or `x86_64` for one architecture. The script creates an ad-hoc-signed app for local use. Developer ID signing and notarization for distribution are separate.

The Go helper and fixtures can run on other development platforms.

```sh
go test ./...
go test -race ./...
go vet ./...
mkdir -p build
go build -o build/network-sherlock ./cmd/network-sherlock
./scripts/smoke-demo.sh build/network-sherlock
build/network-sherlock -demo-vpn
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -o build/network-sherlock-darwin-arm64 ./cmd/network-sherlock
CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -trimpath -o build/network-sherlock-darwin-amd64 ./cmd/network-sherlock
```

The dashboard's reading selection can be checked with Swift itself on macOS or Linux.

```sh
mkdir -p build
swiftc -parse-as-library macOS/Readings.swift tests/DashboardReadingsTests.swift -o build/dashboard-readings-tests
./build/dashboard-readings-tests
```

On macOS, `go run ./cmd/network-sherlock -inventory` exercises the manual snapshot. Use `-inventory -neighbor-state` to compare the previous `neighbor_state` JSON object from stdin. `-watch` reads a previous capture object from stdin, or starts a fresh capture on EOF. `-probe` opts the CLI into the named network tests. Use `-local-gateway-check` only with `-watch -probe` to opt into the separate local echo comparison. Use `-direct-tcp-check` with `-watch -probe` to consent to the separate outside-VPN TCP comparison and possible exposure of the physical egress IP. Use `-direct-dns-check` and/or `-site-checks` with `-watch -probe` to opt into the bounded incident comparisons. The GUI handles these details automatically.

## System references

- [quic-go HTTP/3 client](https://quic-go.net/docs/http3/client/), [Cloudflare resolver HTTP/3](https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/), [Google Public DNS](https://developers.google.com/speed/public-dns/docs/doh), and [Darwin interface binding](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/netinet/ip_output.c#L2457-L2488) and [scoped route lookups](https://keith.github.io/xcode-man-pages/route.8.html).

- [macOS nettop(1) manual](https://keith.github.io/xcode-man-pages/nettop.1.html) documents the numeric, delta and CSV modes. The process table uses process-summary mode, the second delta sample, default TCP+UDP and a separately scoped TCP-only retransmission sample. [Apple XNU's network statistics source](https://raw.githubusercontent.com/apple-oss-distributions/xnu/main/bsd/net/ntstat.c) identifies its per-flow retransmission counter as bytes.
- [macOS ping(8) manual](https://keith.github.io/xcode-man-pages/ping.8.html) and [Apple ping source](https://github.com/apple-oss-distributions/network_cmds/blob/main/ping.tproj/ping.c) document interface binding and bounded echo checks. [macOS connect(2)](https://keith.github.io/xcode-man-pages/connect.2.html) documents socket failure categories.
- [DNS message format (RFC 1035)](https://www.rfc-editor.org/rfc/rfc1035), [macOS dscacheutil(1)](https://keith.github.io/xcode-man-pages/dscacheutil.1.html) and [Go TLS](https://pkg.go.dev/crypto/tls) document the direct question, system lookup cache and validated handshake.
- [macOS scutil(8) manual](https://keith.github.io/xcode-man-pages/scutil.8.html) describes the default DNS configuration and VPN service monitoring.
- [macOS arp(8)](https://keith.github.io/xcode-man-pages/arp.8.html) and [ndp(8)](https://keith.github.io/xcode-man-pages/ndp.8.html) describe numeric displays of cached neighbor mappings.

[Portmaster](https://github.com/safing/portmaster), [RustNet](https://github.com/domcyrus/rustnet), and [Tailscale netcheck](https://tailscale.com/docs/reference/tailscale-cli#netcheck) informed the design. Network Sherlock uses original source.
