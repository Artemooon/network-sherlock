# Network Sherlock

GUI Application to analyze the state of the network and clearly understand what is happening

Network Sherlock is a local-first macOS app for investigating internet access that drops after normal use. Its SwiftUI dashboard runs a small Go helper on demand and keeps the current session in memory.

## Watch an intermittent outage

1. Select **Start Watching** and review the external check destinations. Starting while online gives useful before evidence, but monitoring can also begin during an outage.
2. Use the apps that usually precede the problem. Two concrete failures to the fixed IPv4 TCP destinations open an incident automatically on the first measured failed sample, even if there is no baseline. **Mark Internet Down** is available for problems the automatic checks miss. The watch samples every 15 seconds until you stop it or close the app.
3. Check **What happened** above the current status cards, and expand **Traceback**. It shows the previous observation (labelled working only if both IPv4 destinations and DNS worked), first failed sample, up to six recent evidence changes, and the first recovery sample. First/last observed times are sample start times, not exact onset/end or a guarantee of continuous failure. Recovery requires both failed IPv4 destinations to succeed; DNS and VPN remain independent. If an outage you marked remains unexplained, select **Mark Recovered** when connectivity returns.
4. Use **Refresh Activity** to sample TCP activity and recently observed LAN IPs separately from the outage watch.

**Replay Demo** starts with a synthetic offline capture: two IPv4 TCP timeouts with tunnel routes, DNS timeout, no IPv6 route, a simulated local gateway reply, an unavailable sample, a physical-link/configuration change, and IPv4 TCP recovery. It then demonstrates partial IPv4 loss followed by a dual-target outage, a next-hop change and recovery, retaining the exact earlier fully working sample, then shows a DNS failure, a tunnel route change, a separate TCP reachability interruption, and recovery. It also shows simulated app activity and LAN observations. The GUI replay includes a tunnel path with unknown protocol and a synthetic matching WireGuard handshake. Demo and activity refreshes make no external connections.

## Reading the dashboard

- **VPN** compares the selected tunnel-like routes immediately before and after the existing TCP checks. A green “IPv4 tunnel route + TCP reached” or equivalent IPv6 result means every sampled destination in that family had a consistent selected tunnel route and a successful ordinary TCP check. Observations are dated and remain historical after stopping. Route lookups and interface addresses are local observations. The ordinary TCP sockets are not pinned to a VPN, so this does not establish the actual packet path or app-specific routing. IPv6 with no route is distinct from a selected non-tunnel route.
- **DNS** shows the result of one macOS system name lookup, which can use the cache. An app can use a different resolver. The configured default DNS and selected route interfaces and gateways are in **Current connection details**.
- **TCP** shows direct connection results and the fastest successful handshake. One reachable target can coexist with failed targets, including on a different IP family. Red reflects the endpoints tested. It can result from a link, route, filtering, VPN or upstream issue.
- **App connections** shows a short sample of visible TCP flows with public-address peers. Where available, it reports recent bytes sent and received. If macOS supplies only socket state, the view shows established connections and in-progress handshakes. An established socket alone gives no traffic measurement. The retransmissions section includes only processes with positive retransmitted-byte observations. Application packet loss, UDP/QUIC activity and application-level connection success are outside this sample's visibility.
- **Recently observed on LAN** shows IPs in passive IPv4 ARP and IPv6 neighbor caches on the identified active LAN interface. Caches can be stale and omit devices. A gateway mapping change compares recent unambiguous IPv4 observations on the same apparent interface, local link-layer address, subnet and gateway. Roaming, router failover or a different LAN can explain the change. The cache cannot establish poisoning or a man-in-the-middle attack.
- **IPv4 address assignment** appears only when the Mac has a link-local IPv4 address with a missing usable sampled IPv4 route. It is a clue to check address assignment and DHCP, not a DHCP health test.

The watch retains the most recent working observation and a separate exact sample with both IPv4 TCP targets and DNS successful, unresolved interruptions, eight completed interruptions and up to 120 timeline events. Each concrete dual-IPv4 incident keeps its first failure, real prior observations if known, six most recent changed samples, counts and last measured failure time, and recovery rows. Unavailable/canceled checks do not count as failed or recovered; an IPv6 no-route is not a failed IPv4 target. Local IP/gateway and summarized peer context are retained only in the in-memory capture; no raw peer or link-layer identifiers are retained for the outage. A new interruption can be shown while an earlier one remains unresolved. A newer local activity refresh after stopping updates the local readings and keeps earlier measured TCP and DNS results labelled with their check time. The watch keeps running through long sessions while the app is open. It samples when macOS lets the app run, so sleep and short interruptions can leave gaps. Starting a new watch replaces the old capture. Closing the app drops all capture and activity details. There are no diagnostic files, telemetry, packet captures, LAN scans, background services or automatic network changes.

## Locate the interruption

The traceback reuses the numeric route table and interface observations already collected on every watch sample. It shows an identifiable physical IPv4 default candidate (including a scoped LAN default beneath a tunnel), physical link status, configured local IPv4 and gateway, bracketed tunnel route observations, macOS VPN service/optional WireGuard evidence, ordinary TCP error classes and system name lookup. A missing, inactive, ambiguous or unavailable physical path is labelled accordingly; the candidate is not proof of the VPN's own underlay. Physical link/IP/gateway and observed route/resolver changes are correlations, not causes. Timestamped route rows retain sanitized numeric next hops or kernel link indexes; unavailable values are never filled from older samples. During an incident the helper reads only the relevant gateway's passive ARP cache status; a cached mapping is not a response or proof of safety.

**Check local gateway on outage (optional)** is off by default and disclosed again when starting a watch with external checks. If selected, Sherlock sends at most one ICMP echo to the identified private/link-local on-link IPv4 gateway in the first failing sample and one on IPv4 TCP recovery. It verifies an active candidate and ordinary route to that gateway, binds the built-in macOS ping socket to that interface with `-b`, restricts TTL to one, and drops the check if context, route, binding or time budget is unavailable. No unbound retry or privileged command. A reply is positive LAN evidence only; no reply may mean ICMP filtering, policy or a missing response. These observations cannot independently verify remote VPN/router/provider forwarding or mobile 5G signal. No independent outside-VPN test is attempted; there is no route override, kill-switch bypass or fallback to another network. Timeouts and ordinary ARP observations cannot establish that the Mac was hacked.

### Resolver and named-site comparison

The default DNS row identifies the first configured resolver, interface/scope and the numeric kernel route when available. This is configuration, not proof that a browser used that resolver. The normal system query can hit the Mac cache. **Compare DNS directly to configured resolver** is separately opt-in and sends one A question for `one.one.one.one` over UDP to the unambiguously identified configured IPv4 resolver at the first measured or user-reported incident. It does not flush caches: the query bypasses the Mac resolver's lookup cache but the recursive resolver can reply from its own cache. DNS response codes, timeout, truncated/unmatched response and unavailable are distinct; the reported answer count is not a claim about returned addresses or DNSSEC. In a VPN sample, both IPv4 routes must match the resolver's stable tunnel interface and the socket must bind to that tunnel, otherwise the comparison is skipped. No direct physical fallback or arbitrary third-party resolver.

**Compare three named HTTPS paths on an incident** is independently selectable and disclosed before external checks. Once on a measured dual-IPv4/DNS incident or a manual outage report, Sherlock compares `github.com`, `www.google.com` and `www.wikipedia.org` concurrently within a 2.3-second shared budget. Each uses the macOS system DNS result (cache possible), at most one eligible public IPv4 address, numeric route lookup, TCP:443, then TLS with normal hostname and certificate validation if the budget allows. A failed stage stops that site's subsequent stages. Local/special-use returned addresses and unmatched routes are skipped; VPN-mode TCP sockets must bind to the matched tunnel. No HTTP requests, credentials, URL history, redirects or arbitrary domains. TLS success is not browser/HTTP success; operators can share resolver and upstream paths. Named results are samples, not provider attribution. An isolated site problem can be captured with **Mark Internet Down** even when the ordinary checks are green.

## Verify WireGuard and NordLynx

Expand **VPN verification** for the three independent indicators.

1. **Selected tunnel path and TCP** — each existing numeric test destination has a route lookup and an interface observation on both sides of the check. A route or interface change, or an unavailable observation, withholds the matched tunnel result. No additional external probe is sent.
2. **Protocol and provider** — macOS service status and known service labels are shown separately from route evidence. A tunnel name alone is not protocol identification. With explicit opt-in, the helper can identify an exposed WireGuard interface from a successful, well-formed per-interface response from the local WireGuard command-line utility. A listed interface socket alone is insufficient.
3. **Authenticated WireGuard peer evidence** — when inspection is enabled and a supported local `wg` binary is available, the helper queries only `show interfaces`, `show <interface> allowed-ips`, and `show <interface> latest-handshakes`. It requires an exact match to the selected route interface, checks that the peer prefix configuration remains consistent, and selects the most specific prefix matching the sampled destination. It reports a recent observed handshake within three minutes of the sample observation for that configured matching peer. This indicates authentication reported by WireGuard, not the actual path or encryption of the TCP probe. Unrelated, missing, ambiguous, stale or invalid peer observations are not treated as confirmation. Public peer identifiers and allowed prefixes are processed transiently and are not displayed or retained. Network Sherlock receives filtered selector output only. It does not request secret-bearing selector output, peer endpoints or configuration dumps. The local wg tool communicates with its WireGuard interface using its own internal configuration protocol.

WireGuard inspection is off by default. Select **Inspect WireGuard peers using local wg** under VPN verification to enable it for subsequent watches or activity refreshes. The CLI equivalent is `-inspect-wg`. The optional tool uses fixed local installation locations under the system, Homebrew and MacPorts directories. The wg utility itself may clean stale local UAPI interface sockets while listing or opening them. Missing tools, inaccessible interfaces or provider-private telemetry leave protocol or peer evidence unavailable. Network Sherlock does not install tools, elevate privileges or change VPN configuration.

For NordVPN, open the provider's **Settings → General → VPN Protocol** and confirm which protocol you selected. You can record NordLynx or WireGuard as an expected protocol in Network Sherlock. That setting is user-reported context. NordLynx is based on WireGuard, but an ordinary macOS app cannot query another app's private Network Extension configuration using `loadAllFromPreferences`. If peer telemetry is not exposed by the provider, the protocol and peer state stay unknown. For the official WireGuard macOS app, open the active tunnel and inspect its peer’s **Last Handshake Time**. No keys or logs are needed.

The DNS indicator remains a system lookup result that may be cached. These fixed-target checks do not determine whether all app traffic is encrypted, whether DNS went through the tunnel, or whether a different destination follows the same route.

Sources: [NordVPN macOS NordLynx instructions](https://support.nordvpn.com/hc/en-us/articles/19925285940497-How-can-I-use-NordLynx-in-the-NordVPN-app-for-macOS), [Apple Network Extension configuration scope](https://developer.apple.com/documentation/networkextension/netunnelprovidermanager), [WireGuard command manual](https://github.com/WireGuard/wireguard-tools/blob/master/src/man/wg.8), [WireGuard protocol](https://www.wireguard.com/protocol/), [WireGuard macOS peer details](https://github.com/WireGuard/wireguard-apple/blob/master/Sources/WireGuardApp/UI/macOS/ViewController/TunnelDetailTableViewController.swift#L32-L41), [WireGuard local socket handling](https://github.com/WireGuard/wireguard-tools/blob/master/src/ipc-uapi-unix.h).

## External connectivity checks

The checkbox starts selected. Starting with it selected requires confirmation for each watch. Uncheck it or select **Watch Without Checks** to use local observations alone. TCP attempts open and close a connection without sending application data.

| Check | Target |
| --- | --- |
| Cloudflare IPv4 | `1.1.1.1:443` |
| Google IPv4 | `8.8.8.8:443` |
| Cloudflare IPv6 | `[2606:4700:4700::1111]:443` |
| macOS system name lookup | `one.one.one.one` |

The TCP attempts and DNS lookup have a 2.5-second budget within the bounded helper sample. Recognized socket results distinguish timeout, network down, network/host unreachable and refusal from a canceled or unavailable measurement. Refusal is not proof of lack of network reachability. The macOS resolver may answer from cache. The app makes no uploads of diagnostic data. It sends only the explicitly disclosed check traffic. Stop and window close cancel the in-flight helper and suppress checks which have not begun. Already-issued network requests may have reached their destination. The worker reaps the terminated helper and discards canceled results.

## Build the macOS app

Use macOS 13 or newer, the Xcode Command Line Tools or Xcode with a macOS SDK, and Go 1.23 or newer. The app uses the SwiftUI framework and existing macOS diagnostic tools.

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

On macOS, `go run ./cmd/network-sherlock -inventory` exercises the manual snapshot. Use `-inventory -neighbor-state` to compare the previous `neighbor_state` JSON object from stdin. `-watch` reads a previous capture object from stdin, or starts a fresh capture on EOF. `-probe` opts the CLI into the named network tests. Use `-local-gateway-check` only with `-watch -probe` to opt into the separate local echo comparison. Use `-direct-dns-check` and/or `-site-checks` with `-watch -probe` to opt into the bounded incident comparisons. The GUI handles these details automatically.

## System references

- [macOS nettop(1) manual](https://keith.github.io/xcode-man-pages/nettop.1.html) documents the numeric, delta and CSV modes. Activity uses the second of two TCP samples and only attributes visible public-address flows. [Apple XNU's network statistics source](https://raw.githubusercontent.com/apple-oss-distributions/xnu/main/bsd/net/ntstat.c) identifies its per-flow retransmission counter as bytes.
- [macOS ping(8) manual](https://keith.github.io/xcode-man-pages/ping.8.html) and [Apple ping source](https://github.com/apple-oss-distributions/network_cmds/blob/main/ping.tproj/ping.c) document interface binding and bounded echo checks. [macOS connect(2)](https://keith.github.io/xcode-man-pages/connect.2.html) documents socket failure categories.
- [DNS message format (RFC 1035)](https://www.rfc-editor.org/rfc/rfc1035), [macOS dscacheutil(1)](https://keith.github.io/xcode-man-pages/dscacheutil.1.html) and [Go TLS](https://pkg.go.dev/crypto/tls) document the direct question, system lookup cache and validated handshake.
- [macOS scutil(8) manual](https://keith.github.io/xcode-man-pages/scutil.8.html) describes the default DNS configuration and VPN service monitoring.
- [macOS arp(8)](https://keith.github.io/xcode-man-pages/arp.8.html) and [ndp(8)](https://keith.github.io/xcode-man-pages/ndp.8.html) describe numeric displays of cached neighbor mappings.

[Portmaster](https://github.com/safing/portmaster), [RustNet](https://github.com/domcyrus/rustnet), and [Tailscale netcheck](https://tailscale.com/docs/reference/tailscale-cli#netcheck) informed the design. Network Sherlock uses original source.
