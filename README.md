# Network Sherlock

GUI Application to analyze the state of the network and clearly understand what is happening

Network Sherlock is a local-first macOS app for investigating internet access that drops after normal use. Its SwiftUI dashboard runs a small Go helper on demand and keeps the current session in memory.

## Watch an intermittent outage

1. Start while the connection works. Select **Start Watching**, review the external check destinations, and wait for a working baseline.
2. Use the apps that usually precede the problem. If access drops, select **Mark Internet Down** to take an immediate sample. The watch samples every 15 seconds until you stop it or close the app.
3. Check **What happened**, **Evidence**, and **Try next**. The working and first-failure samples are available in a disclosure. If an outage you marked remains unexplained, select **Mark Recovered** when connectivity returns. Unchanged probes cannot confirm that the problem you observed is resolved.
4. Use **Refresh Activity** to sample TCP activity and recently observed LAN IPs separately from the outage watch.

**Replay Demo** opens a synthetic watch with a DNS failure, a tunnel route change, a separate TCP reachability interruption, and recovery. It also shows simulated app activity and LAN observations. Demo and activity refreshes make no external connections.

## Reading the dashboard

- **VPN** shows the connection state macOS reports for services it can see. A green card means macOS reports a connected service. Tunnel reachability remains untested. A sampled tunnel route with no service status appears in gray. A disconnected VPN is also shown in gray. Target-specific routing and split tunneling can be intentional.
- **DNS** shows the result of one macOS system name lookup, which can use the cache. An app can use a different resolver. The configured default DNS and selected route interfaces and gateways are in **Current connection details**.
- **TCP** shows direct connection results and the fastest successful handshake. One reachable target can coexist with failed targets, including on a different IP family. Red reflects the endpoints tested. It can result from a link, route, filtering, VPN or upstream issue.
- **App connections** shows a short sample of visible TCP flows with public-address peers. Where available, it reports recent bytes sent and received. If macOS supplies only socket state, the view shows established connections and in-progress handshakes. An established socket alone gives no traffic measurement. The retransmissions section includes only processes with positive retransmitted-byte observations. Application packet loss, UDP/QUIC activity and application-level connection success are outside this sample's visibility.
- **Recently observed on LAN** shows IPs in passive IPv4 ARP and IPv6 neighbor caches on the identified active LAN interface. Caches can be stale and omit devices. A gateway mapping change compares recent unambiguous IPv4 observations on the same apparent interface, local link-layer address, subnet and gateway. Roaming, router failover or a different LAN can explain the change. The cache cannot establish poisoning or a man-in-the-middle attack.
- **IPv4 address assignment** appears only when the Mac has a link-local IPv4 address with a missing usable sampled IPv4 route. It is a clue to check address assignment and DHCP, not a DHCP health test.

The watch retains the most recent working sample, unresolved interruptions, eight completed interruptions and up to 120 timeline events. A new interruption can be shown while an earlier one remains unresolved. A newer local activity refresh after stopping updates the local readings and keeps earlier measured TCP and DNS results labelled with their check time. The watch keeps running through long sessions while the app is open. It samples when macOS lets the app run, so sleep and short interruptions can leave gaps. Starting a new watch replaces the old capture. Closing the app drops all capture and activity details. There are no diagnostic files, telemetry, packet captures, LAN scans, background services or automatic network changes.

## External connectivity checks

The checkbox starts selected. Starting with it selected requires confirmation for each watch. Uncheck it or select **Watch Without Checks** to use local observations alone. TCP attempts open and close a connection without sending application data.

| Check | Target |
| --- | --- |
| Cloudflare IPv4 | `1.1.1.1:443` |
| Google IPv4 | `8.8.8.8:443` |
| Cloudflare IPv6 | `[2606:4700:4700::1111]:443` |
| macOS system name lookup | `one.one.one.one` |

The TCP attempts and DNS lookup have a 2.5-second budget. The macOS resolver may answer from cache. The app makes no uploads. An already started sample may finish within a few seconds after stopping, and its result is discarded.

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
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -o build/network-sherlock-darwin-arm64 ./cmd/network-sherlock
CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -trimpath -o build/network-sherlock-darwin-amd64 ./cmd/network-sherlock
```

The dashboard's reading selection can be checked with Swift itself on macOS or Linux.

```sh
mkdir -p build
swiftc -parse-as-library macOS/Readings.swift tests/DashboardReadingsTests.swift -o build/dashboard-readings-tests
./build/dashboard-readings-tests
```

On macOS, `go run ./cmd/network-sherlock -inventory` exercises the manual snapshot. Use `-inventory -neighbor-state` to compare the previous `neighbor_state` JSON object from stdin. `-watch` reads a previous capture object from stdin, or starts a fresh capture on EOF. `-probe` opts the CLI into the named network tests. The GUI handles these details automatically.

## System references

- [macOS nettop(1) manual](https://keith.github.io/xcode-man-pages/nettop.1.html) documents the numeric, delta and CSV modes. Activity uses the second of two TCP samples and only attributes visible public-address flows. [Apple XNU's network statistics source](https://raw.githubusercontent.com/apple-oss-distributions/xnu/main/bsd/net/ntstat.c) identifies its per-flow retransmission counter as bytes.
- [macOS scutil(8) manual](https://keith.github.io/xcode-man-pages/scutil.8.html) describes the default DNS configuration and VPN service monitoring.
- [macOS arp(8)](https://keith.github.io/xcode-man-pages/arp.8.html) and [ndp(8)](https://keith.github.io/xcode-man-pages/ndp.8.html) describe numeric displays of cached neighbor mappings.

[Portmaster](https://github.com/safing/portmaster), [RustNet](https://github.com/domcyrus/rustnet), and [Tailscale netcheck](https://tailscale.com/docs/reference/tailscale-cli#netcheck) informed the design. Network Sherlock uses original source.
