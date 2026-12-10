# Network Sherlock

GUI Application to analyze the state of the network and clearly understand what is happening

Network Sherlock is a local-first macOS app for diagnosing internet access that drops after a period of normal use. Its SwiftUI window runs a small Go helper on demand and keeps capture evidence in memory.

## Watch an intermittent outage

1. Open **Outage watch** while your connection works. Select **Start Watching** and wait for a working baseline.
2. Use the apps or make the connections that usually precede the outage. If internet access drops, select **Mark Internet Down** to take an immediate sample. Watching also looks for failures automatically every 15 seconds.
3. Read **First-failure evidence** for the observed change, its timing and possible causes. Let the watch continue if you want to see whether the affected signals recover. If you marked an interruption and the app could not isolate it, select **Mark Recovered** when access returns. Select **Stop Watching** to end the capture. A capture stops after one hour or when the app closes.
4. Use **Network snapshot → Refresh Snapshot** for point-in-time details about process sockets, listeners, passive ARP/NDP caches, routes and resolver settings. The watch avoids socket and neighbor collection on its timed path.

Start with **Replay Synthetic Demo** to see a working connection, a system name lookup failure during a simulated tunnel route and resolver change, and recovery. The same classifier processes the demo and live samples.

### External connectivity checks

Checks are off by default and require confirmation for each live capture. With consent, a sample makes one TCP connection attempt per fixed endpoint and closes established connections without sending application data.

| Check | Target |
| --- | --- |
| Cloudflare IPv4 | `1.1.1.1:443` |
| Google IPv4 | `8.8.8.8:443` |
| Cloudflare IPv6 | `[2606:4700:4700::1111]:443` |
| macOS system name lookup | `one.one.one.one` |

The TCP tests are limited to 2.5 seconds and report handshake timing. The macOS resolver chooses how to serve the system lookup, which may come from cache. With checks off, the app can show local link or route loss and configuration changes. Internet reachability, latency and DNS-only failure remain untested. An already started sample may finish within a few seconds after you stop. Its result is discarded.

## Build the macOS app

Use macOS 13 or newer, the Xcode Command Line Tools or Xcode with a macOS SDK, and Go 1.23 or newer. The app has no third-party runtime dependencies.

```sh
./scripts/build-macos.sh
open "build/macos-$(uname -m)/Network Sherlock.app"
```

Pass `universal` to build for both Apple silicon and Intel, or pass `arm64` or `x86_64` for one architecture. The script creates an ad-hoc-signed app for local use. Developer ID signing and notarization for distribution are separate.

The Go helper and fixtures can run on other development platforms.

```sh
go test ./...
go vet ./...
go run ./cmd/network-sherlock -demo
mkdir -p build
go build -o build/network-sherlock ./cmd/network-sherlock
./scripts/smoke-demo.sh build/network-sherlock
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -o build/network-sherlock-darwin-arm64 ./cmd/network-sherlock
CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -trimpath -o build/network-sherlock-darwin-amd64 ./cmd/network-sherlock
```

On macOS, `go run ./cmd/network-sherlock -inventory` exercises the snapshot helper. `-watch` reads the previous capture object from stdin, or starts a fresh capture on EOF. Pass `-probe` only to run the named remote tests. GUI users can leave capture management to the app.

## How evidence is interpreted

- **Link loss.** A previously active physical interface becomes inactive or disappears while a route that used it becomes unusable. Roaming, switching networks, Wi-Fi association, a disconnected cable or a router issue can cause this sequence.
- **Route loss or change.** Numeric, read-only kernel lookups sample IPv4 and IPv6 destinations. Loss of a previously selected route can indicate an interface, gateway, DHCP or VPN routing problem. A route or gateway change is also tracked when there is no observed failure. Other destinations, application VPN policies and address families can behave differently. Split tunneling can be intentional.
- **Name resolution failure.** Direct TCP success alongside a failed or timed-out system lookup suggests a resolver problem or a name-specific issue. DNS settings alone do not establish where traffic went.
- **Direct reachability loss.** Two previously working TCP targets must fail across two samples while the kernel still selects routes to them. This can reflect the local gateway, VPN, filtering, a captive portal, the ISP, or endpoint failure. Timed samples can miss shorter interruptions.
- **Visible sockets and neighbors.** Socket coverage depends on macOS permissions and timing. A wildcard bind describes local binding scope. ARP and NDP records are passive and can appear, expire or change during ordinary network activity. An app's connection load or an observed neighbor does not establish a failure cause or evidence of compromise.

The watch compares each sample with the most recent working sample. It retains the current interruption, eight completed interruptions, up to 120 timeline events and the latest readable details for the current capture. Failed collectors leave individual signals unavailable. Starting another watch replaces the previous watch. Closing the app clears capture and snapshot details. The app has no diagnostic files, telemetry, packet capture, traffic interception, background daemon, or automatic changes to network settings. Raw IP addresses, process names and neighbor addresses can appear in the manual snapshot while it is open.

## Project references

- [Portmaster](https://github.com/safing/portmaster) informed per-process visibility and a local-first approach.
- [RustNet](https://github.com/domcyrus/rustnet) informed the socket and TCP state views.
- [Tailscale netcheck](https://tailscale.com/docs/reference/tailscale-cli#netcheck) informed the separation of reachability, latency and protocol signals.

Network Sherlock uses original code and the system facilities shipped with macOS.
