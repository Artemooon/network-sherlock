#!/usr/bin/env bash
set -euo pipefail

if [[ "$(uname -s)" != Darwin ]]; then
  echo "Building the SwiftUI app requires macOS and the Apple macOS SDK." >&2
  exit 1
fi

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
command -v go >/dev/null || { echo "Install Go 1.26.12 or later." >&2; exit 1; }
sdk="$(xcrun --sdk macosx --show-sdk-path)"
arch="${1:-$(uname -m)}"
case "$arch" in
  arm64|x86_64) architectures=("$arch") ;;
  universal) architectures=(arm64 x86_64) ;;
  *) echo "Usage: $0 [arm64|x86_64|universal]" >&2; exit 2 ;;
esac

out="$root/build/macos-$arch"
mkdir -p "$out"
stage="$(mktemp -d "$out/.stage.XXXXXX")"
trap 'rm -rf "$stage"' EXIT
stagedApp="$stage/Network Sherlock.app"
macOS="$stagedApp/Contents/MacOS"
mkdir -p "$macOS"
cp "$root/macOS/Info.plist" "$stagedApp/Contents/Info.plist"
plutil -lint "$stagedApp/Contents/Info.plist"

for cpu in "${architectures[@]}"; do
  goarch="$cpu"
  if [[ "$cpu" = x86_64 ]]; then goarch=amd64; fi
  CGO_ENABLED=0 GOOS=darwin GOARCH="$goarch" go build -trimpath \
    -o "$stage/helper-$cpu" ./cmd/network-sherlock
  xcrun --sdk macosx swiftc -swift-version 5 -parse-as-library -O \
    -target "$cpu-apple-macosx13.0" -sdk "$sdk" "$root/macOS/NetworkSherlock.swift" "$root/macOS/Dashboard.swift" "$root/macOS/Readings.swift" "$root/macOS/Helper.swift" \
    -o "$stage/gui-$cpu"
done

if [[ "$arch" = universal ]]; then
  xcrun lipo -create "$stage/helper-arm64" "$stage/helper-x86_64" -output "$macOS/network-sherlock"
  xcrun lipo -create "$stage/gui-arm64" "$stage/gui-x86_64" -output "$macOS/NetworkSherlock"
else
  mv "$stage/helper-$arch" "$macOS/network-sherlock"
  mv "$stage/gui-$arch" "$macOS/NetworkSherlock"
fi

chmod +x "$macOS/network-sherlock" "$macOS/NetworkSherlock"
codesign --force --sign - "$macOS/network-sherlock"
codesign --force --sign - "$stagedApp"
codesign --verify --deep --strict "$stagedApp"
if [[ "$arch" = universal || "$arch" = "$(uname -m)" ]]; then
  "$macOS/network-sherlock" -demo >/dev/null
fi

app="$out/Network Sherlock.app"
if [[ -e "$app" ]]; then mv "$app" "$stage/previous.app"; fi
if ! mv "$stagedApp" "$app"; then
  if [[ -e "$stage/previous.app" ]]; then mv "$stage/previous.app" "$app"; fi
  exit 1
fi
printf '%s\n' "$app"
