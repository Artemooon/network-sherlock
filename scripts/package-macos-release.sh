#!/usr/bin/env bash
set -euo pipefail

if [[ "$(uname -s)" != Darwin ]]; then
  echo "Packaging the universal app requires macOS and the Apple macOS SDK." >&2
  exit 1
fi

if [[ $# -gt 1 ]]; then
  echo "Usage: $0 [major.minor.patch]" >&2
  exit 2
fi
version="${1:-}"
if [[ -n "$version" && ! "$version" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]; then
  echo "Expected a version in major.minor.patch format." >&2
  exit 2
fi

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
./scripts/build-macos.sh universal
mkdir -p build/release
stage="$(mktemp -d "$root/build/.release.XXXXXX")"
trap 'rm -rf "$stage"' EXIT
app="$stage/Network Sherlock.app"
ditto "build/macos-universal/Network Sherlock.app" "$app"
bin="$app/Contents/MacOS"
notices="$app/Contents/Resources/Notices"
mkdir -p "$notices/Network Sherlock" "$notices/Go" "$notices/Modules"
cp LICENSE "$notices/Network Sherlock/LICENSE"
goroot="$(go env GOROOT)"
cp "$goroot/LICENSE" "$goroot/PATENTS" "$notices/Go/"

# Preserve notices from Go's bundled libraries and the exact modules linked
# into either slice. Fail if a newly linked module has no recognized license.
copy_notices() {
  local source="$1" dest="$2" path relative
  find "$source" -type f \( -iname 'license*' -o -iname 'copying*' -o -iname 'notice*' -o -name PATENTS \) > "$stage/notice-paths"
  while IFS= read -r path; do
    relative="${path#"$source"/}"
    mkdir -p "$dest/$(dirname "$relative")"
    cp "$path" "$dest/$relative"
  done < "$stage/notice-paths"
}
copy_notices "$goroot/src/vendor" "$notices/Go/vendor"
for executable in "$bin/NetworkSherlock" "$bin/network-sherlock"; do
  xcrun lipo "$executable" -verify_arch arm64 x86_64
done
for arch in arm64 x86_64; do
  xcrun lipo "$bin/network-sherlock" -thin "$arch" -output "$stage/helper-$arch"
  go version -m "$stage/helper-$arch" | awk '
    $1 == "=>" { print "Unexpected replacement module" > "/dev/stderr"; exit 1 }
    $1 == "dep" { print $2, $3 }
  ' >> "$stage/modules"
done
sort -u "$stage/modules" > "$stage/linked-modules"
while read -r module version_linked; do
  source="$(go list -m -f '{{.Dir}}' "$module@$version_linked")"
  dest="$notices/Modules/$module@$version_linked"
  test -d "$source"
  copy_notices "$source" "$dest"
  find "$dest" -maxdepth 1 -type f \( -iname 'license*' -o -iname 'copying*' \) > "$stage/module-license"
  if [[ ! -s "$stage/module-license" ]]; then
    echo "Missing license for $module@$version_linked" >&2
    exit 1
  fi
done < "$stage/linked-modules"

if [[ -n "$version" ]]; then
  /usr/libexec/PlistBuddy -c "Set :CFBundleShortVersionString $version" "$app/Contents/Info.plist"
fi
codesign --force --sign - "$app"
codesign --verify --deep --strict "$app"
for item in "$app" "$bin/network-sherlock"; do
  signature="$(codesign -dv --verbose=4 "$item" 2>&1)"
  grep -qx 'Signature=adhoc' <<< "$signature"
done
./scripts/smoke-demo.sh "$bin/network-sherlock"

zip="Network-Sherlock-macOS-universal.zip"
ditto -c -k --sequesterRsrc --keepParent "$app" "$stage/$zip"
ditto -x -k "$stage/$zip" "$stage/extracted"
codesign --verify --deep --strict "$stage/extracted/Network Sherlock.app"
(
  cd "$stage"
  shasum -a 256 "$zip" > "$zip.sha256"
  shasum -a 256 -c "$zip.sha256"
)
mv "$stage/$zip" "$stage/$zip.sha256" build/release/
