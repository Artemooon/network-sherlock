package diagnostics

import (
	"bytes"
	"context"
	"encoding/base64"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const recentHandshakeSeconds = 180

// Locate only a locally installed system, Homebrew or MacPorts executable.
// Never consult PATH, private app bundles or arbitrary user-provided commands.
func trustedWireGuardTool() string {
	paths := []string{"/opt/homebrew/bin/wg", "/usr/local/bin/wg", "/opt/local/bin/wg", "/usr/bin/wg"}
	for _, path := range paths {
		resolved, err := filepath.EvalSymlinks(path)
		if err != nil || !allowedWGPath(resolved, paths) {
			continue
		}
		info, err := os.Stat(resolved)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 ||
			info.Mode().Perm()&0022 != 0 || info.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 {
			continue
		}
		owner, ok := info.Sys().(*syscall.Stat_t)
		if ok && (owner.Uid == 0 || owner.Uid == uint32(os.Geteuid())) {
			return resolved
		}
	}
	return ""
}

func allowedWGPath(path string, direct []string) bool {
	if slices.Contains(direct, path) {
		return true
	}
	for _, prefix := range []string{"/opt/homebrew/Cellar/wireguard-tools/", "/usr/local/Cellar/wireguard-tools/"} {
		if rest, ok := strings.CutPrefix(path, prefix); ok {
			parts := strings.Split(rest, "/")
			if len(parts) == 3 && parts[0] != "" && parts[1] == "bin" && parts[2] == "wg" {
				return true
			}
		}
	}
	return false
}

// Only the anonymized result may leave the WireGuard collector. Peer public
// identifiers and allowed prefixes exist transiently in this function.
type wireGuardReading struct {
	protocol bool
	peer     string
}

func readWireGuard(ctx context.Context, run runner, tool string, selected []routeLookup) map[string]wireGuardReading {
	if tool == "" {
		return nil
	}
	var candidates []routeLookup
	for _, lookup := range selected {
		if lookup.Status == "selected" && tunnelInterface(lookup.Interface) {
			candidates = append(candidates, lookup)
		}
	}
	if len(candidates) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	listing := run(ctx, tool, "show", "interfaces")
	if !wgOutputOK(listing) {
		return nil
	}
	interfaces := strings.Fields(listing.output)

	byInterface := make(map[string][]routeLookup)
	for _, candidate := range candidates {
		if slices.Contains(interfaces, candidate.Interface) {
			byInterface[candidate.Interface] = append(byInterface[candidate.Interface], candidate)
		}
	}
	if len(byInterface) == 0 {
		return nil
	}
	readings := make(map[string]wireGuardReading)
	var lock sync.Mutex
	var wg sync.WaitGroup
	for name, targets := range byInterface {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// Restrict invocations to the exact route interface and selectors
			// which cannot print private or preshared keys or endpoint addresses.
			before := run(ctx, tool, "show", name, "allowed-ips")
			handshakes := run(ctx, tool, "show", name, "latest-handshakes")
			after := run(ctx, tool, "show", name, "allowed-ips")
			allowed, parseOK := parseAllowedIPs(before.output)
			afterAllowed, afterOK := parseAllowedIPs(after.output)
			times, timesOK := parseHandshakes(handshakes.output)
			beforeOK := wgOutputOK(before) && parseOK
			listOK := wgOutputOK(after) && afterOK
			handshakeOK := wgOutputOK(handshakes) && timesOK
			// A listed UAPI socket alone is not a confirmed WireGuard
			// interface. Require one well-formed, nonempty peer response.
			identified := (beforeOK && len(allowed) > 0) ||
				(listOK && len(afterAllowed) > 0) || (handshakeOK && len(times) > 0)
			if !identified {
				return
			}
			stable := beforeOK && listOK && handshakeOK && reflect.DeepEqual(allowed, afterAllowed)
			now := time.Now().Unix()
			lock.Lock()
			defer lock.Unlock()
			for _, target := range targets {
				peer := "Peer telemetry unavailable"
				if destination, err := netip.ParseAddr(target.Target); stable && err == nil {
					peer = peerHandshakeEvidence(destination, allowed, times, now)
				}
				readings[target.Target] = wireGuardReading{protocol: true, peer: peer}
			}
		}()
	}
	wg.Wait()
	if len(readings) == 0 {
		return nil
	}

	// Do not keep interface or peer assertions if the exported interface
	// disappeared while collecting. The caller separately rechecks OS routes.
	final := run(ctx, tool, "show", "interfaces")
	if !wgOutputOK(final) {
		return nil
	}
	finalInterfaces := strings.Fields(final.output)
	for _, candidate := range candidates {
		if !slices.Contains(finalInterfaces, candidate.Interface) {
			delete(readings, candidate.Target)
		}
	}
	return readings
}

func wgOutputOK(result commandResult) bool {
	return result.ok && strings.TrimSpace(result.stderr) == ""
}

func validPeerIdentifier(key string) bool {
	decoded, err := base64.StdEncoding.Strict().DecodeString(key)
	return err == nil && len(decoded) == 32 && base64.StdEncoding.EncodeToString(decoded) == key &&
		!bytes.Equal(decoded, make([]byte, 32))
}

func parseAllowedIPs(raw string) (map[string][]netip.Prefix, bool) {
	allowed := make(map[string][]netip.Prefix)
	for _, line := range lines(raw) {
		fields := strings.Fields(strings.ReplaceAll(line, ",", " "))
		if len(fields) == 0 {
			continue
		}
		if len(fields) < 2 || !validPeerIdentifier(fields[0]) {
			return nil, false
		}
		key := fields[0]
		if _, exists := allowed[key]; exists {
			return nil, false
		}
		var prefixes []netip.Prefix
		if len(fields) != 2 || fields[1] != "(none)" {
			for _, field := range fields[1:] {
				prefix, err := netip.ParsePrefix(field)
				if err != nil || prefix.Addr().Zone() != "" {
					return nil, false
				}
				prefixes = append(prefixes, prefix.Masked())
			}
		}
		slices.SortFunc(prefixes, func(a, b netip.Prefix) int { return strings.Compare(a.String(), b.String()) })
		allowed[key] = slices.Compact(prefixes)
	}
	return allowed, true
}

func parseHandshakes(raw string) (map[string]int64, bool) {
	times := make(map[string]int64)
	for _, line := range lines(raw) {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if len(fields) != 2 || !validPeerIdentifier(fields[0]) {
			return nil, false
		}
		stamp, err := strconv.ParseInt(fields[1], 10, 64)
		if _, exists := times[fields[0]]; exists || err != nil || stamp < 0 {
			return nil, false
		}
		times[fields[0]] = stamp
	}
	return times, true
}

// Match the longest configured prefix for this destination. Counters or a
// handshake on a different peer cannot establish an authenticated match.
func peerHandshakeEvidence(target netip.Addr, allowed map[string][]netip.Prefix, times map[string]int64, now int64) string {
	best := -1
	match := ""
	ambiguous := false
	for key, prefixes := range allowed {
		for _, prefix := range prefixes {
			if !prefix.Contains(target) {
				continue
			}
			if prefix.Bits() > best {
				best, match, ambiguous = prefix.Bits(), key, false
			} else if prefix.Bits() == best && key != match {
				ambiguous = true
			}
		}
	}
	switch {
	case match == "":
		return "No configured peer matches this destination"
	case ambiguous:
		return "Matching peer is ambiguous"
	}
	stamp, ok := times[match]
	switch {
	case !ok || stamp < 0 || stamp > now:
		return "Matching peer handshake unavailable"
	case stamp == 0:
		return "No handshake reported for matching peer"
	case now-stamp > recentHandshakeSeconds:
		return "Matching peer handshake older than 3 min when sampled"
	default:
		return "Matching peer authenticated within 3 min when sampled"
	}
}
