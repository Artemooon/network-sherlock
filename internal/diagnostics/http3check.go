package diagnostics

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// These public resolver frontends share the exact numeric IPv4 targets
// already observed by the watch. HEAD /dns-query sends no DNS question.
var http3Targets = []string{"cloudflare-dns.com", "dns.google"}

type HTTP3Check struct {
	Host   string
	State  string
	Detail string
}

// Recheck both ordinary destination routes and the interface immediately
// before opening a scope-bound socket. A service listed as absent can
// still have a private tunnel, so only positively observed matching
// tunnel routes qualify. Physical, split and ambiguous paths are skipped.
func selectedUDPTunnel(ctx context.Context, run runner, window vpnWindow, service vpnService) (string, string) {
	if service.status != "connected" && service.status != "none" {
		return "", "VPN service state is unavailable or changing"
	}
	iface := window.after.lookup(probeHost(ipv4Checks[0])).Interface
	if !tunnelInterface(iface) || len(window.after.addresses[iface]) == 0 || !matchedProbeInterface(window, iface) {
		return "", "Both IPv4 routes must match one stable tunnel interface"
	}
	fresh := observeRoutes(ctx, run, false)
	if !matchedProbeInterface(vpnWindow{before: window.after, after: fresh}, iface) {
		return "", "Selected tunnel route changed or could not be rechecked"
	}
	command := run(ctx, "/usr/sbin/scutil", "--nc", "list")
	if !command.ok || strings.TrimSpace(command.stderr) != "" ||
		observedVPNService(command.output).status != service.status || ctx.Err() != nil {
		return "", "VPN service state changed or could not be rechecked"
	}
	return iface, ""
}

func collectHTTP3(ctx context.Context, run runner, window vpnWindow, service vpnService) []HTTP3Check {
	ctx, cancel := context.WithTimeout(ctx, 2300*time.Millisecond)
	defer cancel()
	results := make([]HTTP3Check, len(http3Targets))
	iface, reason := selectedUDPTunnel(ctx, run, window, service)
	if iface == "" {
		for i, host := range http3Targets {
			results[i] = HTTP3Check{Host: host, State: "Not tested", Detail: reason}
		}
		return results
	}
	var group sync.WaitGroup
	for i, host := range http3Targets {
		group.Go(func() {
			address := &net.UDPAddr{IP: net.ParseIP(probeHost(ipv4Checks[i])).To4(), Port: 443}
			state, detail := scopedHTTP3Head(ctx, host, iface, address)
			results[i] = HTTP3Check{Host: host, State: state, Detail: detail}
		})
	}
	group.Wait()
	return results
}

func scopedHTTP3Head(ctx context.Context, host, iface string, address *net.UDPAddr) (string, string) {
	if !tunnelInterface(iface) || ctx.Err() != nil {
		return "Not tested", "Tunnel binding or sample time unavailable"
	}
	dialer, ok := resolverDialer(iface)
	if !ok || dialer.Control == nil {
		return "Not tested", "Tunnel socket binding unavailable"
	}
	listen := net.ListenConfig{Control: dialer.Control}
	socket, err := listen.ListenPacket(ctx, "udp4", "0.0.0.0:0")
	if err != nil {
		return "Not tested", "Could not open a tunnel-bound UDP socket"
	}
	defer socket.Close()
	return http3Head(ctx, host, socket, address)
}

func http3Head(ctx context.Context, host string, socket net.PacketConn, address *net.UDPAddr) (string, string) {
	if ctx.Err() != nil {
		return "Not tested", "Sample budget elapsed before QUIC"
	}
	// Restrict quic-go to PacketConn methods. Exposing UDPConn's OOB
	// methods could allow IP_PKTINFO to override Darwin's IP_BOUND_IF.
	packet := struct{ net.PacketConn }{socket}
	conn, err := quic.Dial(ctx, packet, address, &tls.Config{
		ServerName: host, NextProtos: []string{http3.NextProtoH3}, MinVersion: tls.VersionTLS13,
	}, &quic.Config{Versions: []quic.Version{quic.Version1}})
	if err != nil {
		return http3Error(ctx, err, "QUIC handshake")
	}
	defer conn.CloseWithError(0, "")
	if ctx.Err() != nil {
		return http3Error(ctx, ctx.Err(), "HTTP/3 response")
	}
	transport := http3.Transport{MaxResponseHeaderBytes: 16 << 10, DisableCompression: true}
	client := transport.NewClientConn(conn)
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, "https://"+host+"/dns-query", nil)
	if err != nil {
		return "Unavailable", "Could not prepare request"
	}
	response, err := client.RoundTrip(req)
	if err != nil {
		return http3Error(ctx, err, "HTTP/3 response")
	}
	defer response.Body.Close()
	return "Responded", fmt.Sprintf("HTTP/3 status %d", response.StatusCode)
}

func http3Error(ctx context.Context, err error, stage string) (string, string) {
	var networkError net.Error
	switch {
	case errors.Is(ctx.Err(), context.Canceled) || errors.Is(err, context.Canceled):
		return "Canceled", stage
	case errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) ||
		(errors.As(err, &networkError) && networkError.Timeout()):
		return "Timed out", stage
	default:
		return "Error", stage
	}
}

func udpRows(s Sample) []Row {
	var rows []Row
	for _, result := range s.HTTP3 {
		rows = append(rows, Row{"HTTP/3 · " + result.Host, result.State + " · " + result.Detail})
	}
	return rows
}

func udpSummary(s Sample) string {
	var parts []string
	if len(s.HTTP3) != 0 {
		count := 0
		for _, result := range s.HTTP3 {
			if result.State == "Responded" {
				count++
			}
		}
		switch {
		case count > 0:
			parts = append(parts, fmt.Sprintf("HTTP/3 replied %d/%d", count, len(s.HTTP3)))
		case slices.ContainsFunc(s.HTTP3, func(r HTTP3Check) bool { return r.State == "Timed out" }):
			parts = append(parts, "HTTP/3 timed out")
		case slices.ContainsFunc(s.HTTP3, func(r HTTP3Check) bool { return r.State == "Error" }):
			parts = append(parts, "HTTP/3 error")
		case slices.ContainsFunc(s.HTTP3, func(r HTTP3Check) bool { return r.State == "Not tested" }):
			parts = append(parts, "HTTP/3 not tested")
		default:
			parts = append(parts, "HTTP/3 unavailable")
		}
	}
	if s.Resolver != nil && s.Resolver.UDPResponded {
		parts = append(parts, "resolver replied over UDP")
	} else if s.Resolver != nil && strings.HasPrefix(s.Resolver.Direct, "timed out") {
		parts = append(parts, "resolver UDP timed out")
	} else if s.Resolver != nil && strings.HasPrefix(s.Resolver.Direct, "skipped") {
		parts = append(parts, "resolver UDP not tested")
	} else if s.Resolver != nil && s.Resolver.Direct != "" && s.Resolver.Direct != "off" &&
		!strings.HasPrefix(s.Resolver.Direct, "not sampled") {
		parts = append(parts, "resolver UDP unavailable")
	}
	if len(parts) == 0 {
		return "Not tested in this sample"
	}
	return strings.Join(parts, " · ")
}

// Each transport colors only its own row. A mix of replies and measured
// failures remains neutral and is explained by the summary and probe rows.
func udpState(s Sample) string {
	replied := s.Resolver != nil && s.Resolver.UDPResponded
	failed := s.Resolver != nil && strings.HasPrefix(s.Resolver.Direct, "timed out")
	for _, check := range s.HTTP3 {
		replied = replied || check.State == "Responded"
		failed = failed || check.State == "Timed out" || check.State == "Error"
	}
	switch {
	case replied && !failed:
		return "good"
	case failed && !replied:
		return "bad"
	default:
		return "neutral"
	}
}
