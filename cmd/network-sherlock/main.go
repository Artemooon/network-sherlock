package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	"network-sherlock/internal/diagnostics"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := execute(ctx, os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

const maxStateBytes = 512 << 10

func execute(ctx context.Context, args []string, input io.Reader, output io.Writer) error {
	flags := flag.NewFlagSet("network-sherlock", flag.ContinueOnError)
	demo := flags.Bool("demo", false, "replay a synthetic sample without contacting the network")
	vpnDemo := flags.Bool("demo-vpn", false, "replay the extended VPN verification demo without contacting the network")
	watch := flags.Bool("watch", false, "take one watch sample, reading previous capture state as JSON on stdin")
	inventory := flags.Bool("inventory", false, "include observed process activity and passive LAN neighbors")
	neighborState := flags.Bool("neighbor-state", false, "read previous inventory neighbor state as JSON on stdin")
	inspectWG := flags.Bool("inspect-wg", false, "inspect exposed local WireGuard peer status and numeric matched endpoints in the local report; wg may remove stale local UAPI sockets")
	sites := flags.Bool("site-checks", false, "compare system DNS, route, TCP and TLS for github.com, www.google.com and www.wikipedia.org once per incident, plus tunnel-bound HTTP/3 HEAD to cloudflare-dns.com and dns.google")
	directTCP := flags.Bool("direct-tcp-check", false, "compare TCP on an identified physical IPv4 interface at first failure or on a manual report; may expose your public IP to the test endpoints")
	directDNS := flags.Bool("direct-dns-check", false, "test one fixed A question at the identified configured resolver during a measured incident")
	gatewayCheck := flags.Bool("local-gateway-check", false, "send one bound echo to an identified on-link private IPv4 gateway on failure and recovery of the IPv4 checks")
	probe := flags.Bool("probe", false, "connect once to 1.1.1.1:443, 8.8.8.8:443 and [2606:4700:4700::1111]:443 and look up one.one.one.one")
	mark := flags.Bool("mark-down", false, "record a user-observed interruption in this watch sample")
	markUp := flags.Bool("mark-up", false, "record a user-observed recovery from a manually marked outage")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	isDemo := *demo || *vpnDemo
	if flags.NArg() > 0 || (*demo && *vpnDemo) || (isDemo && (*probe || *mark || *markUp || *inventory || *inspectWG || *gatewayCheck || *directDNS || *sites || *directTCP)) || ((*gatewayCheck || *directDNS || *sites || *directTCP) && (!*watch || !*probe)) || ((*mark || *markUp) && !*watch) || (*mark && *markUp) || (*inventory && *watch) || (*neighborState && !*inventory) {
		return errors.New("invalid flag combination; run network-sherlock -help")
	}
	if !isDemo && runtime.GOOS != "darwin" {
		return errors.New("live diagnostics require macOS; use -demo for synthetic data")
	}
	var capture *diagnostics.Capture
	var previous diagnostics.NeighborState
	var destination any
	if *watch {
		capture = &diagnostics.Capture{}
		destination = capture
	}
	if *neighborState {
		destination = &previous
	}
	if destination != nil {
		// A helper may still be waiting for the GUI's stdin state when
		// Stop sends SIGTERM. Do not let a blocked pipe delay cancellation.
		type stateRead struct {
			data []byte
			err  error
		}
		result := make(chan stateRead, 1)
		go func() {
			data, err := io.ReadAll(io.LimitReader(input, maxStateBytes+1))
			result <- stateRead{data, err}
		}()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case read := <-result:
			if read.err != nil || len(read.data) > maxStateBytes {
				return errors.New("could not read bounded capture state")
			}
			if len(read.data) > 0 && json.Unmarshal(read.data, destination) != nil {
				return errors.New("invalid capture state")
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	var report diagnostics.Report
	if isDemo {
		var err error
		if *vpnDemo {
			report, err = diagnostics.DemoVPN(capture)
		} else {
			report, err = diagnostics.Demo(capture)
		}
		if err != nil {
			return err
		}
	} else {
		sampleCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
		defer cancel()
		report = diagnostics.Collect(sampleCtx, *inventory, *probe, *inspectWG, *gatewayCheck, *directDNS, *sites, *directTCP, capture, *mark)
		if err := ctx.Err(); err != nil {
			return err
		}
		if *neighborState {
			diagnostics.NoteGatewayChange(&report, previous)
		}
		if *markUp {
			if finding, ok := capture.MarkRecovered(report.At); ok {
				report.Findings = []diagnostics.Finding{finding}
			}
		}
	}
	encoder := json.NewEncoder(output)
	encoder.SetEscapeHTML(false)
	return encoder.Encode(report)
}
