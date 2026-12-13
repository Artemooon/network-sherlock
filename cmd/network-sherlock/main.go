package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"time"

	"network-sherlock/internal/diagnostics"
)

func main() {
	if err := execute(os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

const maxStateBytes = 512 << 10

func execute(args []string, input io.Reader, output io.Writer) error {
	flags := flag.NewFlagSet("network-sherlock", flag.ContinueOnError)
	demo := flags.Bool("demo", false, "replay a synthetic sample without contacting the network")
	watch := flags.Bool("watch", false, "take one watch sample, reading previous capture state as JSON on stdin")
	inventory := flags.Bool("inventory", false, "include observed process activity and passive LAN neighbors")
	neighborState := flags.Bool("neighbor-state", false, "read previous inventory neighbor state as JSON on stdin")
	probe := flags.Bool("probe", false, "connect once to 1.1.1.1:443, 8.8.8.8:443 and [2606:4700:4700::1111]:443 and look up one.one.one.one")
	mark := flags.Bool("mark-down", false, "record a user-observed interruption in this watch sample")
	markUp := flags.Bool("mark-up", false, "record a user-observed recovery from a manually marked outage")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() > 0 || (*demo && (*probe || *mark || *markUp || *inventory)) || ((*mark || *markUp) && !*watch) || (*mark && *markUp) || (*inventory && *watch) || (*neighborState && !*inventory) {
		return errors.New("invalid flag combination; run network-sherlock -help")
	}
	if !*demo && runtime.GOOS != "darwin" {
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
		state, err := io.ReadAll(io.LimitReader(input, maxStateBytes+1))
		if err != nil || len(state) > maxStateBytes {
			return errors.New("could not read bounded capture state")
		}
		if len(state) > 0 && json.Unmarshal(state, destination) != nil {
			return errors.New("invalid capture state")
		}
	}
	var report diagnostics.Report
	if *demo {
		var err error
		report, err = diagnostics.Demo(capture)
		if err != nil {
			return err
		}
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		report = diagnostics.Collect(ctx, *inventory, *probe, capture, *mark)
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
