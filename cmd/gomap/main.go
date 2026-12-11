package gomap

import (
	"errors"
	"fmt"
	"os"

	"github.com/NexusFireMan/gomap/v2/pkg/app"
	"github.com/NexusFireMan/gomap/v2/pkg/output"
)

func Run() {
	opts, err := ParseCLIOptions(os.Args[1:])
	if err != nil {
		if errors.Is(err, errHelp) {
			os.Exit(0)
		}
		if errors.Is(err, errUsage) {
			os.Exit(1)
		}
		fmt.Fprintf(os.Stderr, "%s\n", output.StatusError(err.Error()))
		os.Exit(1)
	}

	if opts.VersionFlag {
		PrintVersion()
		os.Exit(0)
	}

	if opts.RemoveFlag {
		if err := RemoveGomap(); err != nil {
			fmt.Printf("%s\n", output.StatusError(fmt.Sprintf("Removal failed: %v", err)))
			os.Exit(1)
		}
		os.Exit(0)
	}

	if opts.DoctorFlag {
		if err := RunDoctor(); err != nil {
			fmt.Printf("%s\n", output.StatusError(fmt.Sprintf("Doctor failed: %v", err)))
			os.Exit(1)
		}
		os.Exit(0)
	}

	if opts.UpdateFlag {
		if err := CheckUpdate(); err != nil {
			fmt.Printf("%s\n", output.StatusError(fmt.Sprintf("Update failed: %v", err)))
			PrintUpdateInfo()
			os.Exit(1)
		}
		os.Exit(0)
	}

	version, commit, date := EffectiveBuildInfo()
	req := app.ScanRequest{
		Mobile:           opts.Mobile,
		GlobalRateSet:    opts.GlobalRateSet,
		Build:            output.BuildInfo{Version: version, Commit: commit, Date: date},
		Target:           opts.Host,
		PortsFlag:        opts.PortsFlag,
		ScanType:         opts.ScanType,
		UDP:              opts.UDPFlag,
		ExcludePorts:     opts.ExcludePorts,
		TopPorts:         opts.TopPorts,
		Rate:             opts.Rate,
		GlobalRate:       opts.GlobalRate,
		MaxHosts:         opts.MaxHosts,
		ServiceDetect:    opts.ServiceFlag,
		DeepVersion:      opts.DeepVersionFlag,
		Exhaustive:       opts.ExhaustiveFlag,
		GhostMode:        opts.GhostFlag,
		NoDiscovery:      opts.NoDiscovery,
		Format:           opts.FormatFlag,
		OutputPath:       opts.OutPath,
		TimeoutMS:        opts.TimeoutMS,
		Workers:          opts.Workers,
		Retries:          opts.Retries,
		AutomaticRetries: automaticTCPVerification(opts),
		RecoverTimeouts:  opts.RecoverTimeouts,
		BackoffMS:        opts.BackoffMS,
		MaxTimeoutMS:     opts.MaxTimeoutMS,
		AdaptiveTimeout:  opts.AdaptiveTimeout,
		Details:          opts.DetailsFlag,
		Stream:           opts.Stream,
		Quiet:            opts.Quiet,
		RandomAgent:      opts.RandomAgent,
		RandomIP:         opts.RandomIP,
		SourceInterface:  opts.SourceInterface,
		SourceIPs:        opts.SourceIPs,
		HostConfig:       opts.HostConfig,
		CaptureUnknown:   opts.CaptureUnknown,
		EvidenceBytes:    opts.EvidenceBytes,
		SNMPConfig:       opts.SNMPConfig,
	}
	if req.Format == "text" && !req.Quiet {
		if req.Mobile {
			output.PrintMobileBanner(version)
		} else {
			output.PrintBanner()
		}
	}

	if err := app.ExecuteScan(req); err != nil {
		fmt.Fprintf(os.Stderr, "%s\n", output.StatusError(err.Error()))
		os.Exit(1)
	}
}
