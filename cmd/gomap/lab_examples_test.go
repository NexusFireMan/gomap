package gomap

import "testing"

func TestAuthorizedLabExampleCommandsParse(t *testing.T) {
	for _, args := range [][]string{
		{"-s", "--workers", "16", "--timeout", "1000", "--adaptive-timeout=false", "--retries", "0", "--rate", "25", "--global-rate", "50", "-p", "21,22,80,135,139,445,3306,3389,5985", "10.0.11.6,10.0.11.9"},
		{"-s", "--top-ports", "100", "--max-hosts", "16", "--workers", "8", "--global-rate", "20", "--rate", "20", "--timeout", "1000", "--adaptive-timeout=false", "--retries", "0", "--format", "json", "--out", "lab-cidr.json", "10.0.11.0/24"},
		{"-u", "-s", "-p", "53,123,161", "--workers", "4", "--timeout", "750", "--retries", "0", "--global-rate", "10", "--format", "json", "--out", "lab-udp.json", "10.0.11.9"},
	} {
		opts, err := ParseCLIOptions(args)
		if err != nil {
			t.Fatalf("documented example rejected: %v: %v", args, err)
		}
		if opts.Workers <= 0 || opts.GlobalRate <= 0 || opts.TimeoutMS <= 0 || !opts.RetriesSet || opts.Retries != 0 || automaticTCPVerification(opts) {
			t.Fatalf("example lost explicit scope/pacing/timeout policy: %+v", opts)
		}
	}
}
