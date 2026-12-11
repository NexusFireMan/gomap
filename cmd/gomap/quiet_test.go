package gomap

import "testing"

func TestCLIQuietAliases(t *testing.T) {
	for _, args := range [][]string{
		{"-q", "127.0.0.1"}, {"127.0.0.1", "--quiet"},
		{"-q", "--stream", "-s", "127.0.0.1"}, {"--quiet", "--json", "127.0.0.1"},
	} {
		opts, err := ParseCLIOptions(args)
		if err != nil || !opts.Quiet {
			t.Fatalf("args=%q opts=%+v err=%v", args, opts, err)
		}
	}
	opts, err := ParseCLIOptions([]string{"--quiet=false", "127.0.0.1"})
	if err != nil || opts.Quiet {
		t.Fatalf("explicit false: %+v %v", opts, err)
	}
}
