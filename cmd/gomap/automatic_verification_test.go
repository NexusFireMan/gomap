package gomap

import "testing"

func TestAutomaticVerificationCLIOptOuts(t *testing.T) {
	for _, tt := range []struct {
		args []string
		want bool
	}{
		{[]string{}, true}, {[]string{"--retries=0"}, false}, {[]string{"--retries=1"}, false},
		{[]string{"--adaptive-timeout=false"}, false}, {[]string{"--mobile"}, false},
		{[]string{"-g"}, false}, {[]string{"-u"}, false},
		{[]string{"--scan-type=syn"}, false}, {[]string{"--recover-timeouts"}, false},
		{[]string{"--random-ip", "-s"}, false},
	} {
		opts, err := ParseCLIOptions(append(tt.args, "127.0.0.1"))
		if err != nil || automaticTCPVerification(opts) != tt.want {
			t.Fatalf("%q: opts=%+v err=%v", tt.args, opts, err)
		}
	}
}
