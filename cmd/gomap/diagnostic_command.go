package gomap

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"time"
)

const diagnosticCommandTimeout = 2 * time.Second
const packageQueryTimeout = 5 * time.Second
const diagnosticOutputLimit = 16 * 1024

type diagnosticOutput struct{ buffer bytes.Buffer }

func (b *diagnosticOutput) Write(p []byte) (int, error) {
	if len(p) > diagnosticOutputLimit-b.buffer.Len() {
		return 0, fmt.Errorf("diagnostic command output exceeds limit")
	}
	return b.buffer.Write(p)
}

func runDiagnosticCommand(timeout time.Duration, name string, args ...string) ([]byte, []byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.WaitDelay = 100 * time.Millisecond
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	var out, stderr diagnosticOutput
	cmd.Stdout, cmd.Stderr = &out, &stderr
	err := cmd.Run()
	if ctx.Err() != nil {
		return out.buffer.Bytes(), stderr.buffer.Bytes(), ctx.Err()
	}
	return out.buffer.Bytes(), stderr.buffer.Bytes(), err
}
