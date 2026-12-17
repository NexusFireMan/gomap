//go:build linux

package scanner

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Original namespace descriptors survive unshare; /proc/1/ns may be unreadable
// inside an unprivileged user namespace. Neither env values nor root alone
// establish isolation.
func nativeNamespaceProof(original *os.File, current string, kind int) error {
	var stat unix.Statfs_t
	if err := unix.Fstatfs(int(original.Fd()), &stat); err != nil {
		return err
	}
	if stat.Type != unix.NSFS_MAGIC {
		return errors.New("original descriptor is not a namespace")
	}
	typ, err := unix.IoctlRetInt(int(original.Fd()), unix.NS_GET_NSTYPE)
	if err != nil || typ != kind {
		return errors.New("original descriptor has the wrong namespace type")
	}
	before, err := original.Stat()
	if err != nil {
		return err
	}
	after, err := os.Stat(current)
	if err != nil {
		return err
	}
	if os.SameFile(before, after) {
		return errors.New("namespace has not changed")
	}
	return nil
}

func nativeNamespaceFiles(t *testing.T, inherited bool) []*os.File {
	t.Helper()
	paths := []string{"/proc/self/ns/net", "/proc/self/ns/user"}
	if inherited {
		paths = []string{"/proc/self/fd/3", "/proc/self/fd/4"}
	}
	var files []*os.File
	for _, path := range paths {
		file, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = file.Close() })
		files = append(files, file)
	}
	return files
}

func enterNativeNamespace(t *testing.T) bool {
	t.Helper()
	if os.Getenv("GOMAP_RUN_ISOLATED_TESTS") != "1" {
		t.Skip("opt-in disconnected Linux user/network namespace test")
	}
	if os.Getenv("GOMAP_NATIVE_LAB_CHILD") != "1" {
		files := nativeNamespaceFiles(t, false)
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "unshare", "-Urn", "--", os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v", "-test.timeout=40s")
		cmd.ExtraFiles = files
		cmd.Env = append(os.Environ(), "GOMAP_NATIVE_LAB_CHILD=1")
		output, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("isolated native lab failed (no host-network fallback): %v: %s", err, output)
		}
		t.Logf("disconnected kernel fixture:\n%s", output)
		return false
	}
	files := nativeNamespaceFiles(t, true)
	for i, item := range []struct {
		path string
		kind int
	}{{"/proc/self/ns/net", unix.CLONE_NEWNET}, {"/proc/self/ns/user", unix.CLONE_NEWUSER}} {
		if err := nativeNamespaceProof(files[i], item.path, item.kind); err != nil {
			t.Fatalf("refusing native lab without namespace isolation: %v", err)
		}
	}
	interfaces, err := net.Interfaces()
	if err != nil || len(interfaces) != 1 || interfaces[0].Name != "lo" || interfaces[0].Flags&net.FlagLoopback == 0 {
		t.Fatal("requires loopback as the only interface")
	}
	routes, err := netlink.RouteList(nil, netlink.FAMILY_ALL)
	if err != nil || len(routes) != 0 {
		t.Fatalf("requires an empty main routing table: %v %v", routes, err)
	}
	link, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(link); err != nil {
		t.Fatal(err)
	}
	return true
}

func TestNativeNamespaceProofRejectsUnsafeDescriptors(t *testing.T) {
	file, err := os.CreateTemp(t.TempDir(), "not-a-namespace")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	if err := nativeNamespaceProof(file, "/proc/self/ns/net", unix.CLONE_NEWNET); err == nil {
		t.Fatal("ordinary file accepted as an isolation proof")
	}
	files := nativeNamespaceFiles(t, false)
	if err := nativeNamespaceProof(files[0], "/proc/self/ns/net", unix.CLONE_NEWNET); err == nil {
		t.Fatal("unchanged network namespace accepted")
	}
	if err := nativeNamespaceProof(files[1], "/proc/self/ns/user", unix.CLONE_NEWNET); err == nil {
		t.Fatal("user namespace accepted as a network namespace")
	}
}

func TestNativeNamespaceLauncherRejectsForgedChildMode(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestIsolatedNativeSYN$")
	cmd.ExtraFiles = nativeNamespaceFiles(t, false)
	cmd.Env = append(os.Environ(), "GOMAP_RUN_ISOLATED_TESTS=1", "GOMAP_NATIVE_LAB_CHILD=1")
	output, err := cmd.CombinedOutput()
	if ctx.Err() != nil || err == nil || !bytes.Contains(output, []byte("namespace has not changed")) {
		t.Fatalf("forged child mode did not fail before native operations: %v %s", err, output)
	}
}

func TestIsolatedNativeSYN(t *testing.T) {
	if !enterNativeNamespace(t) {
		return
	}
	var listeners []*net.TCPListener
	for _, port := range []int{15001, 15003} {
		listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = listener.Close() })
		listeners = append(listeners, listener)
	}
	for _, port := range []int{15002, 15004} {
		conn, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
		if conn != nil {
			_ = conn.Close()
		}
		if !errors.Is(err, syscall.ECONNREFUSED) {
			t.Fatalf("closed fixture not refused: %v", err)
		}
	}
	before, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	ports := []int{15004, 15003, 15001, 15002, 15001}
	for _, cfg := range []SYNConfig{{}, {Rate: 100, Retries: 1, AttemptLimiter: NewAttemptLimiter(200)}} {
		for range 3 {
			got, err := DiscoverOpenPortsSYN("127.0.0.1", ports, cfg)
			if err != nil || !slices.Equal(got, []int{15001, 15003}) {
				t.Fatalf("kernel SYN-ACK/RST classification: ports=%v err=%v", got, err)
			}
		}
	}
	if !slices.Equal(ports, []int{15004, 15003, 15001, 15002, 15001}) {
		t.Fatal("SYN engine modified caller port order")
	}
	got, err := DiscoverOpenPortsSYN("127.0.0.1", []int{15002, 15004}, SYNConfig{})
	if err != nil || len(got) != 0 {
		t.Fatalf("closed-only fixture produced an open: %v %v", got, err)
	}
	conn, err := net.ListenPacket("ip4:tcp", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	pending, open := map[int]uint32{15005: 1}, make(map[int]struct{})
	if err := collectSYNResponses(conn, net.IPv4(127, 0, 0, 1), 40123, pending, open, 30*time.Millisecond); err != nil || len(pending) != 1 || len(open) != 0 {
		t.Fatalf("silence invented a result: pending=%v open=%v err=%v", pending, open, err)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	for _, listener := range listeners {
		if err := listener.SetDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		accepted, err := listener.AcceptTCP()
		if accepted != nil {
			_ = accepted.Close()
		}
		var timeout net.Error
		if !errors.As(err, &timeout) || !timeout.Timeout() {
			t.Fatalf("SYN probes unexpectedly completed a TCP connection: %v", err)
		}
	}
	after, err := os.ReadDir("/proc/self/fd")
	if err != nil || len(after) != len(before) {
		t.Fatalf("native SYN scans leaked descriptors: before=%d after=%d err=%v", len(before), len(after), err)
	}
}

func TestIsolatedNativePermission(t *testing.T) {
	if !enterNativeNamespace(t) {
		return
	}
	// Capabilities belong to this locked test thread in the disposable namespace.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	header := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var caps [2]unix.CapUserData
	if err := unix.Capget(&header, &caps[0]); err != nil {
		t.Fatal(err)
	}
	original := caps
	caps[unix.CAP_NET_RAW/32].Effective &^= 1 << (unix.CAP_NET_RAW % 32)
	if err := unix.Capset(&header, &caps[0]); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := unix.Capset(&header, &original[0]); err != nil {
			t.Error(err)
		}
	}()
	got, err := DiscoverOpenPortsSYN("127.0.0.1", []int{15001}, SYNConfig{})
	if err == nil || !strings.Contains(err.Error(), "insufficient privileges") || len(got) != 0 {
		t.Fatalf("missing NET_RAW privilege was not reported: %v %v", got, err)
	}
}

func nativeAddresses(t *testing.T) []string {
	t.Helper()
	addrs, err := (netlinkAddressBackend{}).List("lo")
	if err != nil {
		t.Fatal(err)
	}
	var result []string
	for _, addr := range addrs {
		result = append(result, addr.String())
	}
	slices.Sort(result)
	return result
}

type nativeConflictBackend struct {
	netlinkAddressBackend
	conflict *net.IPNet
}

func (b nativeConflictBackend) Add(name string, addr *net.IPNet) error {
	if addr.IP.Equal(b.conflict.IP) {
		// Model another owner adding an address after the manager's List call.
		if err := b.netlinkAddressBackend.Add(name, addr); err != nil {
			return err
		}
	}
	return b.netlinkAddressBackend.Add(name, addr)
}

func TestIsolatedNativeNetlink(t *testing.T) {
	if !enterNativeNamespace(t) {
		return
	}
	baseline := nativeAddresses(t)
	managed, err := PrepareManagedSourceIPs("lo", "127.0.0.1/8,127.0.0.21/32,127.0.0.22/32")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = managed.Close() })
	if managed.AddedCount() != 2 || len(managed.IPs()) != 3 || len(nativeAddresses(t)) != len(baseline)+2 {
		t.Fatal("native address setup lost existing or requested addresses")
	}
	for range 2 {
		if err := managed.Close(); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(nativeAddresses(t), baseline) {
			t.Fatal("native cleanup did not restore the original address set")
		}
	}
	backend := nativeConflictBackend{conflict: mustIPNet(t, "127.0.0.22/32")}
	t.Cleanup(func() {
		if err := backend.Delete("lo", backend.conflict); err != nil {
			t.Error(err)
		}
		if !slices.Equal(nativeAddresses(t), baseline) {
			t.Error("concurrent-owner fixture did not restore the namespace")
		}
	})
	failed, err := prepareManagedSourceIPsWithBackend("lo", "127.0.0.1/8,127.0.0.21/32,127.0.0.22/32", backend)
	if failed != nil || !errors.Is(err, syscall.EEXIST) {
		t.Fatalf("expected a genuine kernel duplicate-address error: %v", err)
	}
	want := append(slices.Clone(baseline), backend.conflict.String())
	slices.Sort(want)
	if !slices.Equal(nativeAddresses(t), want) {
		t.Fatal("partial rollback removed another owner's address or retained its own")
	}
}

func TestIsolatedNativeSignalChild(t *testing.T) {
	if os.Getenv("GOMAP_NATIVE_SIGNAL_CHILD") != "1" {
		t.Skip("signal subprocess helper")
	}
	if !enterNativeNamespace(t) {
		return
	}
	managed, err := PrepareManagedSourceIPs("lo", "127.0.0.1/8,127.0.0.21/32,127.0.0.22/32")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = managed.Close() }()
	if _, err := fmt.Fprintln(os.Stdout, "ready"); err != nil {
		t.Fatal(err)
	}
	for {
		time.Sleep(time.Hour)
	}
}

func TestIsolatedNativeSignalCleanup(t *testing.T) {
	if !enterNativeNamespace(t) {
		return
	}
	baseline := nativeAddresses(t)
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM} {
		t.Run(sig.String(), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestIsolatedNativeSignalChild$", "-test.timeout=8s")
			cmd.ExtraFiles = nativeNamespaceFiles(t, true)
			cmd.Env = append(os.Environ(), "GOMAP_NATIVE_SIGNAL_CHILD=1")
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			stdout, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			waited := false
			wait := func() error {
				waited = true
				return cmd.Wait()
			}
			defer func() {
				cancel()
				if !waited {
					_ = cmd.Wait()
				}
			}()
			lines := bufio.NewScanner(stdout)
			if !lines.Scan() || lines.Text() != "ready" {
				cancel()
				_ = wait()
				t.Fatalf("native child not ready: %s", stderr.String())
			}
			if len(nativeAddresses(t)) != len(baseline)+2 {
				cancel()
				_ = wait()
				t.Fatal("child did not add its addresses to the isolated kernel")
			}
			if err := cmd.Process.Signal(sig); err != nil {
				cancel()
				_ = wait()
				t.Fatal(err)
			}
			err = wait()
			var exit *exec.ExitError
			if ctx.Err() != nil || !errors.As(err, &exit) || exit.ExitCode() != 128+int(sig) {
				t.Fatalf("unexpected native cleanup exit: %v %s", err, stderr.String())
			}
			if !slices.Equal(nativeAddresses(t), baseline) || !strings.Contains(stderr.String(), "removed 2 temporary source IP(s)") {
				t.Fatalf("signal did not restore original addresses: %s", stderr.String())
			}
		})
	}
}
