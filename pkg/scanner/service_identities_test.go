package scanner

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestIRCProductNumerics(t *testing.T) {
	for _, tc := range []struct{ line, version string }{
		{":irc.example.invalid 004 gomap irc.example.invalid InspIRCd-4.0.1 iosw bikl", "InspIRCd 4.0.1"},
		{":irc.example.invalid 351 gomap ircd-ratbox-3.0.10 irc.example.invalid :release", "ircd-ratbox 3.0.10"},
		{":irc.example.invalid 002 gomap :Your host is irc.example.invalid, running version ngircd-27", "ngIRCd 27"},
		{":irc.example.invalid 004 gomap irc.example.invalid UnrealIRCd-6.1.9 iosw bikl", "UnrealIRCd 6.1.9"},
		{":irc.example.invalid 004 gomap irc.example.invalid solanum-1.0 iosw bikl", "Solanum 1.0"},
		{":irc.example.invalid 004 gomap irc.example.invalid charybdis-4.1 iosw bikl", "Charybdis 4.1"},
		{":irc.example.invalid 004 gomap irc.example.invalid ircd-hybrid-8.2 iosw bikl", "ircd-hybrid 8.2"},
		{":irc.example.invalid 004 gomap irc.example.invalid ircu2.10.12 iosw bikl", "ircu 2.10.12"},
		{":irc.example.invalid 004 gomap irc.example.invalid unknown-9.0 iosw bikl", "IRC service"},
		{":irc.example.invalid 005 gomap :InspIRCd-4.0.1", "IRC service"},
		{":irc.example.invalid NOTICE gomap :InspIRCd-4.0.1", ""},
		{":nick!user@example.invalid 004 gomap irc.example.invalid InspIRCd-4.0.1 iosw bikl", "IRC service"},
	} {
		t.Run(tc.line, func(t *testing.T) {
			version, evidence := ircDisclosure(tc.line + "\r\n")
			if version != tc.version || version != "" && evidence != tc.line {
				t.Fatalf("got %q / %q; want %q", version, evidence, tc.version)
			}
			if tc.version != "" && !strings.HasPrefix(tc.line, ":nick!") && ircDisclosedHostname(tc.line) != "irc.example.invalid" {
				t.Fatal("server prefix not retained")
			}
		})
	}
	_, version := parseObservedBanner(":irc.example.invalid 004 gomap irc.example.invalid InspIRCd-4.0.1 iosw bikl")
	if version != "" {
		t.Fatal("unterminated version line promoted")
	}
}

func TestIRCPingReplyBounds(t *testing.T) {
	for _, tc := range []struct {
		name, text string
		replies    int
		fail       bool
	}{
		{"normal", "PING :fixture-token\r\n:irc.example.invalid 004 gomap irc.example.invalid InspIRCd-4.0.1 iosw bikl\r\n", 1, false},
		{"two", "PING :one\r\nPING :two\r\n:irc.example.invalid 005 gomap :supported\r\n", 2, false},
		{"limit", "PING :one\r\nPING :two\r\nPING :three\r\n", 2, true},
		{"empty", "PING :\r\n", 0, true},
		{"two-params", "PING one two\r\n", 0, true},
		{"control", "PING :one\x00two\r\n", 0, true},
		{"partial", "PING :one", 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var replies []string
			_, err := readTextTransactionWithIRCReply(bufio.NewReader(strings.NewReader(tc.text)), "NICK gomap\r\n", func(reply string) error {
				replies = append(replies, reply)
				return nil
			})
			if (err != nil) != tc.fail || len(replies) != tc.replies {
				t.Fatalf("replies=%q error=%v", replies, err)
			}
		})
	}
	sentinel := errors.New("reply failed")
	_, err := readTextTransactionWithIRCReply(bufio.NewReader(strings.NewReader("PING :one\r\n")), "NICK gomap\r\n", func(string) error { return sentinel })
	if !errors.Is(err, sentinel) {
		t.Fatal("reply error lost")
	}
}

func TestIRCPingExchange(t *testing.T) {
	registration := "NICK gomap\r\nUSER gomap 0 * :GoMap\r\n"
	port, done := serveStreamFixture(t, func(conn net.Conn) error {
		request := make([]byte, len(registration))
		if _, err := io.ReadFull(conn, request); err != nil {
			return err
		}
		if string(request) != registration {
			return errors.New("unexpected registration")
		}
		if _, err := io.WriteString(conn, "PING :fixture-token\r\n"); err != nil {
			return err
		}
		pong, err := bufio.NewReader(conn).ReadString('\n')
		if err != nil {
			return err
		}
		if pong != "PONG :fixture-token\r\n" {
			return errors.New("unexpected PONG")
		}
		_, err = io.WriteString(conn, ":irc.example.invalid 004 gomap irc.example.invalid InspIRCd-4.0.1 iosw bikl\r\n")
		return err
	})
	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	response := exchangeTextTransaction(conn, registration, time.Second)
	waitStreamFixture(t, done)
	if version, _ := ircDisclosure(response); version != "InspIRCd 4.0.1" {
		t.Fatal("PING-gated version lost", response)
	}
}

func TestIRCPingKeepsTransactionDeadline(t *testing.T) {
	registration := "NICK gomap\r\nUSER gomap 0 * :GoMap\r\n"
	response := "PING :one\r\nPING :two\r\n:irc.example.invalid 004 gomap irc.example.invalid InspIRCd-4.0.1 iosw bikl\r\n"
	conn := &textFragmentConn{transportFixtureConn: transportFixtureConn{r: iotest.OneByteReader(strings.NewReader(response))}}
	got := exchangeTextTransaction(conn, registration, time.Second)
	if got != response || conn.deadlines != 1 || conn.w.String() != registration+"PONG :one\r\nPONG :two\r\n" {
		t.Fatal("fragmented PING renewed deadline or changed exchange", got, conn.deadlines, conn.w.String())
	}
}

func TestIRCProductHostnameMetadata(t *testing.T) {
	for _, tc := range []struct{ banner, hostname string }{
		{":irc.example.invalid 004 gomap irc.example.invalid InspIRCd-4.0.1 iosw bikl\r\n", "irc.example.invalid"},
		{":irc.example.invalid 004 gomap irc.example.invalid InspIRCd-4.0.1 iosw bikl", ""},
		{":nick!user@example.invalid 004 gomap irc.example.invalid InspIRCd-4.0.1 iosw bikl\r\n", ""},
	} {
		conn := &textFragmentConn{transportFixtureConn: transportFixtureConn{r: strings.NewReader(tc.banner)}}
		s := NewScanner("fixture.invalid", true) // Passive fixture only; no real dials.
		s.DeepVersion = true
		var result ScanResult
		s.grabBanner(conn, 42123, &result)
		if result.Hostname != tc.hostname {
			t.Fatalf("hostname=%q want=%q; banner=%q", result.Hostname, tc.hostname, tc.banner)
		}
	}
}

func TestSMBNegotiationIdentity(t *testing.T) {
	s := NewScanner("fixture.invalid", false)
	frame := smbFramingFixture()[4:]
	copy(frame[72:88], []byte{0x78, 0x56, 0x34, 0x12, 0xbc, 0x9a, 0xf0, 0xde, 1, 2, 3, 4, 5, 6, 7, 8})
	for _, mode := range []uint16{0, 1, 2, 3, 0xffff} {
		binary.LittleEndian.PutUint16(frame[66:], mode)
		got := s.smbNegotiationObservation(frame)
		if got.version != "SMB 3.0.2" || !strings.Contains(got.evidence, "Server_GUID=12345678-9abc-def0-0102-030405060708") || !strings.Contains(got.evidence, "not authenticated") {
			t.Fatal("identity evidence lost", got)
		}
		if (mode == 3) != strings.Contains(got.evidence, "signing required (advertised)") || (mode == 1) != strings.Contains(got.evidence, "signing enabled, not required (advertised)") {
			t.Fatal("signing policy misrepresented", mode, got)
		}
	}
	for n := range len(frame) {
		if got := s.smbNegotiationObservation(frame[:n]); got.version != "" || got.evidence != "" {
			t.Fatal("truncated identity accepted", n)
		}
	}
	frame[24] = 1
	if got := s.smbNegotiationObservation(frame); got.evidence != "" {
		t.Fatal("unmatched message identity exposed")
	}
	frame[24] = 0
	clear(frame[72:88])
	if got := s.smbNegotiationObservation(frame); strings.Contains(got.evidence, "Server_GUID=") {
		t.Fatal("zero GUID reported as server identity")
	}
}

func TestSMBNetBIOSSession(t *testing.T) {
	request := netbiosSessionRequest()
	if len(request) != 72 || !bytes.Equal(request[:4], []byte{0x81, 0, 0, 68}) {
		t.Fatal("invalid session frame")
	}
	for i, want := range []string{"*SMBSERVER", "GOMAP"} {
		encoded := request[4+34*i : 4+34*(i+1)]
		var decoded []byte
		for j := 1; j < 33; j += 2 {
			decoded = append(decoded, (encoded[j]-'A')<<4|(encoded[j+1]-'A'))
		}
		// Called and calling names have 15 padded characters and one suffix.
		if string(decoded[:15]) != want+strings.Repeat(" ", 15-len(want)) {
			t.Fatal("wrong session name", decoded)
		}
		if encoded[0] != 32 || encoded[33] != 0 || decoded[15] != []byte{0x20, 0}[i] {
			t.Fatal("invalid name encoding")
		}
	}
	for _, response := range [][4]byte{{0x82, 0, 0, 0}, {0x83, 0, 0, 1}, {0x84, 0, 0, 6}, {0x85, 0, 0, 0}, {0x82, 0, 0, 1}} {
		port, done := serveStreamFixture(t, func(conn net.Conn) error {
			got := make([]byte, len(request))
			if _, err := io.ReadFull(conn, got); err != nil {
				return err
			}
			if !bytes.Equal(got, request) {
				return errors.New("unexpected session request")
			}
			for _, b := range response {
				if _, err := conn.Write([]byte{b}); err != nil {
					return err
				}
			}
			if response != [4]byte{0x82, 0, 0, 0} {
				var extra [1]byte
				if n, err := conn.Read(extra[:]); n != 0 || !errors.Is(err, io.EOF) {
					return errors.New("rejected/retargeted session continued")
				}
				return nil
			}
			if _, err := readSMBMessage(conn); err != nil {
				return err
			}
			for _, b := range smbFramingFixture() {
				if _, err := conn.Write([]byte{b}); err != nil {
					return err
				}
			}
			var extra [1]byte
			if n, err := conn.Read(extra[:]); n != 0 || !errors.Is(err, io.EOF) {
				return errors.New("SMB session setup/authentication unexpectedly started")
			}
			return nil
		})
		s := NewScanner("127.0.0.1", false)
		got := s.probeSMBObservation(net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), true)
		waitStreamFixture(t, done)
		if (got.version != "") != (response == [4]byte{0x82, 0, 0, 0}) {
			t.Fatal("session acceptance mismatch", response, got)
		}
	}
}

func netbiosIdentityFixture(t testing.TB, names ...string) ([]byte, []byte) {
	t.Helper()
	probe := netbiosQueryFixture(t)
	var message dnsmessage.Message
	if err := message.Unpack(probe); err != nil {
		t.Fatal(err)
	}
	question := message.Questions[0]
	message.Header = dnsmessage.Header{ID: message.ID, Response: true, Authoritative: true}
	message.Questions = nil
	data := make([]byte, 1+18*len(names)+46)
	data[0] = byte(len(names))
	for i, name := range names {
		entry := data[1+18*i : 1+18*(i+1)]
		copy(entry, strings.Repeat(" ", 15))
		copy(entry[:15], name)
		entry[15], entry[16] = 0x20, 4
		if name == "WORKGROUP" {
			entry[15], entry[16] = 0, 0x84
		}
	}
	copy(data[1+18*len(names):], "never-expose-statistics-or-MAC")
	message.Answers = []dnsmessage.Resource{{
		Header: dnsmessage.ResourceHeader{Name: question.Name, Class: question.Class},
		Body:   &dnsmessage.UnknownResource{Type: netbiosStatusRecord, Data: data},
	}}
	response, err := message.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return probe, response
}

func TestNetBIOSIdentityPolicy(t *testing.T) {
	probe, response := netbiosIdentityFixture(t, "LAB-SERVER", "WORKGROUP")
	computer, group := netbiosNodeIdentity(probe, response)
	if computer != "LAB-SERVER" || group != "WORKGROUP" {
		t.Fatal(computer, group)
	}
	for _, tc := range []struct{ deep, ghost, detect, disclose bool }{
		{true, false, true, true}, {false, false, true, false}, {true, true, true, false}, {true, false, false, false},
	} {
		s := NewScanner("fixture.invalid", tc.ghost)
		s.DeepVersion = tc.deep
		_, _, confidence, evidence := s.classifyUDPResponseForProbe(137, response, probe, tc.detect)
		if strings.Contains(evidence, "LAB-SERVER") != tc.disclose || strings.Contains(evidence, "WORKGROUP") != tc.disclose || strings.Contains(evidence, "never-expose") {
			t.Fatal("identity disclosure policy violated", tc, evidence)
		}
		if tc.disclose && (confidence != "medium" || !strings.Contains(evidence, "not authenticated")) {
			t.Fatal("unauthenticated name overclaimed", confidence, evidence)
		}
	}
	response[0] ^= 1
	if computer, group := netbiosNodeIdentity(probe, response); computer != "" || group != "" {
		t.Fatal("uncorrelated identity disclosed")
	}
	for _, names := range [][]string{{"LAB-A", "LAB-B"}, {"bad\x1bname"}, {"bad name"}} {
		probe, response := netbiosIdentityFixture(t, names...)
		if computer, _ := netbiosNodeIdentity(probe, response); computer != "" {
			t.Fatal("ambiguous/unsafe name disclosed", computer)
		}
	}
	probe, response = netbiosIdentityFixture(t, "LAB-SERVER", "WORKGROUP")
	for n := range len(response) {
		if computer, group := netbiosNodeIdentity(probe, response[:n]); computer != "" || group != "" {
			t.Fatal("truncated identity disclosed", n)
		}
	}
}

func FuzzServiceIdentityParsers(f *testing.F) {
	_, response := netbiosIdentityFixture(f, "LAB-SERVER", "WORKGROUP")
	f.Add(response)
	f.Add(smbFramingFixture()[4:])
	f.Add([]byte(":irc.example.invalid 004 gomap irc.example.invalid InspIRCd-4.0.1 iosw bikl\r\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		probe := netbiosQueryFixture(t)
		netbiosNodeIdentity(probe, data)
		s := Scanner{}
		s.smbNegotiationObservation(data)
		version, evidence := ircDisclosure(string(data))
		if len(version) > 128 || len(evidence) > 510 {
			t.Fatal("unbounded identity")
		}
	})
}
