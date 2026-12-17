package scanner

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"time"
)

type smbObservation struct {
	version  string
	method   string
	evidence string
}

func (s *Scanner) detectSMBObservation(port int) smbObservation {
	address := net.JoinHostPort(s.Host, fmt.Sprintf("%d", port))
	if observation := s.probeSMBObservation(address, port == 139); observation.version != "" {
		return observation
	}
	if port == 139 {
		return smbObservation{version: "NetBIOS session service (unconfirmed)", method: "tcp/139 open; NetBIOS/SMB session not confirmed"}
	}
	return smbObservation{version: "SMB service", method: "SMB negotiate attempted; no dialect returned"}
}

func (s *Scanner) probeSMBObservation(address string, session bool) smbObservation {
	conn, err := s.dialTCP(address, s.Timeout)
	if err != nil {
		return smbObservation{}
	}
	defer func() { _ = conn.Close() }()
	// One deadline covers both the optional NetBIOS session and SMB negotiation.
	if err := conn.SetDeadline(time.Now().Add(s.Timeout)); err != nil {
		return smbObservation{}
	}
	if session {
		request := netbiosSessionRequest()
		if n, err := conn.Write(request); err != nil || n != len(request) {
			return smbObservation{}
		}
		var response [4]byte
		if _, err := io.ReadFull(conn, response[:]); err != nil || response != [4]byte{0x82, 0, 0, 0} {
			return smbObservation{} // Never follow retargets or retry other called names.
		}
	}
	request := buildSMBNegotiate()
	if n, err := conn.Write(request); err != nil || n != len(request) {
		return smbObservation{}
	}
	frame, err := readSMBMessage(conn)
	if err != nil || len(frame) < 8 || string(frame[4:8]) != "\xfeSMB" {
		return smbObservation{}
	}
	return s.smbNegotiationObservation(frame[4:])
}

func netbiosSessionRequest() []byte {
	request := []byte{0x81, 0, 0, 68}
	for i, name := range []string{"*SMBSERVER", "GOMAP"} {
		var raw [16]byte
		for j := range 15 {
			raw[j] = ' '
		}
		copy(raw[:15], name)
		if i == 0 {
			raw[15] = 0x20
		}
		request = append(request, 32)
		for _, b := range raw {
			request = append(request, 'A'+b>>4, 'A'+b&15)
		}
		request = append(request, 0)
	}
	return request
}

func (s *Scanner) smbNegotiationObservation(data []byte) smbObservation {
	dialect := s.extractSMB2Dialect(data)
	if dialect == "" {
		return smbObservation{}
	}
	evidence := "SMB NEGOTIATE response; selected " + dialect
	mode := binary.LittleEndian.Uint16(data[66:68])
	switch mode {
	case 1:
		evidence += "; signing enabled, not required (advertised)"
	case 3:
		evidence += "; signing required (advertised)"
	default:
		// Reserved or inconsistent mode bits must not become a security assertion.
		evidence += "; signing policy not established"
	}
	guid := data[72:88]
	var nonzero byte
	for _, b := range guid {
		nonzero |= b
	}
	if nonzero != 0 {
		evidence += fmt.Sprintf("; Server_GUID=%08x-%04x-%04x-%x-%x", binary.LittleEndian.Uint32(guid), binary.LittleEndian.Uint16(guid[4:]), binary.LittleEndian.Uint16(guid[6:]), guid[8:10], guid[10:])
	}
	evidence += "; server-declared, not authenticated; product/OS not established"
	return smbObservation{version: dialect, method: "raw smb negotiate", evidence: evidence}
}
