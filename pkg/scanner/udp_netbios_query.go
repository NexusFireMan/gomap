package scanner

import (
	"bytes"
	"encoding/binary"
	"io"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

// An unscoped wildcard NBSTAT request is read-only and sent only by unicast.
func netbiosNodeStatusQuery(random io.Reader) ([]byte, error) {
	var entropy [2]byte
	if _, err := io.ReadFull(random, entropy[:]); err != nil {
		return nil, err
	}
	name, err := dnsmessage.NewName("CK" + strings.Repeat("A", 30) + ".")
	if err != nil {
		return nil, err
	}
	message := dnsmessage.Message{
		Header: dnsmessage.Header{ID: binary.BigEndian.Uint16(entropy[:])},
		Questions: []dnsmessage.Question{{
			Name: name, Type: netbiosStatusRecord, Class: dnsmessage.ClassINET,
		}},
	}
	return message.Pack()
}

func netbiosNodeStatusMatches(probe, response []byte) (checked, matched bool) {
	if len(probe) != 50 {
		return false, false
	}
	expected, err := netbiosNodeStatusQuery(bytes.NewReader(probe[:2]))
	if err != nil || !bytes.Equal(expected, probe) {
		return false, false
	}
	var query dnsmessage.Message
	if query.Unpack(probe) != nil || len(query.Questions) != 1 {
		return false, false
	}
	if udpNetBIOSVersion(response) != "NetBIOS node status response" ||
		binary.BigEndian.Uint16(response) != binary.BigEndian.Uint16(probe) {
		return true, false
	}
	var parser dnsmessage.Parser
	if _, err := parser.Start(response); err != nil {
		return true, false
	}
	if _, err := parser.AllQuestions(); err != nil {
		return true, false
	}
	answer, err := parser.AnswerHeader()
	return true, err == nil && answer.Type == netbiosStatusRecord &&
		answer.Class == dnsmessage.ClassINET && strings.EqualFold(answer.Name.String(), query.Questions[0].Name.String())
}

// Names are disclosed only from a validated response to our unicast NBSTAT.
// The statistics tail (including the unit ID/MAC) is never exposed.
func netbiosNodeIdentity(probe, response []byte) (computer, group string) {
	if _, matched := netbiosNodeStatusMatches(probe, response); !matched {
		return "", ""
	}
	var parser dnsmessage.Parser
	_, _ = parser.Start(response)
	_, _ = parser.AllQuestions()
	_, _ = parser.AnswerHeader()
	body, err := parser.UnknownResource()
	if err != nil {
		return "", ""
	}
	values := make(map[byte]string)
	ambiguous := make(map[byte]bool)
	for i := 0; i < int(body.Data[0]); i++ {
		entry := body.Data[1+18*i : 1+18*(i+1)]
		flags := binary.BigEndian.Uint16(entry[16:])
		if flags&0x1800 != 0 { // Conflicting or deregistering records are not identity evidence.
			continue
		}
		name := strings.TrimRight(string(entry[:15]), " ")
		if !validDisclosedHost(name) {
			continue
		}
		key := entry[15]
		if flags&0x8000 != 0 {
			if key != 0 {
				continue
			}
			key = 0xff // A group record is not a unique computer record.
		} else if key != 0 && key != 0x20 {
			continue
		}
		if previous := values[key]; previous != "" && !strings.EqualFold(previous, name) {
			ambiguous[key] = true
		}
		values[key] = name
	}
	if !ambiguous[0x20] {
		computer = values[0x20]
	}
	if computer == "" && !ambiguous[0x20] && !ambiguous[0] {
		computer = values[0]
	}
	if !ambiguous[0xff] {
		group = values[0xff]
	}
	return computer, group
}
