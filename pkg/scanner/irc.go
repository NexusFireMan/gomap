package scanner

import (
	"regexp"
	"strings"
)

var ircResponseRE = regexp.MustCompile(`(?i)^:\S+ (?:NOTICE AUTH\b|00[1-5] |351 )`)
var ircProductRE = regexp.MustCompile(`(?i)unreal(?:ircd)?[\s/-]*([\d.]+(?:[-\w.]*)?)`)
var ircVersionTokenRE = regexp.MustCompile(`(?i)^(unrealircd|unreal|inspircd|ircd-ratbox|ratbox|charybdis|solanum|ngircd|ircd-hybrid|ircu)[/-]?([0-9][a-z0-9._+\-]{0,95})$`)

func ircVersionToken(token string) string {
	match := ircVersionTokenRE.FindStringSubmatch(token)
	if match == nil {
		return ""
	}
	names := map[string]string{"unreal": "UnrealIRCd", "unrealircd": "UnrealIRCd", "inspircd": "InspIRCd", "ircd-ratbox": "ircd-ratbox", "ratbox": "ircd-ratbox", "charybdis": "Charybdis", "solanum": "Solanum", "ngircd": "ngIRCd", "ircd-hybrid": "ircd-hybrid", "ircu": "ircu"}
	return names[strings.ToLower(match[1])] + " " + match[2]
}

func ircMessageFields(line string) (server, command string, params []string) {
	for _, c := range []byte(line) {
		if c < 32 || c > 126 {
			return "", "", nil
		}
	}
	if strings.HasPrefix(line, ":") {
		end := strings.IndexByte(line, ' ')
		if end < 2 {
			return "", "", nil
		}
		server, line = line[1:end], strings.TrimLeft(line[end+1:], " ")
	}
	command, line, _ = strings.Cut(line, " ")
	for line = strings.TrimLeft(line, " "); line != ""; line = strings.TrimLeft(line, " ") {
		if len(params) == 15 {
			return "", "", nil
		}
		if line[0] == ':' {
			params = append(params, line[1:])
			break
		}
		var param string
		param, line, _ = strings.Cut(line, " ")
		params = append(params, param)
	}
	return server, strings.ToUpper(command), params
}

func ircDisclosure(banner string) (version, evidence string) {
	for _, line := range strings.Split(banner, "\n") {
		line = strings.TrimSuffix(line, "\r")
		if len(line) > 510 || !ircResponseRE.MatchString(line) || !validIRCLine(line) {
			continue
		}
		if evidence == "" {
			evidence = line
		}
		server, command, params := ircMessageFields(line)
		if !validDisclosedHost(server) {
			continue
		}
		token := ""
		switch {
		case command == "004" && len(params) >= 5 && validDisclosedHost(params[1]):
			token = params[2]
		case command == "351" && len(params) >= 3 && validDisclosedHost(params[2]):
			token = params[1]
		case command == "002" && len(params) == 2:
			_, token, _ = strings.Cut(params[1], ", running version ")
		}
		if version := ircVersionToken(token); version != "" {
			return version, line
		}
		// Preserve the previously supported Unreal NOTICE/short legacy reply.
		if command == "NOTICE" && len(params) == 2 && strings.EqualFold(params[0], "AUTH") || command == "004" && len(params) == 2 {
			if match := ircProductRE.FindStringSubmatch(params[len(params)-1]); match != nil {
				return "UnrealIRCd " + match[1], line
			}
		}
	}
	if evidence != "" {
		return "IRC service", evidence
	}
	return "", ""
}

func ircDisclosedHostname(banner string) string {
	_, line := ircDisclosure(banner)
	server, _, _ := ircMessageFields(line)
	if validDisclosedHost(server) {
		return server
	}
	return ""
}

func ircCommand(line string) string {
	if strings.ContainsAny(line, "\x00\r\n") {
		return ""
	}
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return ""
	}
	if strings.HasPrefix(fields[0], ":") {
		if len(fields) < 2 || len(fields[0]) == 1 {
			return ""
		}
		return strings.ToUpper(fields[1])
	}
	return strings.ToUpper(fields[0])
}

func validIRCLine(line string) bool {
	command := ircCommand(line)
	if len(command) == 3 && command[0] >= '0' && command[0] <= '9' && command[1] >= '0' && command[1] <= '9' && command[2] >= '0' && command[2] <= '9' {
		return strings.HasPrefix(line, ":")
	}
	switch command {
	case "NOTICE", "PING", "ERROR", "CAP":
		return true
	}
	return false
}

func ircRegistrationEnd(line string) bool {
	command := ircCommand(line)
	return command == "004" || command == "005" || command == "ERROR" || len(command) == 3 && (command[0] == '4' || command[0] == '5')
}
