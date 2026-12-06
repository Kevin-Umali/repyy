package scan

import (
	"bytes"
	"encoding/base64"
	"net/url"
	"regexp"
	"strings"
)

// A static data URL exporting a single string has no import-time side effects.
// Only recognize this small grammar. Computed imports and other modules keep
// the rule's original severity.
var stringModule = regexp.MustCompile(`^\s*export\s+default\s+(?:"[^"\\\r\n]*"|'[^'\\\r\n]*')\s*;?\s*$`)

func staticStringModuleImports(m ruleMatch) bool {
	for _, span := range m.spans {
		prefix := m.line[span[0]:span[1]]
		if !bytes.HasPrefix(prefix, []byte("from")) {
			return false
		}
		quote := bytes.IndexAny(prefix, `"'`)
		if quote < 0 {
			return false
		}
		specifier, _, escaped, ok := jsString(m.line, span[0]+quote)
		if !ok || escaped || len(specifier) > 4096 {
			return false
		}
		header, encoded, ok := strings.Cut(specifier, ",")
		if !ok || strings.ContainsAny(encoded, "?#") {
			return false
		}
		source, err := url.PathUnescape(encoded)
		if err != nil {
			return false
		}
		switch strings.ToLower(header) {
		case "data:text/javascript", "data:application/javascript":
		case "data:text/javascript;base64", "data:application/javascript;base64":
			decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(source))
			if err != nil {
				return false
			}
			source = string(decoded)
		default:
			return false
		}
		if !stringModule.MatchString(source) {
			return false
		}
	}
	return len(m.spans) > 0
}
