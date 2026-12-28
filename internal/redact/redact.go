// Package redact masks credentials and display controls in source-derived text.
package redact

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"
)

// Diagnostic preserves the original error for errors.Is and errors.As while
// keeping untrusted values out of the displayed message.
type Diagnostic struct {
	Cause   error
	Message string
}

func (d Diagnostic) Error() string { return d.Message }
func (d Diagnostic) Unwrap() error { return d.Cause }

// JSONError reports location and error class without echoing a field name,
// timestamp, or other input that the decoder may include verbatim.
func JSONError(err error) error {
	message := "unexpected field or value"
	switch e := err.(type) {
	case *json.SyntaxError:
		message = fmt.Sprintf("syntax error at byte %d", e.Offset)
	case *json.UnmarshalTypeError:
		message = fmt.Sprintf("invalid value type at byte %d", e.Offset)
	case *time.ParseError:
		message = "invalid timestamp"
	}
	return Diagnostic{Cause: err, Message: message}
}

// Match suffixes so names such as MY_API_KEY, myAccessToken and _authToken
// keep their original spelling while the assigned value is removed.
const keySuffix = `(?:token|password|secret|api[_-]?key|username|authorization)\b`

var key = regexp.MustCompile(`(?i)` + keySuffix)
var assignment = regexp.MustCompile(`(?i)(` + keySuffix + `["']?)\s*(?:={1,3}|:)\s*(?:(?:bearer|basic)\s+)?(?:"(?:\\.|[^"])*"|'(?:\\.|[^'])*'|[^\s,;]+)`)
var userinfo = regexp.MustCompile(`(?i)(?:https?|ssh)://[^/@\s]+@`)

var credentials = []*regexp.Regexp{
	regexp.MustCompile(`AKIA[0-9A-Z]{16}`),
	regexp.MustCompile(`SK[0-9a-f]{32}`),
	regexp.MustCompile(`gh[pousr]_[A-Za-z0-9_]{20,}`),
	regexp.MustCompile(`github_pat_[A-Za-z0-9_]{20,}`),
	regexp.MustCompile(`sk_live_[A-Za-z0-9]{16,}`),
	regexp.MustCompile(`xox[baprs]-[A-Za-z0-9-]{16,}`),
	regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----`),
}

// Text preserves the surrounding context without adding evidence-specific
// truncation. Match assignments before replacing tabs and other whitespace.
func Text(value string) string {
	return clean(value, false)
}

// Lines keeps line breaks between evidence snippets. Match credentials across
// lines before the scanner shortens each line for display.
func Lines(value string) string {
	return clean(value, true)
}

func clean(value string, keepLines bool) string {
	if value == "" {
		return ""
	}
	if strings.Contains(value, "://") && strings.Contains(value, "@") {
		value = userinfo.ReplaceAllString(value, "[REDACTED]")
	}
	// A key must appear before the final separator. Avoid matching a whole
	// digest or URL just because it contains a colon.
	if end := strings.LastIndexAny(value, "=:"); end > 0 && key.MatchString(value[:end]) {
		value = assignment.ReplaceAllString(value, "$1=[REDACTED]")
	}
	// ReplaceAllString copies even when nothing matches. Check the literal
	// prefix first, without maintaining a second list of credential patterns.
	for _, pattern := range credentials {
		prefix, _ := pattern.LiteralPrefix()
		if strings.Contains(value, prefix) && pattern.MatchString(value) {
			value = pattern.ReplaceAllString(value, "[REDACTED]")
		}
	}
	return strings.Map(func(r rune) rune {
		if r >= ' ' && r <= '~' || keepLines && r == '\n' {
			return r
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) || r == '\u2028' || r == '\u2029' {
			return '�'
		}
		return r
	}, value)
}
