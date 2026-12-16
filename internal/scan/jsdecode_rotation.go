package scan

import (
	"bytes"
	"strconv"
	"strings"
	"unicode/utf8"
)

// This parser accepts one closed program: a literal table, one bounded rotation
// IIFE, an identity lookup wrapper, and one constant lookup expression or call.
// Consuming the whole program keeps shadowing, aliases and later mutations out.
type jsRotationToken struct {
	text, value string
	kind        byte
	span        jsSpan
}

type jsRotationParser struct {
	tokens []jsRotationToken
	at     int
	ok     bool
	names  map[string]bool
}

func jsRotationTokens(data []byte, budget *jsAnalysisBudget) ([]jsRotationToken, string) {
	if len(data) > jsDecodeMaxLiteral {
		return nil, "JavaScript decoder rotation-byte limit"
	}
	if limited := budget.check(2 * len(data)); limited != "" {
		return nil, limited
	}
	if !utf8.Valid(data) {
		return nil, "unsupported JavaScript string-table rotation"
	}
	var tokens []jsRotationToken
	for i := 0; i < len(data); {
		if limited := budget.check(0); limited != "" {
			return nil, limited
		}
		if len(tokens) >= jsDecodeMaxValues {
			return nil, "JavaScript decoder rotation-token limit"
		}
		if strings.ContainsRune(" \t\r\n", rune(data[i])) {
			i++
			continue
		}
		if bytes.HasPrefix(data[i:], []byte("//")) {
			for i < len(data) && data[i] != '\n' && data[i] != '\r' && !bytes.HasPrefix(data[i:], []byte("\u2028")) && !bytes.HasPrefix(data[i:], []byte("\u2029")) {
				i++
			}
			continue
		}
		if bytes.HasPrefix(data[i:], []byte("/*")) {
			end := bytes.Index(data[i+2:], []byte("*/"))
			if end < 0 {
				return nil, "unsupported JavaScript string-table rotation"
			}
			i += end + 4
			continue
		}
		start, kind, value := i, byte(0), ""
		switch {
		case data[i] == '\'' || data[i] == '"':
			var valid bool
			value, i, _, valid = jsString(data, i)
			if !valid {
				return nil, "unsupported JavaScript string-table rotation"
			}
			kind = 's'
		case jsRotationIdent(data[i]):
			kind = 'i'
			for i < len(data) && (jsRotationIdent(data[i]) || data[i] >= '0' && data[i] <= '9') {
				i++
			}
		case data[i] >= '0' && data[i] <= '9':
			kind = 'n'
			for i < len(data) && (jsRotationIdent(data[i]) || data[i] >= '0' && data[i] <= '9') {
				i++
			}
		default:
			i++
			if i < len(data) && (data[start] == '+' || data[start] == '-') && data[i] == data[start] {
				i++
			}
		}
		tokens = append(tokens, jsRotationToken{string(data[start:i]), value, kind, jsSpan{start, i}})
	}
	return tokens, ""
}

func jsRotationIdent(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_' || c == '$'
}

func (p *jsRotationParser) peek(text string) bool {
	return p.ok && p.at < len(p.tokens) && p.tokens[p.at].text == text
}

func (p *jsRotationParser) need(texts ...string) {
	for _, text := range texts {
		if !p.peek(text) {
			p.ok = false
			return
		}
		p.at++
	}
}

func (p *jsRotationParser) token(kind byte) jsRotationToken {
	if !p.ok || p.at >= len(p.tokens) || p.tokens[p.at].kind != kind {
		p.ok = false
		return jsRotationToken{}
	}
	token := p.tokens[p.at]
	p.at++
	return token
}

func (p *jsRotationParser) name() string {
	name := p.token('i').text
	switch name {
	case "", "arguments", "eval", "globalThis", "await", "break", "case", "catch", "class", "const", "continue", "debugger", "default", "delete", "do", "else", "enum", "export", "extends", "false", "finally", "for", "function", "if", "implements", "import", "in", "instanceof", "interface", "let", "new", "null", "package", "private", "protected", "public", "return", "static", "super", "switch", "this", "throw", "true", "try", "typeof", "var", "void", "while", "with", "yield":
		p.ok = false
	}
	if p.names[name] {
		p.ok = false
	}
	p.names[name] = true
	return name
}

func (p *jsRotationParser) declaration() {
	if p.peek("var") || p.peek("let") || p.peek("const") {
		p.at++
	} else {
		p.ok = false
	}
}

func (p *jsRotationParser) property(object, property string) {
	p.need(object)
	if p.peek(".") {
		p.need(".", property)
	} else {
		p.need("[")
		if p.token('s').value != property {
			p.ok = false
		}
		p.need("]")
	}
}

func jsRotationInteger(text string) (uint64, bool) {
	base := 10
	if strings.HasPrefix(text, "0x") || strings.HasPrefix(text, "0X") {
		text, base = text[2:], 16
	} else if len(text) > 1 && text[0] == '0' {
		return 0, false // Legacy octal and noncanonical string indexes differ.
	}
	number, err := strconv.ParseUint(text, base, 32)
	return number, err == nil
}

func jsDecodeRotatedTableWithinBudget(data []byte, budget *jsAnalysisBudget) ([]jsRecovered, string) {
	tokens, limited := jsRotationTokens(data, budget)
	if limited != "" {
		return nil, limited
	}
	p := jsRotationParser{tokens: tokens, ok: true, names: make(map[string]bool)}
	p.declaration()
	table := p.name()
	p.need("=", "[")
	var items []jsTableValue
	for p.ok && !p.peek("]") {
		token := p.token('s')
		items = append(items, jsTableValue{token.value, token.span})
		if !p.peek(",") {
			break
		}
		p.need(",")
	}
	p.need("]", ";", "(", "function", "(")
	array := p.name()
	p.need(",")
	bound := p.name()
	p.need(")", "{")
	p.declaration()
	rotate := p.name()
	p.need("=", "function", "(")
	counter := p.name()
	p.need(")", "{", "while", "(", "--", counter, ")", "{")
	p.property(array, "push")
	p.need("(")
	p.property(array, "shift")
	p.need("(", ")", ")", ";", "}", "}", ";", rotate, "(", "++", bound, ")", ";", "}")
	// Both (function(...) {...}(table, count)) and (...)(table, count).
	outside := p.peek(")")
	if outside {
		p.need(")")
	}
	p.need("(", table, ",")
	count, valid := jsRotationInteger(p.token('n').text)
	if !valid || count > jsDecodeMaxValues || len(items) == 0 {
		p.ok = false
	}
	p.need(")")
	if !outside {
		p.need(")")
	}
	p.need(";")
	p.declaration()
	wrapper := p.name()
	p.need("=", "function", "(")
	index := p.name()
	p.need(")", "{", "return")
	if p.ok && p.at < len(tokens) && bytes.ContainsAny(data[tokens[p.at-1].span.end:tokens[p.at].span.start], "\r\n\u2028\u2029") {
		p.ok = false // A line terminator makes return finish before the lookup.
	}
	p.need(table, "[", index, "]", ";", "}", ";")
	// There are no calls before these lookups, and no code after the expression.
	global := p.peek("globalThis")
	if global {
		p.need("globalThis", "[")
	} else if p.peek("var") || p.peek("let") || p.peek("const") {
		p.declaration()
		p.name()
		p.need("=")
	}
	var result jsRecovered
	var decoded strings.Builder
	result.method = "static rotated string-table lookup"
	for p.ok {
		if limited := budget.check(0); limited != "" {
			return nil, limited
		}
		if p.at >= len(tokens) {
			p.ok = false
			break
		}
		start := tokens[p.at].span.start
		p.need(wrapper, "(")
		if !p.ok || p.at >= len(tokens) {
			p.ok = false
			break
		}
		key := tokens[p.at]
		p.at++
		position, numeric := jsRotationInteger(key.text)
		if key.kind == 's' {
			position, numeric = jsRotationInteger(key.value)
			// A string '0x0' is a property name, not array index zero.
			numeric = numeric && strconv.FormatUint(position, 10) == key.value
		} else if key.kind != 'n' || !numeric {
			p.ok = false
		}
		p.need(")")
		if !p.ok {
			break
		}
		if numeric && position < uint64(len(items)) {
			item := items[(position+count)%uint64(len(items))]
			if decoded.Len()+len(item.value) > jsDecodeMaxOutput {
				return nil, "JavaScript decoder output/value limit"
			}
			decoded.WriteString(item.value)
			result.origins = append(result.origins, item.span)
		} else if p.peek("+") || result.start != 0 {
			p.ok = false // Concatenating an unknown property needs more semantics.
		}
		if result.start == 0 {
			result.start = start
		}
		result.end = tokens[p.at-1].span.end
		if !p.peek("+") {
			break
		}
		p.need("+")
	}
	if global {
		p.need("]", "(")
		p.token('s')
		p.need(")")
	}
	p.need(";")
	if limited := budget.check(0); limited != "" {
		return nil, limited
	}
	if !p.ok || p.at != len(tokens) {
		return nil, "unsupported JavaScript literal expression or dynamic string-table rotation"
	}
	result.value = decoded.String()
	if result.value == "" {
		return nil, ""
	}
	return []jsRecovered{result}, ""
}
