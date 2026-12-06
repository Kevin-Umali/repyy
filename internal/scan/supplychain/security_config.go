package supplychain

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Kevin-Umali/repyy/internal/model"
	"github.com/pelletier/go-toml/v2"
	"github.com/pelletier/go-toml/v2/unstable"
	"gopkg.in/yaml.v3"
)

func (d Detector) scanSecurityConfig(path string, data []byte, add func(model.Finding)) {
	base := strings.ToLower(filepath.Base(innerPath(path)))
	if base == "config" && filepath.Base(filepath.Dir(innerPath(path))) == ".cargo" {
		base = "config.toml"
	}
	report := func(id string, line int, key string) {
		message := "Package configuration weakens transport or integrity verification"
		remediation := "Enable certificate and package integrity verification before fetching dependencies."
		if id == "RUST-006" {
			message = "Cargo disables certificate revocation checks on Windows"
			remediation = "Keep http.check-revoke enabled on Windows when fetching dependencies."
		}
		f := d.finding(id, "package-verification", model.SeverityHigh, model.ConfidenceHigh, path, line, message, key, remediation)
		f.Context = "manifest"
		f.Disposition = model.DispositionReview
		add(f)
	}
	switch base {
	case ".yarnrc.yml", "composer.json", "config":
		if base == "config" && filepath.Base(filepath.Dir(innerPath(path))) != ".bundle" {
			return
		}
		if base == "composer.json" && !json.Valid(data) {
			return
		}
		var doc yaml.Node
		if yaml.Unmarshal(data, &doc) != nil || len(doc.Content) != 1 {
			return
		}
		mapping := doc.Content[0]
		if mapping.Kind != yaml.MappingNode {
			return
		}
		if base == "composer.json" {
			mapping = configField(mapping, "config")
			if mapping == nil || mapping.Kind != yaml.MappingNode {
				return
			}
		}
		lastKeys := make(map[string]int)
		for i := 0; i+1 < len(mapping.Content); i += 2 {
			lastKeys[mapping.Content[i].Value] = i
		}
		for i := 0; i+1 < len(mapping.Content); i += 2 {
			if lastKeys[mapping.Content[i].Value] != i {
				continue
			}
			key, value := mapping.Content[i], mapping.Content[i+1]
			if value.Kind != yaml.ScalarNode {
				continue
			}
			switch {
			case base == ".yarnrc.yml" && key.Value == "enableStrictSsl" && (value.Tag == "!!bool" || value.Tag == "!!str") && value.Value == "false":
				report("YARN-003", key.Line, key.Value+"="+value.Value)
			case base == ".yarnrc.yml" && key.Value == "checksumBehavior" && value.Value == "ignore":
				report("YARN-004", key.Line, key.Value+"="+value.Value)
			case base == "config" && key.Value == "BUNDLE_SSL_VERIFY_MODE" && value.Value == "0":
				report("RUBY-003", key.Line, key.Value+"="+value.Value)
			case base == "composer.json" && value.Tag == "!!bool" && (key.Value == "disable-tls" && value.Value == "true" || key.Value == "secure-http" && value.Value == "false"):
				report("PHP-004", key.Line, key.Value+"="+value.Value)
			}
		}
	case ".npmrc", "pip.conf", "pip.ini":
		// Later assignments replace earlier ones in the same section.
		last := make(map[string]rustLine)
		for _, line := range rustLines(data) {
			if line.key == "strict-ssl" || line.key == "trusted-host" {
				last[line.section+"\x00"+line.key] = line
			}
		}
		if base == ".npmrc" {
			if line := last["\x00strict-ssl"]; line.value == "false" {
				report("PKG-012", line.number, "strict-ssl=false")
			}
			return
		}
		for _, section := range []string{"global", "install", "download", "wheel"} {
			line := last[section+"\x00trusted-host"]
			host, _, _ := strings.Cut(line.value, ";")
			if strings.TrimSpace(host) != "" {
				report("PY-006", line.number, "trusted-host configured (certificate verification bypassed)")
			}
		}
	case "pipfile", "uv.toml", "pyproject.toml", "config.toml":
		if base != "config.toml" || filepath.Base(filepath.Dir(innerPath(path))) == ".cargo" {
			scanVerificationTOML(base, data, report)
		}
	}
}

func configField(mapping *yaml.Node, key string) *yaml.Node {
	for i := len(mapping.Content) - 2; i >= 0; i -= 2 {
		if mapping.Content[i].Value == key {
			return mapping.Content[i+1]
		}
	}
	return nil
}

// Read TOML keys from the syntax tree to retain the setting's source line.
// Validate candidate documents before emitting findings, including duplicate keys.
func scanVerificationTOML(base string, data []byte, report func(string, int, string)) {
	var parser unstable.Parser
	parser.Reset(data)
	var table []string
	var arrayTable bool
	type setting struct {
		rule, evidence string
		line           int
	}
	var matches []setting
	offset, line := 0, 1
	for parser.NextExpression() {
		node := parser.Expression()
		switch node.Kind {
		case unstable.Table, unstable.ArrayTable:
			table = tomlKeys(node, nil)
			arrayTable = node.Kind == unstable.ArrayTable
		case unstable.KeyValue:
			keys := tomlKeys(node, table)
			value := node.Value()
			isFalse := value.Kind == unstable.Bool && string(value.Data) == "false"
			var rule, evidence string
			switch {
			case base == "config.toml" && !arrayTable && slices.Equal(keys, []string{"http", "check-revoke"}) && isFalse:
				rule, evidence = "RUST-006", "check-revoke=false"
			case base == "pipfile" && arrayTable && slices.Equal(keys, []string{"source", "verify_ssl"}) && isFalse:
				rule, evidence = "PY-006", "verify_ssl=false"
			case !arrayTable && ((base == "uv.toml" && slices.Equal(keys, []string{"allow-insecure-host"})) ||
				(base == "pyproject.toml" && slices.Equal(keys, []string{"tool", "uv", "allow-insecure-host"}))) && configuredHosts(value):
				rule, evidence = "PY-006", "allow-insecure-host configured (certificate verification bypassed)"
			default:
				continue
			}
			position := int(value.Next().Raw.Offset)
			line += bytes.Count(data[offset:position], []byte{'\n'})
			offset = position
			matches = append(matches, setting{rule, evidence, line})
		}
	}
	if len(matches) == 0 || parser.Error() != nil {
		return
	}
	var document map[string]any
	if toml.Unmarshal(data, &document) == nil {
		for _, m := range matches {
			report(m.rule, m.line, m.evidence)
		}
	}
}

func tomlKeys(node *unstable.Node, prefix []string) []string {
	keys := slices.Clip(prefix)
	iter := node.Key()
	for iter.Next() {
		keys = append(keys, string(iter.Node().Data))
	}
	return keys
}

func configuredHosts(value *unstable.Node) bool {
	if value.Kind != unstable.Array {
		return false
	}
	found := false
	children := value.Children()
	for children.Next() {
		item := children.Node()
		if item.Kind != unstable.String {
			return false
		}
		found = found || len(bytes.TrimSpace(item.Data)) > 0
	}
	return found
}
