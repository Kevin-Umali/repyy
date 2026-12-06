package supplychain_test

import (
	"encoding/json"
	"os"
	"testing"
)

func TestFrozenSecurityConfigurations(t *testing.T) {
	data, err := os.ReadFile("testdata/security_config.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Name, Split, Path, Rule, Body string
		Line                          int
	}
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	for _, tc := range cases {
		t.Run(tc.Name+"/"+tc.Split, func(t *testing.T) {
			findings := scanInertPackageFixture(t, tc.Path, tc.Body)
			f, found := ruleFinding(findings, tc.Rule)
			if tc.Split == "control" {
				if found {
					t.Fatalf("benign configuration flagged: %+v", f)
				}
				return
			}
			if !found {
				t.Fatalf("missing %s: %+v", tc.Rule, findings)
			}
			if f.Line != tc.Line || f.Path != tc.Path {
				t.Fatalf("wrong location: %+v, want %s:%d", f, tc.Path, tc.Line)
			}
		})
	}
}

func TestSecurityConfigurationScope(t *testing.T) {
	cases := []struct{ path, body, rule string }{
		{"notes.txt", "strict-ssl=false\n", "PKG-012"},
		{".npmrc", "; strict-ssl=false\n# strict-ssl=false\nstrict-ssl-extra=false\n", "PKG-012"},
		{".yarnrc.yml", "notes:\n  enableStrictSsl: false\nenableStrictSsl: 0\n", "YARN-003"},
		{"composer.json", "{\"extra\":{\"disable-tls\":true},\"config\":{\"secure-http\":\"false\"}}", "PHP-004"},
		{"Pipfile", "[packages]\nverify_ssl=false\n", "PY-006"},
		{"pyproject.toml", "[project]\nallow-insecure-host=['example.com']\n", "PY-006"},
		{"pip.conf", "[unrelated]\ntrusted-host=example.com\n", "PY-006"},
		{"config.toml", "[http]\ncheck-revoke=false\n", "RUST-006"},
		{".cargo/config.toml", "[build]\ncheck-revoke=false\n", "RUST-006"},
		{"config", "BUNDLE_SSL_VERIFY_MODE: '0'\n", "RUBY-003"},
	}
	for _, tc := range cases {
		t.Run(tc.path+tc.rule, func(t *testing.T) {
			if f, ok := ruleFinding(scanInertPackageFixture(t, tc.path, tc.body), tc.rule); ok {
				t.Fatalf("out-of-scope configuration flagged: %+v", f)
			}
		})
	}
}

func TestEffectiveSecurityConfiguration(t *testing.T) {
	for _, tc := range []struct {
		path, body, rule string
		want             bool
		line             int
	}{
		{".cargo/config.toml", "[HTTP]\ncheck-revoke=false\n", "RUST-006", false, 0},
		{"Pipfile", "[[source]]\nVerify_SSL=false\n", "PY-006", false, 0},
		{"uv.toml", "allow-insecure-host=[\n 'example.com'\n", "PY-006", false, 0},
		{"uv.toml", "allow-insecure-host=['example.com']\ninvalid TOML\n", "PY-006", false, 0},
		{"uv.toml", "\"allow-insecure-host\"=['example.com']\n", "PY-006", true, 1},
		{".cargo/config.toml", "[http]\n\"check-rev\\u006fke\"=false\n", "RUST-006", true, 2},
		{"composer.json", "{\"config\":{\"disable-tls\":true,\"disable-tls\":false}}", "PHP-004", false, 0},
		{"composer.json", "{\"config\":{\"disable-tls\":\"true\"}}", "PHP-004", false, 0},
		{".yarnrc.yml", "enableStrictSsl: 'false'\n", "YARN-003", true, 1},
		{".cargo/config", "[http]\ncheck-revoke=false\n", "RUST-006", true, 2},
		{".npmrc", "strict-ssl=false\nstrict-ssl=true\n", "PKG-012", false, 0},
		{".npmrc", "strict-ssl=true\nstrict-ssl=false\n", "PKG-012", true, 2},
		{"pyproject.toml", "[tool.uv]\ndescription = '''\nallow-insecure-host=['example.com']\n'''\n", "PY-006", false, 0},
		{"uv.toml", "allow-insecure-host = [\n 'example.com', # review\n]\n", "PY-006", true, 1},
		{".cargo/config.toml", "[http]\ndescription = \"\"\"\ncheck-revoke=false\n\"\"\"\n", "RUST-006", false, 0},
	} {
		t.Run(tc.path+tc.body, func(t *testing.T) {
			f, found := ruleFinding(scanInertPackageFixture(t, tc.path, tc.body), tc.rule)
			if found != tc.want || found && f.Line != tc.line {
				t.Fatalf("found=%v finding=%+v", found, f)
			}
		})
	}
}

func TestArchivedSecurityConfigurationPath(t *testing.T) {
	for _, path := range []string{"archive.zip!.cargo/config", "archive.zip!.cargo/config.toml", "archive.zip!.bundle/config"} {
		id, body := "RUST-006", "[http]\ncheck-revoke=false\n"
		if path == "archive.zip!.bundle/config" {
			id, body = "RUBY-003", "BUNDLE_SSL_VERIFY_MODE: '0'\n"
		}
		// The file name reproduces the scanner's virtual archive location contract.
		findings := scanInertPackageFixture(t, path, body)
		f, ok := ruleFinding(findings, id)
		if !ok || f.Path != path {
			t.Fatalf("archive path lost: %+v", findings)
		}
	}
}
