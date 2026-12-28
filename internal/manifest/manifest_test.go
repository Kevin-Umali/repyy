package manifest

import "testing"

func TestParseSupportedAndUnknownManifests(t *testing.T) {
	t.Parallel()
	tests := []struct{ path, body, ecosystem, name, version string }{
		{"package.json", `{"dependencies":{"cors-parser":"1.0.0"}}`, "npm", "cors-parser", "1.0.0"},
		{"requirements.txt", "openaii==1.2.3\n", "pip", "openaii", "==1.2.3"},
		{"go.mod", "module x\nrequire github.com/utilizedsun/layout v1.0.0\n", "go", "github.com/utilizedsun/layout", "v1.0.0"},
		{"Cargo.toml", "[dependencies]\ntinymember = \"1.0.0\"\n", "rust", "tinymember", "1.0.0"},
		{"pom.xml", `<project><dependencies><dependency><groupId>org.mvnpm</groupId><artifactId>posthog-node</artifactId><version>1.0.0</version></dependency></dependencies></project>`, "maven", "org.mvnpm:posthog-node", "1.0.0"},
		{"Gemfile", "gem 'rack', '1.0.0'\n", "rubygems", "rack", "1.0.0"},
		{"composer.json", `{"require":{"vendor/pkg":"1.0.0"}}`, "composer", "vendor/pkg", "1.0.0"},
		{"packages.config", `<packages><package id="StripeApi.Net" version="1.0.0"/></packages>`, "nuget", "StripeApi.Net", "1.0.0"},
		{"Directory.Packages.props", `<Project><ItemGroup><PackageVersion Include="StripeApi.Net" Version="1.0.0" /></ItemGroup></Project>`, "nuget", "StripeApi.Net", "1.0.0"},
	}
	for _, tc := range tests {
		t.Run(tc.path, func(t *testing.T) {
			got, ok := Parse(tc.path, []byte(tc.body))
			if !ok || len(got) != 1 || got[0].Ecosystem != tc.ecosystem || got[0].Name != tc.name || got[0].Version != tc.version || got[0].Line < 1 {
				t.Fatalf("got %#v, supported=%v", got, ok)
			}
		})
	}
	if got, ok := Parse("README.md", []byte("x")); ok || got != nil {
		t.Fatalf("unknown file parsed: %#v, supported=%v", got, ok)
	}
}

func TestDeclarationLineUsesIdentifierBoundaries(t *testing.T) {
	t.Parallel()
	data := []byte("{\r\n  \"foobar\": \"my-foo\",\r\n  \"foo\": \"2.0.0\",\n  \"café+tools\": \"foo\"\n}\n")
	for token, want := range map[string]int{
		"foo": 3, "foobar": 2, "café+tools": 4, "bar": 0, "": 0, "\r\n": 0,
	} {
		if got := DeclarationLine(data, token); got != want {
			t.Errorf("DeclarationLine(%q) = %d, want %d", token, got, want)
		}
	}
}

func TestNPMAliasExposesResolvedPackageIdentity(t *testing.T) {
	t.Parallel()
	data := []byte(`{
  "description": "@fixture/actual",
  "dependencies": {"expected":"npm:@fixture/actual@1.2.3"}
}`)
	got, ok := Parse("package.json", data)
	if !ok || len(got) != 2 {
		t.Fatalf("npm alias target was not parsed: %+v", got)
	}
	for _, dependency := range got {
		if dependency.Name == "@fixture/actual" {
			if dependency.Version != "1.2.3" || dependency.Alias != "expected" || dependency.Line != 3 {
				t.Fatalf("alias target lost provenance: %+v", dependency)
			}
			return
		}
	}
	t.Fatalf("actual npm package identity missing: %+v", got)
}

func TestLegacyNPMLockIncludesNestedResolvedDependencies(t *testing.T) {
	t.Parallel()
	data := []byte(`{"lockfileVersion":1,"dependencies":{"parent":{"version":"1.0.0","dependencies":{"process-log":{"version":"2.0.0"}}}}}`)
	for _, path := range []string{"package-lock.json", "npm-shrinkwrap.json"} {
		dependencies, supported := Parse(path, data)
		if !supported {
			t.Fatalf("%s unsupported", path)
		}
		var found bool
		for _, dependency := range dependencies {
			if dependency.Name == "process-log" && dependency.Version == "2.0.0" && dependency.Scope == "lockfile" && dependency.Line == 1 {
				found = true
			}
		}
		if !found {
			t.Fatalf("%s lost nested resolved package: %+v", path, dependencies)
		}
	}
}
