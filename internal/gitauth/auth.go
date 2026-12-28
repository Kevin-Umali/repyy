// Package gitauth scopes provider credentials and identifies Git origins.
package gitauth

import (
	"encoding/base64"
	"maps"
	"net/url"
	"os"
	"slices"
	"strings"
)

var providers = map[string]string{
	"github.com":    "GITHUB_TOKEN",
	"gitlab.com":    "GITLAB_TOKEN",
	"bitbucket.org": "BITBUCKET_TOKEN",
}

// GH_TOKEN is for the GitHub CLI only. It never selects a Git clone header.
var providerVariables = append(slices.Collect(maps.Values(providers)), "GH_TOKEN")

// RepositoryURL omits credentials and keeps nonstandard origins distinct
// from public provider links. Default SSH remotes have HTTPS web URLs.
func RepositoryURL(u *url.URL) string {
	if u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "ssh") {
		return ""
	}
	path := strings.TrimSuffix(strings.TrimPrefix(u.EscapedPath(), "/"), ".git")
	if path == "" {
		return ""
	}
	host := strings.ToLower(u.Host)
	if u.Scheme == "ssh" {
		if u.Port() != "" && u.Port() != "22" {
			return "ssh://" + host + "/" + path
		}
		host = strings.TrimSuffix(host, ":22")
	} else {
		host = strings.TrimSuffix(host, ":443")
	}
	return "https://" + host + "/" + path
}

// Config returns Git configuration for the matching provider's HTTPS origin.
func Config(target string) []string {
	u, err := url.Parse(target)
	if err != nil || u.Scheme != "https" || u.User != nil || (u.Port() != "" && u.Port() != "443") {
		return nil
	}
	host := strings.ToLower(u.Hostname())
	name, ok := providers[host]
	if !ok {
		return nil
	}
	token := os.Getenv(name)
	if token == "" {
		return nil
	}
	auth := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + token))
	return []string{
		"GIT_CONFIG_COUNT=1",
		"GIT_CONFIG_KEY_0=http.https://" + host + "/.extraHeader",
		"GIT_CONFIG_VALUE_0=Authorization: Basic " + auth,
	}
}

// Environment removes provider credentials except those explicitly requested
// by a client. Git and Docker require no raw token variables.
func Environment(keep ...string) []string {
	return slices.DeleteFunc(os.Environ(), func(item string) bool {
		name, _, _ := strings.Cut(item, "=")
		for _, variable := range providerVariables {
			if strings.EqualFold(name, variable) {
				return !slices.Contains(keep, variable)
			}
		}
		return false
	})
}

// Redact removes the configured provider values from diagnostic text.
func Redact(text string) string {
	for _, variable := range providerVariables {
		if token := os.Getenv(variable); token != "" {
			text = strings.ReplaceAll(text, token, "[REDACTED]")
		}
	}
	return text
}
