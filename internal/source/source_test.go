package source

import (
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuthenticatedCloneFailureDoesNotExposeCredentials(t *testing.T) {
	if os.PathSeparator == '\\' {
		t.Skip("shell fixture requires Unix")
	}
	secret := "fixture-private-token"
	t.Setenv("GITHUB_TOKEN", secret)
	encoded := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + secret))
	bin := t.TempDir()
	script := "#!/bin/sh\n" + "printf '%s\\n' '" + secret + "' '" + encoded + "' >&2\nexit 1\n"
	if err := os.WriteFile(filepath.Join(bin, "git"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	_, err := Prepare(context.Background(), "https://github.com/example/repo.git", Options{})
	if err == nil || strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), encoded) {
		t.Fatalf("authenticated clone leaked credential in error: %v", err)
	}
}

func TestPrepareLocalDirectory(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	// A supplied .git directory must never cause local preparation to run Git.
	t.Setenv("PATH", t.TempDir())
	p, err := Prepare(context.Background(), dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if p.Remote || p.Path == "" {
		t.Fatalf("unexpected prepared target: %+v", p)
	}
}

func TestPrepareCanonicalizesDirectorySymlink(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	link := filepath.Join(t.TempDir(), "review")
	if err := os.Symlink(dir, link); err != nil {
		t.Skipf("directory symlinks unavailable: %v", err)
	}
	prepared, err := Prepare(context.Background(), link, Options{})
	if err != nil {
		t.Fatal(err)
	}
	want, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	if prepared.Path != want || prepared.Target != link {
		t.Fatalf("symlink target lost or unresolved: %+v", prepared)
	}
}

func TestSecureGitEnvironmentIsNonInteractive(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "secret-for-test")
	t.Setenv("GH_TOKEN", "inert-gh-cli")
	t.Setenv("GITLAB_TOKEN", "inert-gitlab")
	t.Setenv("BITBUCKET_TOKEN", "inert-bitbucket")
	t.Setenv("GIT_SSH_COMMAND", "malicious-helper")
	t.Setenv("GIT_SSL_NO_VERIFY", "1")
	t.Setenv("GIT_EXEC_PATH", "/tmp/untrusted-git-helpers")
	t.Setenv("GIT_CONFIG_COUNT", "99")
	env := secureGitEnv("https://github.com/org/private.git")
	want := map[string]bool{"GIT_CONFIG_NOSYSTEM=1": false, "GIT_TERMINAL_PROMPT=0": false, "GIT_ALLOW_PROTOCOL=https": false, "GIT_PROTOCOL_FROM_USER=0": false, "GCM_INTERACTIVE=Never": false}
	for _, item := range env {
		if strings.HasPrefix(item, "GITHUB_TOKEN=") || strings.HasPrefix(item, "GH_TOKEN=") || strings.HasPrefix(item, "GITLAB_TOKEN=") || strings.HasPrefix(item, "BITBUCKET_TOKEN=") {
			t.Error("raw provider variable reached Git")
		}
		if _, ok := want[item]; ok {
			want[item] = true
		}
		if item == "GIT_SSH_COMMAND=malicious-helper" || item == "GIT_SSL_NO_VERIFY=1" ||
			item == "GIT_EXEC_PATH=/tmp/untrusted-git-helpers" || item == "GIT_CONFIG_COUNT=99" {
			t.Fatal("inherited Git execution setting was not removed")
		}
	}
	for key, found := range want {
		if !found {
			t.Errorf("missing %s", key)
		}
	}
	if got := os.Getenv("GITHUB_TOKEN"); got != "secret-for-test" {
		t.Fatal("test setup changed")
	}
}

func TestPrepareLimitsAuthenticationToCloneAndChecksRevision(t *testing.T) {
	if os.PathSeparator == '\\' {
		t.Skip("shell fixture requires Unix")
	}
	bin := t.TempDir()
	expected := base64.StdEncoding.EncodeToString([]byte("x-access-token:inert-provider"))
	script := `#!/bin/sh
case "$*" in
  *"rev-parse HEAD")
    if [ -n "$GIT_CONFIG_VALUE_0" ]; then : > "$FAKE_REVISION_AUTH"; fi
    printf '%s\n' "$FAKE_REVISION" ;;
  *clone*"https://github.com/org/repo "*)
    [ "$GIT_CONFIG_KEY_0" = "http.https://github.com/.extraHeader" ] || exit 1
    [ "$GIT_CONFIG_VALUE_0" = "Authorization: Basic ` + expected + `" ] || exit 1 ;;
  *clone*) [ -z "$GIT_CONFIG_VALUE_0" ] || exit 1 ;;
  *) exit 3 ;;
esac
`
	if err := os.WriteFile(filepath.Join(bin, "git"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	t.Setenv("GITHUB_TOKEN", "inert-provider")
	marker := filepath.Join(bin, "revision-auth")
	t.Setenv("FAKE_REVISION_AUTH", marker)
	for _, tc := range []struct{ target, revision string }{
		{"https://github.com/org/repo", strings.Repeat("a", 40)},
		{"ssh://github.com/org/repo", strings.Repeat("b", 64)},
		{"https://github.com:8443/org/repo", strings.Repeat("c", 40)},
		{"https://example.invalid/org/repo", strings.Repeat("d", 40)},
		{"https://github.com/org/repo", "invalid-revision"},
	} {
		t.Setenv("FAKE_REVISION", tc.revision)
		prepared, err := Prepare(context.Background(), tc.target, Options{})
		if err == nil {
			if err := prepared.Cleanup(); err != nil {
				t.Fatal(err)
			}
		}
		if tc.revision == "invalid-revision" {
			if err == nil {
				t.Error("accepted invalid revision from Git")
			}
		} else if err != nil || prepared.Revision != tc.revision {
			t.Errorf("%s: incorrect clone authentication or revision lookup: %v", tc.target, err)
		}
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Error("local revision lookup received clone credentials")
	}
}

func TestSecureGitEnvironmentAllowsOnlyRequestedSSHProtocol(t *testing.T) {
	t.Parallel()
	env := secureGitEnv("git@example.com:team/repo.git")
	for _, item := range env {
		if item == "GIT_ALLOW_PROTOCOL=ssh" {
			return
		}
	}
	t.Fatal("SSH clone did not restrict Git to the SSH protocol")
}

func TestRejectsRemoteURLsContainingSecretsWithoutLeakingThem(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	for _, tc := range []struct {
		input   string
		secrets []string
	}{
		{"https://user:secret@example.com/repo.git", []string{"secret"}},
		{"https://example.com/repo.git?token=secret#fragment", []string{"secret", "token=", "#fragment"}},
		{"git@example.invalid:team/repo?code=inert-query", []string{"inert-query"}},
		{"git@example.invalid:team/repo#inert-fragment", []string{"inert-fragment"}},
		{"ssh://example.invalid/%zz?code=inert-query", []string{"inert-query"}},
	} {
		_, err := Prepare(context.Background(), tc.input, Options{})
		if err == nil || strings.Contains(err.Error(), "clone failed") {
			t.Errorf("expected rejection for %q", tc.input)
			continue
		}
		for _, secret := range tc.secrets {
			if strings.Contains(err.Error(), secret) {
				t.Errorf("rejection leaked %q: %v", secret, err)
			}
		}
	}
}

func TestGitDiagnosticsRedactBeforeTrimming(t *testing.T) {
	const marker = "inert-value-from-env"
	t.Setenv("GITHUB_TOKEN", marker)
	var diagnostics gitDiagnostics
	_, _ = diagnostics.Write([]byte(marker + strings.Repeat(" ", 483) + "failed"))
	if text := diagnostics.errorText(); strings.Contains(text, "from-env") || !strings.Contains(text, "failed") {
		t.Error("trimming exposed a partial provider value or lost the failure reason")
	}
}

func TestCanonicalRemoteURL(t *testing.T) {
	t.Parallel()
	for input, want := range map[string]string{
		"https://github.com/Example/Repo.git":   "https://github.com/Example/Repo",
		"https://github.com:8443/org/repo.git":  "https://github.com:8443/org/repo",
		"https://github.com:443/org/repo.git":   "https://github.com/org/repo",
		"https://[::1]:8443/org/a%23b.git":      "https://[::1]:8443/org/a%23b",
		"ssh://host.invalid:2222/org/repo.git":  "ssh://host.invalid:2222/org/repo",
		"git@gitlab.com:group/repo.git":         "https://gitlab.com/group/repo",
		"ssh://git@bitbucket.org/team/repo.git": "https://bitbucket.org/team/repo",
	} {
		if got := canonicalRemoteURL(input); got != want {
			t.Errorf("canonicalRemoteURL(%q) = %q, want %q", input, got, want)
		}
	}
}
