// Package source safely prepares local and remote repositories for inspection.
package source

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"

	"github.com/Kevin-Umali/repyy/internal/gitauth"
	"github.com/Kevin-Umali/repyy/internal/redact"
)

const maxGitDiagnosticBytes = 8 << 10

var gitRevision = regexp.MustCompile(`^[0-9a-f]{40}(?:[0-9a-f]{24})?$`)

type gitDiagnostics struct {
	mu        sync.Mutex
	data      []byte
	truncated bool
}

func (d *gitDiagnostics) Write(p []byte) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	n := len(p)
	if n >= maxGitDiagnosticBytes {
		d.data = append(d.data[:0], p[n-maxGitDiagnosticBytes:]...)
		d.truncated = true
		return n, nil
	}
	if overflow := len(d.data) + n - maxGitDiagnosticBytes; overflow > 0 {
		copy(d.data, d.data[overflow:])
		d.data = d.data[:len(d.data)-overflow]
		d.truncated = true
	}
	d.data = append(d.data, p...)
	return n, nil
}

func (d *gitDiagnostics) errorText() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.truncated {
		// The first retained line can start partway through a credential.
		_, complete, _ := strings.Cut(string(d.data), "\n")
		return "[Git diagnostics truncated] " + sanitizeGitError(complete)
	}
	return sanitizeGitError(string(d.data))
}

// Options controls safe remote-history depth and checkout retention.
type Options struct {
	History string
	Keep    bool
}

// Prepared is a local scan target and an idempotent cleanup function.
type Prepared struct {
	Target        string
	Path          string
	Remote        bool
	RepositoryURL string
	Revision      string
	Cleanup       func() error
}

// Prepare validates a local directory or clones a remote without running hooks.
func Prepare(ctx context.Context, target string, opts Options) (Prepared, error) {
	if info, err := os.Stat(target); err == nil && info.IsDir() {
		abs, err := filepath.Abs(target)
		if err != nil {
			return Prepared{}, err
		}
		resolved, err := filepath.EvalSymlinks(abs)
		if err != nil {
			return Prepared{}, fmt.Errorf("resolve local target: %w", err)
		}
		return Prepared{Target: target, Path: resolved, Cleanup: func() error { return nil }}, nil
	}
	if !isRemote(target) {
		return Prepared{}, fmt.Errorf("target is neither a local directory nor a supported Git URL")
	}
	if hasURLCredentials(target) {
		return Prepared{}, fmt.Errorf("credentials in Git URLs are not allowed; use an SSH agent or provider token environment variable")
	}
	if hasURLQueryOrFragment(target) {
		return Prepared{}, fmt.Errorf("query strings and fragments in Git URLs are not allowed; use a provider token environment variable")
	}
	tmp, err := os.MkdirTemp("", "repyy-clone-*")
	if err != nil {
		return Prepared{}, fmt.Errorf("create isolated checkout: %w", err)
	}
	cleanup := func() error {
		if opts.Keep {
			return nil
		}
		return os.RemoveAll(tmp)
	}
	dest := filepath.Join(tmp, "repo")
	args := []string{"-c", "core.hooksPath=" + nullDevice(), "-c", "protocol.file.allow=never", "-c", "http.followRedirects=false", "clone", "--no-recurse-submodules", "--template=", "--config", "core.hooksPath=" + nullDevice()}
	switch opts.History {
	case "", "1":
		args = append(args, "--depth", "1")
	case "all":
	default:
		args = append(args, "--depth", opts.History)
	}
	args = append(args, "--", target, dest)
	cmd := exec.CommandContext(ctx, "git", args...)
	env := secureGitEnv(target)
	auth := gitauth.Config(target)
	cmd.Env = append(env, auth...)
	output := &gitDiagnostics{}
	cmd.Stdout, cmd.Stderr = output, output
	err = cmd.Run()
	if err != nil {
		if len(auth) != 0 {
			return Prepared{}, errors.Join(errors.New("safe clone failed; Git diagnostics withheld for authenticated request"), removeFailedCheckout(tmp))
		}
		return Prepared{}, errors.Join(fmt.Errorf("safe clone failed: %s", output.errorText()), removeFailedCheckout(tmp))
	}
	revisionCmd := exec.CommandContext(ctx, "git", "-c", "core.hooksPath="+nullDevice(), "-C", dest, "rev-parse", "HEAD")
	revisionCmd.Env = env
	var revisionOutput gitDiagnostics
	revisionCmd.Stdout = &revisionOutput
	if err := revisionCmd.Run(); err != nil {
		return Prepared{}, errors.Join(fmt.Errorf("resolve cloned revision: %w", err), removeFailedCheckout(tmp))
	}
	revision := strings.TrimSpace(string(revisionOutput.data))
	if revisionOutput.truncated || !gitRevision.MatchString(revision) {
		return Prepared{}, errors.Join(errors.New("invalid cloned revision"), removeFailedCheckout(tmp))
	}
	return Prepared{
		Target: target, Path: dest, Remote: true,
		RepositoryURL: canonicalRemoteURL(target),
		Revision:      revision,
		Cleanup:       cleanup,
	}, nil
}

func canonicalRemoteURL(target string) string {
	if strings.HasPrefix(target, "git@") {
		parts := strings.SplitN(strings.TrimPrefix(target, "git@"), ":", 2)
		if len(parts) == 2 {
			return "https://" + strings.ToLower(parts[0]) + "/" + strings.TrimSuffix(parts[1], ".git")
		}
		return ""
	}
	u, err := url.Parse(target)
	if err != nil {
		return ""
	}
	return gitauth.RepositoryURL(u)
}

func isRemote(v string) bool {
	if strings.HasPrefix(v, "git@") {
		host, path, ok := strings.Cut(strings.TrimPrefix(v, "git@"), ":")
		return ok && host != "" && path != ""
	}
	u, err := url.Parse(v)
	return err == nil && (u.Scheme == "https" || strings.HasPrefix(v, "ssh://")) && u.Hostname() != ""
}

func secureGitEnv(target string) []string {
	env := filteredGitEnv(gitauth.Environment())
	protocol := "https"
	if strings.HasPrefix(target, "git@") || strings.HasPrefix(target, "ssh://") {
		protocol = "ssh"
	}
	env = append(env,
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL="+nullDevice(),
		"GIT_TERMINAL_PROMPT=0",
		"GIT_ALLOW_PROTOCOL="+protocol,
		"GIT_PROTOCOL_FROM_USER=0",
		"GCM_INTERACTIVE=Never",
		"SSH_ASKPASS_REQUIRE=never",
	)
	return env
}

func filteredGitEnv(input []string) []string {
	out := make([]string, 0, len(input))
	for _, item := range input {
		name, _, _ := strings.Cut(item, "=")
		upper := strings.ToUpper(name)
		if strings.HasPrefix(upper, "GIT_") || upper == "SSH_ASKPASS" || upper == "SSH_ASKPASS_REQUIRE" {
			continue
		}
		out = append(out, item)
	}
	return out
}

func hasURLCredentials(target string) bool {
	u, err := url.Parse(target)
	return err == nil && u.User != nil
}

func hasURLQueryOrFragment(target string) bool {
	// Git's user@host:path syntax isn't parsed as a URL by net/url.
	return strings.ContainsAny(target, "?#")
}

func nullDevice() string {
	if runtime.GOOS == "windows" {
		return "NUL"
	}
	return "/dev/null"
}

func sanitizeGitError(v string) string {
	v = redact.Text(gitauth.Redact(strings.TrimSpace(v)))
	if len(v) > 500 {
		v = v[len(v)-500:]
	}
	return strings.ToValidUTF8(v, "�")
}

func removeFailedCheckout(path string) error {
	if err := os.RemoveAll(path); err != nil {
		return errors.New("temporary checkout cleanup failed; private files may remain in the system temporary directory")
	}
	return nil
}
