package intel

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// PackageMatch describes why a declared dependency matched the snapshot.
type PackageMatch struct {
	Indicator            Package
	VersionMatched       bool
	RangePotential       bool
	ExactOutsideAffected bool
	DeclaredVersion      string
}

// Database provides indexed access to a validated intelligence snapshot.
type Database struct {
	packages map[string][]Package
	hashes   map[string]FileHash
}

// Builtin indexes a copy of the embedded package and hash indicators.
func Builtin() *Database {
	return NewDatabase(Packages, FileHashes)
}

// NewDatabase indexes copies of validated package and file-hash indicators.
func NewDatabase(packages []Package, hashes []FileHash) *Database {
	d := &Database{packages: make(map[string][]Package), hashes: make(map[string]FileHash)}
	for _, p := range packages {
		key := strings.ToLower(p.Ecosystem + "\x00" + p.Name)
		p.Affected = slices.Clone(p.Affected)
		p.Aliases = slices.Clone(p.Aliases)
		p.References = slices.Clone(p.References)
		d.packages[key] = append(d.packages[key], p)
	}
	for _, h := range hashes {
		h.References = slices.Clone(h.References)
		d.hashes[strings.ToLower(h.SHA256)] = h
	}
	return d
}

// Tags, partial versions and local or aliased dependencies do not establish
// which npm release was installed, even if they occur in a lockfile.
var npmRelease = regexp.MustCompile(`^=?v?(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$`)

// MatchPackage returns indicators for an ecosystem package declaration.
func (d *Database) MatchPackage(ecosystem, name, version string) []PackageMatch {
	if d == nil {
		return nil
	}
	entries := d.packages[strings.ToLower(ecosystem+"\x00"+name)]
	out := make([]PackageMatch, 0, len(entries))
	if len(entries) == 0 {
		return out
	}
	pinned := exactVersion(version)
	if strings.EqualFold(ecosystem, "npm") && !npmRelease.MatchString(strings.TrimSpace(version)) {
		pinned = ""
	}
	for _, p := range entries {
		matched := affected(pinned, p.Affected)
		rangePotential := rangeCanInclude(version, p.Affected)
		exactOutsideAffected := !matched && pinned != "" && allExactAffected(p.Affected)
		p.Affected = slices.Clone(p.Affected)
		p.Aliases = slices.Clone(p.Aliases)
		p.References = slices.Clone(p.References)
		out = append(out, PackageMatch{Indicator: p, VersionMatched: matched, RangePotential: rangePotential, ExactOutsideAffected: exactOutsideAffected, DeclaredVersion: version})
	}
	return out
}

func allExactAffected(ranges []string) bool {
	if len(ranges) == 0 {
		return false
	}
	for _, value := range ranges {
		if !strings.HasPrefix(strings.TrimSpace(value), "=") || exactVersion(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(value), "="))) == "" {
			return false
		}
	}
	return true
}

func affected(declared string, ranges []string) bool {
	declared = exactVersion(declared)
	if declared == "" {
		return false
	}
	for _, r := range ranges {
		r = strings.TrimSpace(r)
		if r == "> 0" || r == ">= 0" || r == ">=0" {
			return true
		}
		if strings.HasPrefix(r, "=") && exactVersion(strings.TrimPrefix(r, "=")) == declared {
			return true
		}
		if !strings.ContainsAny(r, "<>=|,* ") && exactVersion(r) == declared {
			return true
		}
		for _, op := range []string{"<=", ">=", "<", ">"} {
			if strings.HasPrefix(r, op) {
				if cmp, ok := compareVersion(declared, strings.TrimSpace(strings.TrimPrefix(r, op))); ok && ((op == "<=" && cmp <= 0) || (op == ">=" && cmp >= 0) || (op == "<" && cmp < 0) || (op == ">" && cmp > 0)) {
					return true
				}
			}
		}
	}
	return false
}

func compareVersion(a, b string) (int, bool) {
	parse := func(v string) ([]int, bool) {
		v = strings.TrimPrefix(strings.TrimSpace(v), "v")
		parts := strings.Split(strings.SplitN(v, "-", 2)[0], ".")
		if len(parts) == 0 {
			return nil, false
		}
		out := make([]int, 3)
		for i := 0; i < len(parts) && i < 3; i++ {
			n, err := strconv.Atoi(parts[i])
			if err != nil {
				return nil, false
			}
			out[i] = n
		}
		return out, true
	}
	aa, okA := parse(a)
	bb, okB := parse(b)
	if !okA || !okB {
		return 0, false
	}
	for i := range aa {
		if aa[i] < bb[i] {
			return -1, true
		}
		if aa[i] > bb[i] {
			return 1, true
		}
	}
	return 0, true
}

func exactVersion(v string) string {
	v = strings.TrimSpace(v)
	if strings.ContainsAny(v, "*|, <>^~") {
		return ""
	}
	v = strings.TrimLeft(v, "=v ")
	// The x in a prerelease such as 1.2.3-next is not a wildcard.
	if strings.ContainsAny(v, "xX") && !npmRelease.MatchString(v) {
		return ""
	}
	return v
}

// rangeCanInclude is deliberately limited to npm caret/tilde ranges and
// all-version advisories. Unsupported ranges remain an unknown name match.
func rangeCanInclude(declared string, affectedRanges []string) bool {
	declared = strings.TrimSpace(declared)
	if declared == "" || exactVersion(declared) != "" {
		return false
	}
	for _, affectedRange := range affectedRanges {
		if affectedRange == ">= 0" || affectedRange == "> 0" {
			return true
		}
		if !strings.HasPrefix(affectedRange, "=") || !(strings.HasPrefix(declared, "^") || strings.HasPrefix(declared, "~")) {
			continue
		}
		base := exactVersion(strings.TrimSpace(declared[1:]))
		candidate := exactVersion(strings.TrimSpace(strings.TrimPrefix(affectedRange, "=")))
		if base == "" || candidate == "" {
			continue
		}
		cmp, ok := compareVersion(candidate, base)
		if !ok || cmp < 0 {
			continue
		}
		baseParts := strings.Split(base, ".")
		candidateParts := strings.Split(candidate, ".")
		if len(baseParts) < 2 || len(candidateParts) < 2 || baseParts[0] != candidateParts[0] {
			continue
		}
		if declared[0] == '~' || baseParts[0] == "0" {
			if baseParts[1] != candidateParts[1] {
				continue
			}
		}
		if declared[0] == '^' && baseParts[0] == "0" && baseParts[1] == "0" && len(baseParts) >= 3 {
			if len(candidateParts) < 3 || baseParts[2] != candidateParts[2] {
				continue
			}
		}
		return true
	}
	return false
}

// MatchHash reports whether data exactly matches a published SHA-256 indicator.
func (d *Database) MatchHash(data []byte) (FileHash, bool) {
	if d == nil {
		return FileHash{}, false
	}
	sum := sha256.Sum256(data)
	h, ok := d.hashes[hex.EncodeToString(sum[:])]
	h.References = slices.Clone(h.References)
	return h, ok
}

// Digest identifies the complete indexed snapshot, including advisory metadata.
func (d *Database) Digest() string {
	if d == nil {
		return ""
	}
	data, _ := json.Marshal(struct {
		Packages map[string][]Package
		Hashes   map[string]FileHash
	}{d.packages, d.hashes})
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
