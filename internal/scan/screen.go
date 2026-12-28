package scan

import (
	"bytes"
	"regexp"
	"regexp/syntax"
	"strings"
	"sync"
)

// screen holds what a rule's pattern guarantees about any text it matches, so a file
// or line that cannot match is skipped without running the regular expression. The
// zero value admits everything.
type screen struct {
	// literals are lowercase ASCII strings of which every match contains one. Nil
	// means no such set was proven.
	literals   [][]byte
	minWidth   int
	nonASCII   bool
	lineOnly   bool
	unanchored bool
	run        *asciiRun
}

// minScreenLiteral keeps a one-letter literal from admitting nearly every line while
// still costing a Contains pass.
const minScreenLiteral = 2

func newScreen(pattern string) screen {
	parsed, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return screen{}
	}
	run := requiredASCIIRun(parsed)
	parsed = parsed.Simplify()
	width := minWidth(parsed)
	return screen{
		literals: requiredLiterals(parsed), minWidth: width, nonASCII: onlyNonASCII(parsed),
		lineOnly: width > 0 && !canConsumeLineBreak(parsed), unanchored: !hasLineAnchor(parsed), run: run,
	}
}

func requiredLiterals(re *syntax.Regexp) [][]byte {
	set, ok := literalSet(re)
	if !ok || len(set) == 0 {
		return nil
	}
	seen := map[string]bool{}
	literals := make([][]byte, 0, len(set))
	for _, literal := range set {
		if len(literal) < minScreenLiteral {
			return nil
		}
		if !seen[literal] {
			seen[literal] = true
			literals = append(literals, []byte(literal))
		}
	}
	return literals
}

var admitEveryLine screen

// admitsFile reports whether the file may contain a match. folded may be nil.
func (sc screen) admitsFile(folded *foldedText) bool {
	return folded == nil || sc.literals == nil || folded.containsAny(sc.literals)
}

// admitsLine reports whether line i, given as line, may contain a match.
func (sc screen) admitsLine(folded *foldedText, i int, line []byte) bool {
	if len(line) < sc.minWidth {
		return false
	}
	if sc.run != nil && !sc.run.admits(line) {
		return false
	}
	if sc.nonASCII && !hasNonASCII(line) {
		return false
	}
	if folded == nil || sc.literals == nil {
		return true
	}
	// A file's folded view is local to one scan. Whole-file checks, including
	// decoded strings and projected code, do not need a second line index.
	if folded.lines == nil {
		folded.lines = splitLines(folded.data)
	}
	return containsAny(folded.lines[i], sc.literals)
}

// A long repeated ASCII class requires an uninterrupted run, not just a long line.
type asciiRun struct {
	allowed [256]bool
	min     int
}

func (run *asciiRun) admits(data []byte) bool {
	n := 0
	for _, b := range data {
		if run.allowed[b] {
			n++
			if n >= run.min {
				return true
			}
		} else {
			n = 0
		}
	}
	return false
}

func requiredASCIIRun(re *syntax.Regexp) *asciiRun {
	switch re.Op {
	case syntax.OpCapture, syntax.OpPlus:
		return requiredASCIIRun(re.Sub[0])
	case syntax.OpRepeat:
		if re.Min < 1 {
			return nil
		}
		sub := re.Sub[0]
		if re.Min >= 8 && sub.Op == syntax.OpCharClass {
			run := &asciiRun{min: re.Min}
			for i := 0; i < len(sub.Rune); i += 2 {
				if sub.Rune[i+1] >= 128 {
					return nil
				}
				for r := sub.Rune[i]; r <= sub.Rune[i+1]; r++ {
					run.allowed[r] = true
				}
			}
			return run
		}
		return requiredASCIIRun(sub)
	case syntax.OpConcat:
		var best *asciiRun
		for _, sub := range re.Sub {
			if run := requiredASCIIRun(sub); run != nil && (best == nil || run.min > best.min) {
				best = run
			}
		}
		return best
	default:
		return nil
	}
}

// foldedText is a lowercase screening copy. Its lines align with the original,
// but Unicode folding may change byte offsets; matches use the original text.
type foldedText struct {
	unicodeFold bool
	data        []byte
	lines       [][]byte
	pairs       *bytePairs
}

// A missing adjacent pair excludes a literal without searching the entire
// file. Keeping six bits per byte bounds the index at 512 bytes. Collisions
// only cost an extra exact search.
type bytePairs [64]uint64

func (pairs *bytePairs) admits(needle []byte) bool {
	for i := 1; i < len(needle); i++ {
		if pairs[needle[i-1]&63]&(1<<(needle[i]&63)) == 0 {
			return false
		}
	}
	return true
}

func (folded *foldedText) containsAny(needles [][]byte) bool {
	for _, needle := range needles {
		if (folded.pairs == nil || folded.pairs.admits(needle)) && bytes.Contains(folded.data, needle) {
			return true
		}
	}
	return false
}

// Go regexps fold U+017F and U+212A into ASCII. Normalize these for literal
// screening too, while retaining the original input for matching.
var (
	longS      = []byte("\u017F")
	kelvinSign = []byte("\u212A")
)

func foldText(data []byte) *foldedText {
	unicodeFold := bytes.Contains(data, longS) || bytes.Contains(data, kelvinSign)
	if unicodeFold {
		data = bytes.ReplaceAll(data, longS, []byte("s"))
		data = bytes.ReplaceAll(data, kelvinSign, []byte("k"))
	}
	folded := make([]byte, len(data))
	for i, b := range data {
		if 'A' <= b && b <= 'Z' {
			b += 'a' - 'A'
		}
		folded[i] = b
	}
	text := &foldedText{data: folded, unicodeFold: unicodeFold}
	if len(folded) >= 1024 {
		text.pairs = new(bytePairs)
		for i := 1; i < len(folded); i++ {
			text.pairs[folded[i-1]&63] |= 1 << (folded[i] & 63)
		}
	}
	return text
}

func containsAny(haystack []byte, needles [][]byte) bool {
	for _, needle := range needles {
		if bytes.Contains(haystack, needle) {
			return true
		}
	}
	return false
}

func hasNonASCII(line []byte) bool {
	for _, b := range line {
		if b >= 0x80 {
			return true
		}
	}
	return false
}

func literalSet(re *syntax.Regexp) ([]string, bool) {
	switch re.Op {
	case syntax.OpLiteral:
		literal := string(re.Rune)
		for i := 0; i < len(literal); i++ {
			if literal[i] >= 0x80 {
				return nil, false
			}
		}
		return []string{strings.ToLower(literal)}, true
	case syntax.OpCapture, syntax.OpPlus:
		return literalSet(re.Sub[0])
	case syntax.OpRepeat:
		if re.Min >= 1 {
			return literalSet(re.Sub[0])
		}
		return nil, false
	case syntax.OpConcat:
		var best []string
		found := false
		consider := func(set []string) {
			if !found || shortest(set) > shortest(best) || shortest(set) == shortest(best) && len(set) < len(best) {
				best, found = set, true
			}
		}
		var run []string
		for _, sub := range re.Sub {
			if exact, ok := exactSet(sub); ok {
				if run == nil {
					run = exact
				} else if product, ok := crossProduct(run, exact); ok {
					run = product
				} else {
					consider(run)
					run = exact
				}
				continue
			}
			if run != nil {
				consider(run)
				run = nil
			}
			if set, ok := literalSet(sub); ok {
				consider(set)
			}
		}
		if run != nil {
			consider(run)
		}
		return best, found
	case syntax.OpAlternate:
		var union []string
		for _, sub := range re.Sub {
			set, ok := literalSet(sub)
			if !ok {
				return nil, false
			}
			union = append(union, set...)
		}
		return union, true
	default:
		return nil, false
	}
}

func minWidth(re *syntax.Regexp) int {
	switch re.Op {
	case syntax.OpLiteral:
		// One byte per rune is a lower bound even when case folding matches a
		// shorter encoding than the literal's own.
		return len(re.Rune)
	case syntax.OpCharClass, syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return 1
	case syntax.OpCapture, syntax.OpPlus:
		return minWidth(re.Sub[0])
	case syntax.OpRepeat:
		return re.Min * minWidth(re.Sub[0])
	case syntax.OpConcat:
		total := 0
		for _, sub := range re.Sub {
			total += minWidth(sub)
		}
		return total
	case syntax.OpAlternate:
		least := -1
		for _, sub := range re.Sub {
			if w := minWidth(sub); least < 0 || w < least {
				least = w
			}
		}
		if least < 0 {
			return 0
		}
		return least
	default:
		return 0
	}
}

// Splitting into lines creates new beginnings and ends for anchored rules.
// Word boundaries are unchanged because CR and LF are non-word characters.
func hasLineAnchor(re *syntax.Regexp) bool {
	switch re.Op {
	case syntax.OpBeginText, syntax.OpEndText, syntax.OpBeginLine, syntax.OpEndLine:
		return true
	}
	for _, sub := range re.Sub {
		if hasLineAnchor(sub) {
			return true
		}
	}
	return false
}

// A nonempty match that consumes no line delimiter is also found in splitLines.
func canConsumeLineBreak(re *syntax.Regexp) bool {
	switch re.Op {
	case syntax.OpLiteral:
		for _, r := range re.Rune {
			if r == '\n' || r == '\r' {
				return true
			}
		}
	case syntax.OpCharClass:
		for i := 0; i < len(re.Rune); i += 2 {
			if re.Rune[i] <= '\n' && re.Rune[i+1] >= '\n' || re.Rune[i] <= '\r' && re.Rune[i+1] >= '\r' {
				return true
			}
		}
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return true // The latter still consumes a stripped carriage return.
	default:
		for _, sub := range re.Sub {
			if canConsumeLineBreak(sub) {
				return true
			}
		}
	}
	return false
}

func onlyNonASCII(re *syntax.Regexp) bool {
	switch re.Op {
	case syntax.OpLiteral:
		for _, r := range re.Rune {
			if r < 0x80 {
				return false
			}
		}
		return len(re.Rune) > 0
	case syntax.OpCharClass:
		for i := 0; i < len(re.Rune); i += 2 {
			if re.Rune[i] < 0x80 {
				return false
			}
		}
		return len(re.Rune) > 0
	case syntax.OpCapture, syntax.OpPlus:
		return onlyNonASCII(re.Sub[0])
	case syntax.OpRepeat:
		return re.Min >= 1 && onlyNonASCII(re.Sub[0])
	case syntax.OpConcat:
		for _, sub := range re.Sub {
			if onlyNonASCII(sub) {
				return true
			}
		}
		return false
	case syntax.OpAlternate:
		for _, sub := range re.Sub {
			if !onlyNonASCII(sub) {
				return false
			}
		}
		return len(re.Sub) > 0
	default:
		return false
	}
}

// maxExactSet bounds how many concrete strings a small character class or a product
// of adjacent exact parts may expand into.
const maxExactSet = 64

// exactSet returns every lowercase ASCII string re can match when that set is small.
func exactSet(re *syntax.Regexp) ([]string, bool) {
	switch re.Op {
	case syntax.OpLiteral:
		return literalSet(re)
	case syntax.OpCharClass:
		seen := map[string]bool{}
		var set []string
		for i := 0; i < len(re.Rune); i += 2 {
			lo, hi := re.Rune[i], re.Rune[i+1]
			if hi >= 0x80 || int(hi-lo) >= maxExactSet {
				return nil, false
			}
			for r := lo; r <= hi; r++ {
				value := strings.ToLower(string(r))
				if !seen[value] {
					seen[value] = true
					set = append(set, value)
				}
			}
			if len(set) > maxExactSet {
				return nil, false
			}
		}
		return set, len(set) > 0
	case syntax.OpCapture:
		return exactSet(re.Sub[0])
	case syntax.OpConcat:
		run := []string{""}
		for _, sub := range re.Sub {
			exact, ok := exactSet(sub)
			if !ok {
				return nil, false
			}
			if run, ok = crossProduct(run, exact); !ok {
				return nil, false
			}
		}
		return run, true
	case syntax.OpAlternate:
		var union []string
		for _, sub := range re.Sub {
			exact, ok := exactSet(sub)
			if !ok {
				return nil, false
			}
			union = append(union, exact...)
		}
		return union, len(union) <= maxExactSet
	default:
		return nil, false
	}
}

func crossProduct(left, right []string) ([]string, bool) {
	if len(left)*len(right) > maxExactSet {
		return nil, false
	}
	out := make([]string, 0, len(left)*len(right))
	for _, l := range left {
		for _, r := range right {
			out = append(out, l+r)
		}
	}
	return out, true
}

func shortest(set []string) int {
	n := -1
	for _, s := range set {
		if n < 0 || len(s) < n {
			n = len(s)
		}
	}
	return n
}

type ruleBranch struct {
	foldedRE func() *regexp.Regexp
	screen   screen
	requires [][][]byte
}

// Branch checks only reject impossible whole-file matches; the original regexp
// still chooses every reported span, preserving alternative and greedy priority.
func newRuleBranches(pattern string) []ruleBranch {
	parsed, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return nil
	}
	for parsed.Op == syntax.OpCapture {
		parsed = parsed.Sub[0]
	}
	// A single expression can require several independent literals, too.
	// Reject missing combinations before running a full-file search.
	alternatives := []*syntax.Regexp{parsed}
	if parsed.Op == syntax.OpAlternate {
		alternatives = parsed.Sub
	}
	branches := make([]ruleBranch, 0, len(alternatives))
	for _, sub := range alternatives {
		// Most alternatives have no literal anywhere in a small repository.
		// Compile the folded matcher on the first file that passes this screen.
		branch := ruleBranch{screen: screen{literals: requiredLiterals(sub)}}
		branch.requires = requiredLiteralGroups(sub, branch.screen.literals)
		branch.foldedRE = sync.OnceValue(func() *regexp.Regexp {
			foldRegexp(sub)
			re, _ := regexp.Compile(sub.String())
			return re
		})
		branches = append(branches, branch)
	}
	return branches
}

// Each group is a separate requirement: every match contains one literal from
// every group. Keep only requirements not already implied by the main screen.
func requiredLiteralGroups(re *syntax.Regexp, primary [][]byte) [][][]byte {
	var groups [][][]byte
	var visit func(*syntax.Regexp)
	visit = func(re *syntax.Regexp) {
		if literals := requiredLiterals(re); literals != nil && !literalGroupImplies(primary, literals) {
			for _, group := range groups {
				if literalGroupImplies(group, literals) {
					return
				}
			}
			groups = append(groups, literals)
		}
		switch re.Op {
		case syntax.OpCapture, syntax.OpPlus, syntax.OpConcat:
			for _, sub := range re.Sub {
				visit(sub)
			}
		case syntax.OpRepeat:
			if re.Min > 0 {
				visit(re.Sub[0])
			}
		}
	}
	visit(re)
	return groups
}

func literalGroupImplies(left, right [][]byte) bool {
	if len(left) == 0 {
		return false
	}
	for _, literal := range left {
		if !containsAny(literal, right) {
			return false
		}
	}
	return true
}

func (branch ruleBranch) admitsFile(folded *foldedText) bool {
	if !branch.screen.admitsFile(folded) {
		return false
	}
	if folded != nil {
		for _, group := range branch.requires {
			if !folded.containsAny(group) {
				return false
			}
		}
	}
	return true
}

// foldRegexp broadens a pattern to admit its matches after ASCII folding. It is
// only a rejection filter; reported matches always come from the original regexp.
func foldRegexp(re *syntax.Regexp) {
	switch re.Op {
	case syntax.OpLiteral:
		ascii := true
		for i, r := range re.Rune {
			if 'A' <= r && r <= 'Z' {
				re.Rune[i] += 'a' - 'A'
			}
			if r >= 0x80 {
				ascii = false
			}
		}
		if ascii {
			re.Flags &^= syntax.FoldCase
		}
	case syntax.OpCharClass:
		var included [128]bool
		for i := 0; i < len(re.Rune); i += 2 {
			for r := re.Rune[i]; r <= re.Rune[i+1] && r < 128; r++ {
				included[r] = true
			}
		}
		for r := 'A'; r <= 'Z'; r++ {
			if included[r] {
				included[r+'a'-'A'] = true
			}
		}
		var ranges []rune
		appendRange := func(lo, hi rune) {
			if len(ranges) > 0 && ranges[len(ranges)-1]+1 >= lo {
				ranges[len(ranges)-1] = hi
			} else {
				ranges = append(ranges, lo, hi)
			}
		}
		for r := rune(0); r < 128; r++ {
			if !included[r] {
				continue
			}
			start := r
			for r+1 < 128 && included[r+1] {
				r++
			}
			appendRange(start, r)
		}
		for i := 0; i < len(re.Rune); i += 2 {
			if re.Rune[i+1] >= 128 {
				appendRange(max(re.Rune[i], 128), re.Rune[i+1])
			}
		}
		re.Rune = ranges
		re.Flags &^= syntax.FoldCase
	default:
		for _, sub := range re.Sub {
			foldRegexp(sub)
		}
	}
}
