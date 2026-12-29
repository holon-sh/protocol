package recipe

import (
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/holon-sh/protocol/bases"
)

var pythonCandidates = []struct {
	version string
	major   int
	minor   int
	base    string
}{
	{version: "3.14", major: 3, minor: 14, base: bases.RuntimePython314},
	{version: "3.13", major: 3, minor: 13, base: bases.RuntimePython313},
	{version: "3.15", major: 3, minor: 15, base: bases.RuntimePython315},
}

// SelectPythonVersion resolves the Python runtime series ("3.13", "3.14", or "3.15") from an optional
// .python-version file and an optional PEP 440 requires-python specifier from pyproject.toml.
func SelectPythonVersion(pythonVersionFile, requiresPython string) (string, error) {
	specs, err := parsePEP440Specifiers(requiresPython)
	if err != nil {
		return "", fmt.Errorf("requires-python %q: %w", requiresPython, err)
	}

	if raw := firstVersionLine(pythonVersionFile); raw != "" {
		major, minor, ok := parsePythonVersionPin(raw)
		if !ok {
			return "", fmt.Errorf("unsupported Python version %q in .python-version (supported: 3.13, 3.14, 3.15)", raw)
		}
		selected := ""
		for _, c := range pythonCandidates {
			if c.major == major && c.minor == minor {
				selected = c.version
				break
			}
		}
		if selected == "" {
			return "", fmt.Errorf("unsupported Python version %q in .python-version (supported: 3.13, 3.14, 3.15)", raw)
		}
		if !matchesAllSpecs(specs, major, minor) {
			return "", fmt.Errorf(".python-version %q conflicts with requires-python %q", raw, requiresPython)
		}
		return selected, nil
	}

	for _, c := range pythonCandidates {
		if matchesAllSpecs(specs, c.major, c.minor) {
			return c.version, nil
		}
	}
	return "", fmt.Errorf("requires-python %q is not supported (supported Python versions: 3.13, 3.14, 3.15)", requiresPython)
}

func pythonRuntimeBase(version string) string {
	for _, c := range pythonCandidates {
		if c.version == version {
			return c.base
		}
	}
	return bases.RuntimePython314
}

func firstVersionLine(content string) string {
	for _, line := range strings.Split(content, "\n") {
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		line = strings.TrimSpace(line)
		if line != "" {
			return line
		}
	}
	return ""
}

func parsePythonVersionPin(raw string) (major, minor int, ok bool) {
	s := strings.TrimPrefix(strings.TrimSpace(raw), "cpython-")
	parts := strings.Split(s, ".")
	if len(parts) < 2 {
		return 0, 0, false
	}
	maj, err := strconv.Atoi(parts[0])
	if err != nil || maj < 0 {
		return 0, 0, false
	}
	minPart := parts[1]
	minVal, err := strconv.Atoi(minPart)
	if err != nil || minVal < 0 {
		return 0, 0, false
	}
	if len(parts) >= 3 {
		rest := parts[2]
		if rest == "" {
			return 0, 0, false
		}
		if rest != "*" && !startsWithDigit(rest) {
			return 0, 0, false
		}
	}
	return maj, minVal, true
}

func startsWithDigit(s string) bool {
	return len(s) > 0 && s[0] >= '0' && s[0] <= '9'
}

type pep440Spec struct {
	op       string
	epoch    int
	major    int
	minor    int
	hasMin   bool
	patch    int
	hasPatch bool
	wildcard bool
}

func parsePEP440Specifiers(raw string) ([]pep440Spec, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	clauses := strings.Split(raw, ",")
	specs := make([]pep440Spec, 0, len(clauses))
	for _, clause := range clauses {
		clause = strings.TrimSpace(clause)
		if clause == "" {
			continue
		}
		spec, err := parseOnePEP440Spec(clause)
		if err != nil {
			return nil, err
		}
		specs = append(specs, spec)
	}
	return specs, nil
}

func parseOnePEP440Spec(clause string) (pep440Spec, error) {
	ops := []string{"===", "~=", "==", "!=", "<=", ">=", "<", ">"}
	var op, ver string
	for _, candidate := range ops {
		if strings.HasPrefix(clause, candidate) {
			op = candidate
			ver = strings.TrimSpace(clause[len(candidate):])
			break
		}
	}
	if op == "" || ver == "" {
		return pep440Spec{}, fmt.Errorf("invalid specifier %q", clause)
	}
	// Strip optional PEP 440 local version identifier (+...).
	if idx := strings.IndexByte(ver, '+'); idx >= 0 {
		ver = ver[:idx]
	}
	if strings.HasPrefix(ver, "v") || strings.HasPrefix(ver, "V") {
		ver = ver[1:]
	}

	var spec pep440Spec
	spec.op = op

	if epochStr, rest, hasEpoch := strings.Cut(ver, "!"); hasEpoch {
		if epochStr == "" || strings.ContainsRune(rest, '!') || !allDigits(epochStr) {
			return pep440Spec{}, fmt.Errorf("invalid epoch in %q", clause)
		}
		epoch, err := strconv.Atoi(epochStr)
		if err != nil {
			return pep440Spec{}, fmt.Errorf("invalid epoch in %q", clause)
		}
		spec.epoch = epoch
		ver = rest
	}

	parts := strings.Split(ver, ".")
	if len(parts) == 0 || parts[0] == "" {
		return pep440Spec{}, fmt.Errorf("invalid version in %q", clause)
	}

	maj, err := parseLeadingInt(parts[0])
	if err != nil {
		return pep440Spec{}, fmt.Errorf("invalid major version in %q", clause)
	}
	spec.major = maj

	if len(parts) >= 2 {
		if parts[1] == "*" {
			spec.wildcard = true
			if len(parts) > 2 {
				return pep440Spec{}, fmt.Errorf("invalid wildcard in %q", clause)
			}
		} else {
			minVal, err := parseLeadingInt(parts[1])
			if err != nil {
				return pep440Spec{}, fmt.Errorf("invalid minor version in %q", clause)
			}
			spec.minor = minVal
			spec.hasMin = true
		}
	}
	if len(parts) >= 3 {
		if parts[2] == "*" {
			spec.wildcard = true
			if len(parts) > 3 {
				return pep440Spec{}, fmt.Errorf("invalid wildcard in %q", clause)
			}
		} else {
			patchVal, err := parseLeadingInt(parts[2])
			if err != nil {
				return pep440Spec{}, fmt.Errorf("invalid patch version in %q", clause)
			}
			spec.patch = patchVal
			spec.hasPatch = true
		}
	}

	if spec.wildcard && op != "==" && op != "!=" {
		return pep440Spec{}, fmt.Errorf("wildcard not allowed with operator %q in %q", op, clause)
	}
	if op == "~=" && !spec.hasMin {
		return pep440Spec{}, fmt.Errorf("compatible release operator requires at least major.minor in %q", clause)
	}
	return spec, nil
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func parseLeadingInt(seg string) (int, error) {
	if seg == "" {
		return 0, fmt.Errorf("empty segment")
	}
	i := 0
	for i < len(seg) && seg[i] >= '0' && seg[i] <= '9' {
		i++
	}
	if i == 0 {
		return 0, fmt.Errorf("non-numeric segment %q", seg)
	}
	return strconv.Atoi(seg[:i])
}

func matchesAllSpecs(specs []pep440Spec, major, minor int) bool {
	minPatch, maxPatch := 0, math.MaxInt
	var excluded map[int]bool
	for _, s := range specs {
		if !s.matches(major, minor) {
			return false
		}
		if s.epoch == 0 && s.hasMin && s.major == major && s.minor == minor && s.hasPatch && !s.wildcard {
			switch s.op {
			case "==", "===":
				minPatch = max(minPatch, s.patch)
				maxPatch = min(maxPatch, s.patch)
			case ">=", "~=":
				minPatch = max(minPatch, s.patch)
			case ">":
				if s.patch == math.MaxInt {
					return false
				}
				minPatch = max(minPatch, s.patch+1)
			case "<=":
				maxPatch = min(maxPatch, s.patch)
			case "<":
				maxPatch = min(maxPatch, s.patch-1)
			case "!=":
				if excluded == nil {
					excluded = map[int]bool{}
				}
				excluded[s.patch] = true
			}
		}
	}
	for p := minPatch; p <= maxPatch; p++ {
		if !excluded[p] {
			return true
		}
		if p == math.MaxInt {
			break
		}
	}
	return false
}

func (s pep440Spec) matches(cMaj, cMin int) bool {
	if s.epoch != 0 {
		switch s.op {
		case "!=", "<", "<=":
			return true
		default:
			return false
		}
	}
	if !s.hasMin {
		switch s.op {
		case "==", "===":
			if s.wildcard {
				return cMaj == s.major
			}
			return cMaj == s.major && cMin == 0
		case "!=":
			if s.wildcard {
				return cMaj != s.major
			}
			return !(cMaj == s.major && cMin == 0)
		case ">=":
			return cMaj >= s.major
		case ">":
			return cMaj > s.major || (cMaj == s.major && cMin > 0)
		case "<":
			return cMaj < s.major
		case "<=":
			return cMaj < s.major || (cMaj == s.major && cMin == 0)
		default:
			return false
		}
	}

	cmp := compareMajorMinor(cMaj, cMin, s.major, s.minor)
	switch s.op {
	case "==", "===":
		return cmp == 0
	case "!=":
		if s.hasPatch && !s.wildcard {
			return true
		}
		return cmp != 0
	case ">=":
		return cmp >= 0
	case ">":
		if s.hasPatch {
			return cmp >= 0
		}
		return cmp > 0
	case "<":
		return cmp < 0
	case "<=":
		return cmp <= 0
	case "~=":
		if s.hasPatch {
			return cMaj == s.major && cMin == s.minor
		}
		return cMaj == s.major && cMin >= s.minor
	default:
		return false
	}
}

func compareMajorMinor(aMaj, aMin, bMaj, bMin int) int {
	if aMaj != bMaj {
		if aMaj < bMaj {
			return -1
		}
		return 1
	}
	if aMin < bMin {
		return -1
	}
	if aMin > bMin {
		return 1
	}
	return 0
}
