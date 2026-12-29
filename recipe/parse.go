package recipe

import (
	"bytes"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

type pyprojectMeta struct {
	RequiresPython   string
	WorkspaceMembers []string
	WorkspaceExclude []string
	SourcePaths      []string
}

func parsePyproject(data []byte) (pyprojectMeta, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return pyprojectMeta{}, nil
	}
	root, err := parseTOML(string(data))
	if err != nil {
		return pyprojectMeta{}, err
	}
	var meta pyprojectMeta
	if proj, ok := lookupTable(root, "project"); ok {
		if req, ok := proj["requires-python"].(string); ok {
			meta.RequiresPython = req
		}
	}
	if ws, ok := lookupTable(root, "tool", "uv", "workspace"); ok {
		meta.WorkspaceMembers = stringSlice(ws["members"])
		meta.WorkspaceExclude = stringSlice(ws["exclude"])
	}
	if sources, ok := lookupTable(root, "tool", "uv", "sources"); ok {
		meta.SourcePaths = extractUVSourcePaths(sources)
	}
	return meta, nil
}

func lookupTable(root map[string]any, keys ...string) (map[string]any, bool) {
	cur := root
	for _, k := range keys {
		v, ok := cur[k]
		if !ok {
			return nil, false
		}
		next, ok := v.(map[string]any)
		if !ok {
			return nil, false
		}
		cur = next
	}
	return cur, true
}

func stringSlice(v any) []string {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	var out []string
	for _, item := range arr {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func extractUVSourcePaths(sources map[string]any) []string {
	var paths []string
	collect := func(v any) {
		switch x := v.(type) {
		case map[string]any:
			if p, ok := x["path"].(string); ok && p != "" {
				paths = append(paths, p)
			}
		case []any:
			for _, elem := range x {
				if tbl, ok := elem.(map[string]any); ok {
					if p, ok := tbl["path"].(string); ok && p != "" {
						paths = append(paths, p)
					}
				}
			}
		}
	}
	for _, v := range sources {
		collect(v)
	}
	slices.Sort(paths)
	return slices.Compact(paths)
}

// parseTOML parses the subset of TOML v1.0 used in pyproject.toml without external dependencies.
func parseTOML(src string) (map[string]any, error) {
	src = strings.TrimPrefix(src, "\xef\xbb\xbf")
	p := &tomlParser{src: src}
	root := map[string]any{}
	cur := root
	for {
		p.skipWSAndComments()
		if p.eof() {
			break
		}
		if p.peek() == '[' {
			p.pos++
			isArray := false
			if !p.eof() && p.peek() == '[' {
				isArray = true
				p.pos++
			}
			keys, err := p.parseKeyPath()
			if err != nil {
				return nil, err
			}
			p.skipInlineWS()
			if p.eof() || p.peek() != ']' {
				return nil, p.errorf("expected ']' closing table header")
			}
			p.pos++
			if isArray {
				if p.eof() || p.peek() != ']' {
					return nil, p.errorf("expected ']]' closing array-of-tables header")
				}
				p.pos++
			}
			if err := p.expectLineEnd(); err != nil {
				return nil, err
			}
			var errSet error
			if isArray {
				cur, errSet = ensureArrayTable(root, keys)
			} else {
				cur, errSet = ensureTable(root, keys)
			}
			if errSet != nil {
				return nil, errSet
			}
			continue
		}
		keys, err := p.parseKeyPath()
		if err != nil {
			return nil, err
		}
		p.skipInlineWS()
		if p.eof() || p.peek() != '=' {
			return nil, p.errorf("expected '=' after key")
		}
		p.pos++
		p.skipInlineWS()
		val, err := p.parseValue()
		if err != nil {
			return nil, err
		}
		if err := setPathValue(cur, keys, val); err != nil {
			return nil, err
		}
		if err := p.expectLineEnd(); err != nil {
			return nil, err
		}
	}
	return root, nil
}

func ensureTable(root map[string]any, keys []string) (map[string]any, error) {
	cur := root
	for _, k := range keys {
		existing, ok := cur[k]
		if !ok {
			next := map[string]any{}
			cur[k] = next
			cur = next
			continue
		}
		switch t := existing.(type) {
		case map[string]any:
			cur = t
		case []any:
			if len(t) == 0 {
				return nil, fmt.Errorf("toml key %q is an empty array", k)
			}
			last, ok := t[len(t)-1].(map[string]any)
			if !ok {
				return nil, fmt.Errorf("toml key %q is not a table", k)
			}
			cur = last
		default:
			return nil, fmt.Errorf("toml key %q conflicts with non-table value", k)
		}
	}
	return cur, nil
}

func ensureArrayTable(root map[string]any, keys []string) (map[string]any, error) {
	parent, err := ensureTable(root, keys[:len(keys)-1])
	if err != nil {
		return nil, err
	}
	last := keys[len(keys)-1]
	elem := map[string]any{}
	existing, ok := parent[last]
	if !ok {
		parent[last] = []any{elem}
		return elem, nil
	}
	arr, ok := existing.([]any)
	if !ok {
		return nil, fmt.Errorf("toml key %q conflicts with non-array value", last)
	}
	parent[last] = append(arr, elem)
	return elem, nil
}

func setPathValue(tbl map[string]any, keys []string, val any) error {
	target, err := ensureTable(tbl, keys[:len(keys)-1])
	if err != nil {
		return err
	}
	target[keys[len(keys)-1]] = val
	return nil
}

type tomlParser struct {
	src string
	pos int
}

func (p *tomlParser) eof() bool  { return p.pos >= len(p.src) }
func (p *tomlParser) peek() byte { return p.src[p.pos] }

func (p *tomlParser) errorf(format string, args ...any) error {
	line := 1 + strings.Count(p.src[:p.pos], "\n")
	return fmt.Errorf("line %d: %s", line, fmt.Sprintf(format, args...))
}

func (p *tomlParser) skipInlineWS() {
	for !p.eof() && (p.peek() == ' ' || p.peek() == '\t') {
		p.pos++
	}
}

func (p *tomlParser) skipWSAndComments() {
	for !p.eof() {
		switch p.peek() {
		case ' ', '\t', '\r', '\n':
			p.pos++
		case '#':
			for !p.eof() && p.peek() != '\n' {
				p.pos++
			}
		default:
			return
		}
	}
}

func (p *tomlParser) expectLineEnd() error {
	p.skipInlineWS()
	if p.eof() {
		return nil
	}
	if p.peek() == '#' {
		for !p.eof() && p.peek() != '\n' {
			p.pos++
		}
	}
	if p.eof() {
		return nil
	}
	if p.peek() == '\r' {
		p.pos++
		if p.eof() || p.peek() != '\n' {
			return p.errorf("truncated CR line ending")
		}
		p.pos++
		return nil
	}
	if p.peek() == '\n' {
		p.pos++
		return nil
	}
	return p.errorf("unexpected trailing token %q", p.peek())
}

func (p *tomlParser) parseKeyPath() ([]string, error) {
	var keys []string
	for {
		p.skipInlineWS()
		k, err := p.parseKeyPart()
		if err != nil {
			return nil, err
		}
		keys = append(keys, k)
		p.skipInlineWS()
		if !p.eof() && p.peek() == '.' {
			p.pos++
			continue
		}
		return keys, nil
	}
}

func (p *tomlParser) parseKeyPart() (string, error) {
	if p.eof() {
		return "", p.errorf("unexpected EOF expecting key")
	}
	switch p.peek() {
	case '"':
		return p.parseBasicString()
	case '\'':
		return p.parseLiteralString()
	default:
		start := p.pos
		for !p.eof() && isBareKeyChar(p.peek()) {
			p.pos++
		}
		if p.pos == start {
			return "", p.errorf("invalid key starting with %q", p.peek())
		}
		return p.src[start:p.pos], nil
	}
}

func isBareKeyChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '-'
}

func (p *tomlParser) parseValue() (any, error) {
	if p.eof() {
		return nil, p.errorf("unexpected EOF expecting value")
	}
	switch p.peek() {
	case '"':
		if strings.HasPrefix(p.src[p.pos:], `"""`) {
			return p.parseMultilineBasicString()
		}
		return p.parseBasicString()
	case '\'':
		if strings.HasPrefix(p.src[p.pos:], `'''`) {
			return p.parseMultilineLiteralString()
		}
		return p.parseLiteralString()
	case '[':
		return p.parseArray()
	case '{':
		return p.parseInlineTable()
	default:
		return p.parseBareValue()
	}
}

func (p *tomlParser) parseBasicString() (string, error) {
	p.pos++ // opening '"'
	var b strings.Builder
	for !p.eof() {
		ch := p.peek()
		if ch == '"' {
			p.pos++
			return b.String(), nil
		}
		if ch == '\n' || ch == '\r' {
			return "", p.errorf("unterminated basic string")
		}
		if ch == '\\' {
			p.pos++
			r, err := p.parseEscape()
			if err != nil {
				return "", err
			}
			b.WriteRune(r)
			continue
		}
		b.WriteByte(ch)
		p.pos++
	}
	return "", p.errorf("unterminated basic string")
}

func (p *tomlParser) parseMultilineBasicString() (string, error) {
	p.pos += 3 // opening '"""'
	if !p.eof() && p.peek() == '\r' {
		p.pos++
	}
	if !p.eof() && p.peek() == '\n' {
		p.pos++
	}
	var b strings.Builder
	for !p.eof() {
		if strings.HasPrefix(p.src[p.pos:], `"""`) {
			quotes := 0
			for p.pos+quotes < len(p.src) && p.src[p.pos+quotes] == '"' {
				quotes++
			}
			if quotes > 5 {
				return "", p.errorf("too many consecutive quotes in multiline string")
			}
			for i := 0; i < quotes-3; i++ {
				b.WriteByte('"')
			}
			p.pos += quotes
			return b.String(), nil
		}
		ch := p.peek()
		if ch == '\\' {
			p.pos++
			if !p.eof() && (p.peek() == ' ' || p.peek() == '\t' || p.peek() == '\r' || p.peek() == '\n') {
				sawNL := false
				for !p.eof() && (p.peek() == ' ' || p.peek() == '\t' || p.peek() == '\r' || p.peek() == '\n') {
					if p.peek() == '\n' {
						sawNL = true
					}
					p.pos++
				}
				if !sawNL {
					return "", p.errorf("invalid escape sequence")
				}
				continue
			}
			r, err := p.parseEscape()
			if err != nil {
				return "", err
			}
			b.WriteRune(r)
			continue
		}
		b.WriteByte(ch)
		p.pos++
	}
	return "", p.errorf("unterminated multiline basic string")
}

func (p *tomlParser) parseEscape() (rune, error) {
	if p.eof() {
		return 0, p.errorf("unexpected EOF in escape sequence")
	}
	ch := p.peek()
	p.pos++
	switch ch {
	case '"':
		return '"', nil
	case '\\':
		return '\\', nil
	case 'b':
		return '\b', nil
	case 'f':
		return '\f', nil
	case 'n':
		return '\n', nil
	case 'r':
		return '\r', nil
	case 't':
		return '\t', nil
	case 'u', 'U':
		width := 4
		if ch == 'U' {
			width = 8
		}
		if p.pos+width > len(p.src) {
			return 0, p.errorf("truncated unicode escape")
		}
		code, err := strconv.ParseUint(p.src[p.pos:p.pos+width], 16, 32)
		if err != nil || code > utf8.MaxRune {
			return 0, p.errorf("invalid unicode escape")
		}
		r := rune(code)
		if !utf8.ValidRune(r) {
			return 0, p.errorf("invalid unicode escape")
		}
		p.pos += width
		return r, nil
	default:
		return 0, p.errorf("invalid escape \\%c", ch)
	}
}

func (p *tomlParser) parseLiteralString() (string, error) {
	p.pos++ // opening '\''
	start := p.pos
	for !p.eof() {
		ch := p.peek()
		if ch == '\'' {
			out := p.src[start:p.pos]
			p.pos++
			return out, nil
		}
		if ch == '\n' || ch == '\r' {
			return "", p.errorf("unterminated literal string")
		}
		p.pos++
	}
	return "", p.errorf("unterminated literal string")
}

func (p *tomlParser) parseMultilineLiteralString() (string, error) {
	p.pos += 3 // opening "'''"
	if !p.eof() && p.peek() == '\r' {
		p.pos++
	}
	if !p.eof() && p.peek() == '\n' {
		p.pos++
	}
	start := p.pos
	for !p.eof() {
		if strings.HasPrefix(p.src[p.pos:], `'''`) {
			quotes := 0
			for p.pos+quotes < len(p.src) && p.src[p.pos+quotes] == '\'' {
				quotes++
			}
			if quotes > 5 {
				return "", p.errorf("too many consecutive quotes in multiline literal string")
			}
			out := p.src[start : p.pos+quotes-3]
			p.pos += quotes
			return out, nil
		}
		p.pos++
	}
	return "", p.errorf("unterminated multiline literal string")
}

func (p *tomlParser) parseArray() ([]any, error) {
	p.pos++ // '['
	var out []any
	for {
		p.skipWSAndComments()
		if p.eof() {
			return nil, p.errorf("unterminated array")
		}
		if p.peek() == ']' {
			p.pos++
			return out, nil
		}
		val, err := p.parseValue()
		if err != nil {
			return nil, err
		}
		out = append(out, val)
		p.skipWSAndComments()
		if p.eof() {
			return nil, p.errorf("unterminated array")
		}
		if p.peek() == ',' {
			p.pos++
			continue
		}
		if p.peek() == ']' {
			p.pos++
			return out, nil
		}
		return nil, p.errorf("expected ',' or ']' in array")
	}
}

func (p *tomlParser) parseInlineTable() (map[string]any, error) {
	p.pos++ // '{'
	tbl := map[string]any{}
	for {
		p.skipWSAndComments()
		if p.eof() {
			return nil, p.errorf("unterminated inline table")
		}
		if p.peek() == '}' {
			p.pos++
			return tbl, nil
		}
		keys, err := p.parseKeyPath()
		if err != nil {
			return nil, err
		}
		p.skipInlineWS()
		if p.eof() || p.peek() != '=' {
			return nil, p.errorf("expected '=' in inline table")
		}
		p.pos++
		p.skipWSAndComments()
		val, err := p.parseValue()
		if err != nil {
			return nil, err
		}
		if err := setPathValue(tbl, keys, val); err != nil {
			return nil, err
		}
		p.skipWSAndComments()
		if p.eof() {
			return nil, p.errorf("unterminated inline table")
		}
		if p.peek() == ',' {
			p.pos++
			continue
		}
		if p.peek() == '}' {
			p.pos++
			return tbl, nil
		}
		return nil, p.errorf("expected ',' or '}' in inline table")
	}
}

func (p *tomlParser) parseBareValue() (any, error) {
	start := p.pos
	for !p.eof() {
		ch := p.peek()
		if ch == ',' || ch == ']' || ch == '}' || ch == '#' || ch == '\n' || ch == '\r' {
			break
		}
		p.pos++
	}
	raw := strings.TrimSpace(p.src[start:p.pos])
	if raw == "" {
		return nil, p.errorf("empty value")
	}
	return raw, nil
}

// parsePNPMWorkspace extracts the `packages:` glob list from pnpm-workspace.yaml.
func parsePNPMWorkspace(data []byte) []string {
	text := strings.TrimPrefix(string(data), "\xef\xbb\xbf")
	lines := strings.Split(text, "\n")
	var globs []string
	inPackages := false
	inFlow := false
	var flowBuf strings.Builder

	for _, rawLine := range lines {
		line := strings.TrimRight(rawLine, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if inFlow {
			cleaned := stripYAMLComment(trimmed)
			if cleaned == "" {
				continue
			}
			flowBuf.WriteByte(' ')
			flowBuf.WriteString(cleaned)
			if indexUnquotedByte(flowBuf.String(), ']') >= 0 {
				globs = append(globs, parseYAMLFlowList(flowBuf.String())...)
				flowBuf.Reset()
				inFlow = false
				inPackages = false
			}
			continue
		}

		indent := len(line) - len(strings.TrimLeft(line, " \t"))
		if !inPackages {
			if indent == 0 {
				if val, ok := trimYAMLPackagesKey(line); ok {
					rest := strings.TrimSpace(stripYAMLComment(val))
					if strings.HasPrefix(rest, "[") {
						if indexUnquotedByte(rest, ']') >= 0 {
							globs = append(globs, parseYAMLFlowList(rest)...)
						} else {
							inFlow = true
							flowBuf.WriteString(rest)
						}
						continue
					}
					inPackages = true
				}
			}
			continue
		}

		if indent == 0 && !strings.HasPrefix(trimmed, "-") {
			inPackages = false
			continue
		}
		if strings.HasPrefix(trimmed, "-") {
			item := strings.TrimSpace(strings.TrimPrefix(trimmed, "-"))
			if s := unquoteYAMLScalar(item); s != "" {
				globs = append(globs, s)
			}
		}
	}
	return globs
}

func trimYAMLPackagesKey(line string) (string, bool) {
	for _, prefix := range []string{"packages", "'packages'", `"packages"`} {
		if !strings.HasPrefix(line, prefix) {
			continue
		}
		after := strings.TrimLeft(line[len(prefix):], " \t")
		if !strings.HasPrefix(after, ":") {
			continue
		}
		val := after[1:]
		if val == "" || val[0] == ' ' || val[0] == '\t' || val[0] == '[' || val[0] == '#' {
			return val, true
		}
	}
	return "", false
}

func indexUnquotedByte(s string, target byte) int {
	var quote byte
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if quote != 0 {
			if quote == '"' && ch == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if quote == '\'' && ch == '\'' && i+1 < len(s) && s[i+1] == '\'' {
				i++
				continue
			}
			if ch == quote {
				quote = 0
			}
			continue
		}
		if ch == '\'' || ch == '"' {
			quote = ch
			continue
		}
		if ch == target {
			return i
		}
	}
	return -1
}

func stripYAMLComment(s string) string {
	var quote byte
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if quote != 0 {
			if quote == '"' && ch == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if quote == '\'' && ch == '\'' && i+1 < len(s) && s[i+1] == '\'' {
				i++
				continue
			}
			if ch == quote {
				quote = 0
			}
			continue
		}
		if ch == '\'' || ch == '"' {
			quote = ch
			continue
		}
		if ch == '#' && (i == 0 || s[i-1] == ' ' || s[i-1] == '\t') {
			return strings.TrimSpace(s[:i])
		}
	}
	return strings.TrimSpace(s)
}

func parseYAMLFlowList(s string) []string {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "[")
	if idx := indexUnquotedByte(s, ']'); idx >= 0 {
		s = s[:idx]
	}
	var out []string
	var cur strings.Builder
	var quote byte
	flush := func() {
		if item := unquoteYAMLScalar(strings.TrimSpace(cur.String())); item != "" {
			out = append(out, item)
		}
		cur.Reset()
	}
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if quote != 0 {
			cur.WriteByte(ch)
			if quote == '"' && ch == '\\' && i+1 < len(s) {
				i++
				cur.WriteByte(s[i])
				continue
			}
			if quote == '\'' && ch == '\'' && i+1 < len(s) && s[i+1] == '\'' {
				i++
				cur.WriteByte(s[i])
				continue
			}
			if ch == quote {
				quote = 0
			}
			continue
		}
		if ch == '\'' || ch == '"' {
			quote = ch
			cur.WriteByte(ch)
			continue
		}
		if ch == ',' {
			flush()
			continue
		}
		cur.WriteByte(ch)
	}
	flush()
	return out
}

func unquoteYAMLScalar(s string) string {
	s = strings.TrimSpace(stripYAMLComment(s))
	if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' {
		return strings.ReplaceAll(s[1:len(s)-1], "''", "'")
	}
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		if unq, err := strconv.Unquote(s); err == nil {
			return unq
		}
		return s[1 : len(s)-1]
	}
	return s
}

func splitWorkspaceGlobs(patterns []string) (includes, excludes []string) {
	for _, raw := range patterns {
		neg := strings.HasPrefix(raw, "!")
		if neg {
			raw = raw[1:]
		}
		p := cleanGlobPattern(raw)
		if p == "" {
			continue
		}
		if neg {
			excludes = append(excludes, p)
		} else {
			includes = append(includes, p)
		}
	}
	return includes, excludes
}

func cleanGlobPattern(raw string) string {
	p := strings.TrimSpace(raw)
	for strings.HasPrefix(p, "./") {
		p = strings.TrimPrefix(p, "./")
	}
	p = strings.TrimSuffix(p, "/")
	if p == "" || p == "." {
		return ""
	}
	return p
}

func matchWorkspaceDirs(allDirs, includes, excludes []string) []string {
	if len(includes) == 0 {
		return nil
	}
	var matched []string
	for _, dir := range allDirs {
		if !matchesAnyGlob(includes, dir) {
			continue
		}
		if matchesAnyGlob(excludes, dir) {
			continue
		}
		matched = append(matched, dir)
	}
	slices.Sort(matched)
	return slices.Compact(matched)
}

func matchesAnyGlob(patterns []string, candidate string) bool {
	for _, pat := range patterns {
		if matchGlob(pat, candidate) {
			return true
		}
	}
	return false
}

// matchGlob matches candidate against pattern, supporting *, ?, [...], and ** across path segments.
func matchGlob(pattern, candidate string) bool {
	pSegs := strings.Split(pattern, "/")
	cSegs := strings.Split(candidate, "/")
	return matchSegments(pSegs, cSegs)
}

func matchSegments(pSegs, cSegs []string) bool {
	for len(pSegs) > 0 {
		if pSegs[0] == "**" {
			// Collapse adjacent ** segments.
			for len(pSegs) > 1 && pSegs[1] == "**" {
				pSegs = pSegs[1:]
			}
			if len(pSegs) == 1 {
				return true
			}
			for i := 0; i <= len(cSegs); i++ {
				if matchSegments(pSegs[1:], cSegs[i:]) {
					return true
				}
			}
			return false
		}
		if len(cSegs) == 0 {
			return false
		}
		ok, err := path.Match(pSegs[0], cSegs[0])
		if err != nil || !ok {
			return false
		}
		pSegs = pSegs[1:]
		cSegs = cSegs[1:]
	}
	return len(cSegs) == 0
}
