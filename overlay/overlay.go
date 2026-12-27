// Package overlay defines the canonical source-overlay model shared across the Holon CLI, control plane, and runtime:
// validated tar unpacking, pure in-memory tree merging and diffing, symlink-aware install-key hashing, streaming tar
// delta merges, and an io/fs.FS view over immutable trees.
package overlay

import (
	"archive/tar"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/holon-sh/protocol/runtimecontract"
)

// DefaultMaxChangedBytes bounds the in-memory path table built during StreamMergeTar (~100,000 changed paths).
const DefaultMaxChangedBytes = 16 << 20

const maxSymlinkHops = 40

type EntryKind uint8

const (
	KindDir EntryKind = iota + 1
	KindRegular
	KindSymlink
)

// Entry describes one validated node in an immutable overlay Tree.
type Entry struct {
	Kind    EntryKind
	Perm    fs.FileMode // permission bits only (0o777); directories are normalized with |0o700
	Digest  string      // "sha256:<hex>" for KindRegular
	Size    int64       // byte length for KindRegular
	Target  string      // link target for KindSymlink
	Implied bool        // synthesized ancestor directory not explicitly declared in the archive
}

// Tree is an immutable, validated directory tree keyed by canonical relative slash paths (such as "src/server.ts").
type Tree struct {
	entries map[string]Entry
}

func NewTree(entries map[string]Entry) Tree {
	if len(entries) == 0 {
		return Tree{}
	}
	return Tree{entries: maps.Clone(entries)}
}

func (t Tree) Entry(name string) (Entry, bool) {
	e, ok := t.entries[name]
	return e, ok
}

func (t Tree) Len() int { return len(t.entries) }

func (t Tree) Paths() []string {
	if len(t.entries) == 0 {
		return nil
	}
	paths := slices.Collect(maps.Keys(t.entries))
	slices.Sort(paths)
	return paths
}

func (t Tree) Equal(other Tree) bool {
	if len(t.entries) != len(other.entries) {
		return false
	}
	for k, a := range t.entries {
		b, ok := other.entries[k]
		if !ok || !entriesEqual(a, b) {
			return false
		}
	}
	return true
}

func entriesEqual(a, b Entry) bool {
	return a.Kind == b.Kind && a.Perm == b.Perm && a.Digest == b.Digest && a.Size == b.Size && a.Target == b.Target
}

// Digest returns a deterministic SHA-256 digest of the tree's paths, kinds, permissions, content digests, and targets.
func (t Tree) Digest() string {
	h := sha256.New()
	for _, p := range t.Paths() {
		e := t.entries[p]
		fmt.Fprintf(h, "%d:%s:%d:%03o:%d:%d:%s:%d:%s\n", len(p), p, e.Kind, e.Perm, e.Size, len(e.Digest), e.Digest, len(e.Target), e.Target)
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

// Under reports whether p equals prefix or lies strictly beneath it.
func Under(p, prefix string) bool {
	return p == prefix || strings.HasPrefix(p, prefix+"/")
}

// UnderAny reports whether p equals or lies beneath any path in prefixes.
func UnderAny(p string, prefixes []string) bool {
	for _, prefix := range prefixes {
		if prefix != "" && Under(p, prefix) {
			return true
		}
	}
	return false
}

func isStrictAncestorOfAny(p string, prefixes []string) bool {
	withSlash := p + "/"
	for _, prefix := range prefixes {
		if strings.HasPrefix(prefix, withSlash) {
			return true
		}
	}
	return false
}

// ProjectOnly returns a tree with all entries under generated removed, along with any implied or generated-ancestor
// directories that become empty.
func (t Tree) ProjectOnly(generated []string) Tree {
	if len(t.entries) == 0 || len(generated) == 0 {
		return NewTree(t.entries)
	}
	out := make(map[string]Entry, len(t.entries))
	for p, e := range t.entries {
		if !UnderAny(p, generated) {
			out[p] = e
		}
	}
	pruneEmptyDirs(out, func(p string, e Entry) bool {
		return e.Implied || isStrictAncestorOfAny(p, generated)
	})
	return Tree{entries: out}
}

// GeneratedOnly returns a tree containing only entries under generated plus implied ancestor directories needed to
// reach them.
func (t Tree) GeneratedOnly(generated []string) Tree {
	if len(t.entries) == 0 || len(generated) == 0 {
		return Tree{}
	}
	out := make(map[string]Entry)
	for p, e := range t.entries {
		if !UnderAny(p, generated) {
			continue
		}
		out[p] = e
		for dir := path.Dir(p); dir != "."; dir = path.Dir(dir) {
			if _, exists := out[dir]; !exists {
				out[dir] = Entry{Kind: KindDir, Perm: 0o755, Implied: true}
			}
		}
	}
	return Tree{entries: out}
}

// ChangeSet describes the exact differences between two Trees.
type ChangeSet struct {
	Removed []string // sorted paths present in base but absent from next
	Changed []string // sorted paths added or modified in next
	base    Tree
	next    Tree
}

func (c ChangeSet) Empty() bool { return len(c.Removed) == 0 && len(c.Changed) == 0 }

func (c ChangeSet) Paths() []string {
	if c.Empty() {
		return nil
	}
	out := make([]string, 0, len(c.Removed)+len(c.Changed))
	out = append(out, c.Removed...)
	out = append(out, c.Changed...)
	slices.Sort(out)
	return out
}

// Within reports whether every difference in c lies under one of prefixes (ignoring ancestor directories of those
// prefixes that exist solely to hold them).
func (c ChangeSet) Within(prefixes []string) bool {
	isPrefixAncestorDir := func(p string, side Tree) bool {
		e, ok := side.entries[p]
		return ok && e.Kind == KindDir && isStrictAncestorOfAny(p, prefixes)
	}
	for _, p := range c.Removed {
		if UnderAny(p, prefixes) {
			continue
		}
		if _, inNext := c.next.entries[p]; !inNext && isPrefixAncestorDir(p, c.base) {
			continue
		}
		return false
	}
	for _, p := range c.Changed {
		if UnderAny(p, prefixes) {
			continue
		}
		if _, inBase := c.base.entries[p]; !inBase && isPrefixAncestorDir(p, c.next) {
			continue
		}
		return false
	}
	return true
}

// Diff computes the exact ChangeSet moving from t to next.
func (t Tree) Diff(next Tree) ChangeSet {
	cs := ChangeSet{base: t, next: next}
	for p := range t.entries {
		if _, ok := next.entries[p]; !ok {
			cs.Removed = append(cs.Removed, p)
		}
	}
	for p, ne := range next.entries {
		if oe, ok := t.entries[p]; !ok || !entriesEqual(oe, ne) {
			cs.Changed = append(cs.Changed, p)
		}
	}
	slices.Sort(cs.Removed)
	slices.Sort(cs.Changed)
	return cs
}

// Delta is the validated result of unpacking a full or delta overlay tar stream.
type Delta struct {
	Tree      Tree
	Whiteouts []string // sorted canonical paths removed from the base tree
}

// CleanPath validates and canonicalizes an archive entry path. It returns ("", true, nil) for the archive root ("."
// or "./"), rejects absolute paths, parent traversal, NUL bytes, and invalid UTF-8/path characters.
func CleanPath(raw string) (cleaned string, isRoot bool, err error) {
	if raw == "" || strings.ContainsRune(raw, 0) {
		return "", false, fmt.Errorf("invalid overlay path %q", raw)
	}
	if strings.HasPrefix(raw, "/") {
		return "", false, fmt.Errorf("overlay path %q must be relative", raw)
	}
	trimmed := strings.TrimSuffix(raw, "/")
	if trimmed == "" || trimmed == "." {
		return "", true, nil
	}
	for strings.HasPrefix(trimmed, "./") {
		trimmed = strings.TrimPrefix(trimmed, "./")
	}
	if trimmed == "" || trimmed == "." {
		return "", true, nil
	}
	cleaned = path.Clean(trimmed)
	if !fs.ValidPath(cleaned) || cleaned == "." {
		return "", false, fmt.Errorf("invalid overlay path %q", raw)
	}
	return cleaned, false, nil
}

// parseWhiteout validates .wh. segments in a cleaned path.
// It rejects all opaque/metadata whiteouts (.wh..wh.*) and any non-final .wh. segment unconditionally.
func parseWhiteout(cleaned string, allowWhiteouts bool) (target string, isWhiteout bool, err error) {
	segments := strings.Split(cleaned, "/")
	for i, seg := range segments {
		if strings.HasPrefix(seg, ".wh..wh.") {
			return "", false, fmt.Errorf("overlay contains forbidden opaque or metadata whiteout %q", cleaned)
		}
		if !strings.HasPrefix(seg, runtimecontract.WhiteoutPrefix) {
			continue
		}
		if i < len(segments)-1 {
			return "", false, fmt.Errorf("overlay path %q has whiteout in non-final segment", cleaned)
		}
		if !allowWhiteouts {
			return "", false, fmt.Errorf("whiteout entry %q is not allowed in a full overlay", cleaned)
		}
		name := strings.TrimPrefix(seg, runtimecontract.WhiteoutPrefix)
		if name == "" || name == "." || name == ".." {
			return "", false, fmt.Errorf("invalid whiteout entry %q", cleaned)
		}
		dir := path.Dir(cleaned)
		if dir == "." {
			return name, true, nil
		}
		return dir + "/" + name, true, nil
	}
	return "", false, nil
}

// UnpackTar reads and strictly validates an uncompressed tar stream, writing regular-file payloads through putBlob
// (or hashing them in-memory if putBlob is nil).
func UnpackTar(r io.Reader, allowWhiteouts bool, putBlob func(io.Reader) (digest string, size int64, err error)) (Delta, error) {
	tr := tar.NewReader(r)
	entries := map[string]Entry{}
	whiteouts := map[string]bool{}
	explicit := map[string]bool{}
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return Delta{}, fmt.Errorf("read overlay tar: %w", err)
		}
		cleaned, isRoot, err := CleanPath(hdr.Name)
		if err != nil {
			return Delta{}, err
		}
		if isRoot {
			if hdr.Typeflag != tar.TypeDir {
				return Delta{}, fmt.Errorf("overlay root entry %q must be a directory", hdr.Name)
			}
			continue
		}
		target, isWhiteout, err := parseWhiteout(cleaned, allowWhiteouts)
		if err != nil {
			return Delta{}, err
		}
		if isWhiteout {
			if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
				return Delta{}, fmt.Errorf("whiteout entry %q must be a regular file", cleaned)
			}
			if hdr.Size != 0 {
				return Delta{}, fmt.Errorf("whiteout entry %q must be empty", cleaned)
			}
			whiteouts[target] = true
			continue
		}
		if err := ensureAncestors(entries, cleaned); err != nil {
			return Delta{}, err
		}
		if existing, exists := entries[cleaned]; exists {
			if explicit[cleaned] {
				return Delta{}, fmt.Errorf("duplicate overlay entry %q", cleaned)
			}
			if hdr.Typeflag != tar.TypeDir || existing.Kind != KindDir {
				return Delta{}, fmt.Errorf("conflicting overlay entry %q", cleaned)
			}
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			perm := (hdr.FileInfo().Mode().Perm() & 0o777) | 0o700
			entries[cleaned] = Entry{Kind: KindDir, Perm: perm}
			explicit[cleaned] = true
		case tar.TypeReg, tar.TypeRegA:
			var dig string
			var size int64
			if putBlob != nil {
				dig, size, err = putBlob(tr)
			} else {
				h := sha256.New()
				size, err = io.Copy(h, tr)
				dig = "sha256:" + hex.EncodeToString(h.Sum(nil))
			}
			if err != nil {
				return Delta{}, fmt.Errorf("store overlay entry %q: %w", cleaned, err)
			}
			entries[cleaned] = Entry{
				Kind:   KindRegular,
				Perm:   hdr.FileInfo().Mode().Perm() & 0o777,
				Digest: dig,
				Size:   size,
			}
			explicit[cleaned] = true
		case tar.TypeSymlink:
			if hdr.Linkname == "" || strings.ContainsRune(hdr.Linkname, 0) {
				return Delta{}, fmt.Errorf("invalid symlink target for %q", cleaned)
			}
			entries[cleaned] = Entry{
				Kind:   KindSymlink,
				Perm:   0o777,
				Target: hdr.Linkname,
			}
			explicit[cleaned] = true
		default:
			return Delta{}, fmt.Errorf("unsupported tar entry type %q for %q", hdr.Typeflag, cleaned)
		}
	}
	wh := slices.Collect(maps.Keys(whiteouts))
	slices.Sort(wh)
	return Delta{Tree: Tree{entries: entries}, Whiteouts: wh}, nil
}

func ensureAncestors(entries map[string]Entry, p string) error {
	for dir := path.Dir(p); dir != "."; dir = path.Dir(dir) {
		if existing, ok := entries[dir]; ok {
			if existing.Kind != KindDir {
				return fmt.Errorf("overlay path %q has non-directory ancestor %q", p, dir)
			}
			continue
		}
		entries[dir] = Entry{Kind: KindDir, Perm: 0o755, Implied: true}
	}
	return nil
}

// Merge applies delta over base in memory and returns the merged immutable Tree.
func Merge(base Tree, delta Delta) (Tree, error) {
	out := make(map[string]Entry, len(base.entries)+len(delta.Tree.entries))
	maps.Copy(out, base.entries)

	for _, w := range delta.Whiteouts {
		deleteSubtree(out, w)
	}
	for _, p := range delta.Tree.Paths() {
		e := delta.Tree.entries[p]
		// Ensure ancestors exist as directories, replacing any base non-directory at an ancestor.
		for dir := path.Dir(p); dir != "."; dir = path.Dir(dir) {
			if existing, ok := out[dir]; !ok || existing.Kind != KindDir {
				out[dir] = Entry{Kind: KindDir, Perm: 0o755, Implied: true}
			}
		}
		if e.Kind == KindDir {
			if existing, ok := out[p]; ok && existing.Kind == KindDir {
				if !e.Implied {
					out[p] = e
				}
				continue
			}
			out[p] = e
			continue
		}
		if existing, ok := out[p]; ok && existing.Kind == KindDir {
			deleteSubtree(out, p)
		}
		out[p] = e
	}
	pruneEmptyImplied(out)
	return Tree{entries: out}, nil
}

func deleteSubtree(entries map[string]Entry, target string) {
	delete(entries, target)
	prefix := target + "/"
	for p := range entries {
		if strings.HasPrefix(p, prefix) {
			delete(entries, p)
		}
	}
}

func pruneEmptyImplied(entries map[string]Entry) {
	pruneEmptyDirs(entries, func(_ string, e Entry) bool { return e.Implied })
}

func pruneEmptyDirs(entries map[string]Entry, shouldPrune func(string, Entry) bool) {
	hasChild := make(map[string]bool)
	keys := slices.Collect(maps.Keys(entries))
	slices.Sort(keys)
	// Walk deepest paths first so removing an empty directory cascades upward.
	for i := len(keys) - 1; i >= 0; i-- {
		p := keys[i]
		e := entries[p]
		if e.Kind == KindDir && shouldPrune(p, e) && !hasChild[p] {
			delete(entries, p)
			continue
		}
		if dir := path.Dir(p); dir != "." {
			hasChild[dir] = true
		}
	}
}

// ResolvePath resolves p through up to 40 in-tree symlinks, returning every hop visited and the final state.
type ResolvedKind uint8

const (
	ResolvedMissing ResolvedKind = iota + 1
	ResolvedRegular
	ResolvedDir
	ResolvedExternal
	ResolvedLoop
)

type ResolvedPath struct {
	Kind     ResolvedKind
	Path     string // canonical terminal path for Regular/Dir/Missing
	Entry    Entry  // populated for Regular/Dir
	External string // raw external target for ResolvedExternal
	Hops     []string
}

func (t Tree) ResolvePath(p string) ResolvedPath {
	if p == "" || strings.HasPrefix(p, "/") {
		return ResolvedPath{Kind: ResolvedMissing, Path: p}
	}
	var stack []string
	var rem []string
	for seg := range strings.SplitSeq(p, "/") {
		if seg != "" && seg != "." {
			rem = append(rem, seg)
		}
	}
	var hops []string
	var lastTarget string
	hopCount := 0
	for len(rem) > 0 {
		seg := rem[0]
		rem = rem[1:]
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			if len(stack) == 0 {
				if hopCount > 0 {
					return ResolvedPath{Kind: ResolvedExternal, External: lastTarget, Hops: hops}
				}
				return ResolvedPath{Kind: ResolvedMissing, Path: p}
			}
			stack = stack[:len(stack)-1]
			continue
		}
		cand := seg
		if len(stack) > 0 {
			cand = strings.Join(stack, "/") + "/" + seg
		}
		e, ok := t.entries[cand]
		if !ok {
			miss := cand
			if len(rem) > 0 {
				miss = miss + "/" + strings.Join(rem, "/")
			}
			return ResolvedPath{Kind: ResolvedMissing, Path: path.Clean(miss), Hops: hops}
		}
		if e.Kind == KindSymlink {
			if hopCount >= maxSymlinkHops {
				return ResolvedPath{Kind: ResolvedLoop, Path: cand, Hops: hops}
			}
			hopCount++
			lastTarget = e.Target
			hops = append(hops, cand+"->"+e.Target)
			if strings.HasPrefix(e.Target, "/") {
				return ResolvedPath{Kind: ResolvedExternal, External: e.Target, Hops: hops}
			}
			var targetSegs []string
			for ts := range strings.SplitSeq(e.Target, "/") {
				if ts != "" && ts != "." {
					targetSegs = append(targetSegs, ts)
				}
			}
			rem = append(targetSegs, rem...)
			continue
		}
		if len(rem) > 0 && e.Kind != KindDir {
			return ResolvedPath{Kind: ResolvedMissing, Path: path.Clean(cand + "/" + strings.Join(rem, "/")), Hops: hops}
		}
		stack = append(stack, seg)
	}
	if len(stack) == 0 {
		return ResolvedPath{Kind: ResolvedDir, Path: ".", Entry: Entry{Kind: KindDir, Perm: 0o755}, Hops: hops}
	}
	cur := strings.Join(stack, "/")
	e := t.entries[cur]
	if e.Kind == KindDir {
		return ResolvedPath{Kind: ResolvedDir, Path: cur, Entry: e, Hops: hops}
	}
	return ResolvedPath{Kind: ResolvedRegular, Path: cur, Entry: e, Hops: hops}
}

// InstallKey computes a deterministic SHA-256 cache key over install commands and recipe inputs, walking multi-hop
// symlinks inside t and recording missing, directory, external-symlink, and loop states explicitly.
func InstallKey(t Tree, commands [][]string, inputs []string) (string, error) {
	h := sha256.New()
	fmt.Fprintf(h, "cmds:%d\n", len(commands))
	for _, argv := range commands {
		fmt.Fprintf(h, "argv:%d:", len(argv))
		for _, a := range argv {
			fmt.Fprintf(h, "%d:%s,", len(a), a)
		}
		h.Write([]byte{'\n'})
	}
	sorted := slices.Clone(inputs)
	slices.Sort(sorted)
	sorted = slices.Compact(sorted)
	for _, input := range sorted {
		res := t.ResolvePath(input)
		fmt.Fprintf(h, "in:%d:%s:hops:%d:", len(input), input, len(res.Hops))
		for _, hop := range res.Hops {
			fmt.Fprintf(h, "%d:%s,", len(hop), hop)
		}
		switch res.Kind {
		case ResolvedRegular:
			if res.Entry.Digest == "" {
				return "", fmt.Errorf("overlay entry %q has no content digest", res.Path)
			}
			fmt.Fprintf(h, "file:%d:%s:%s:%s\n", len(res.Path), res.Path, res.Entry.Digest, strconv.FormatInt(res.Entry.Size, 10))
		case ResolvedDir:
			fmt.Fprintf(h, "dir:%d:%s\n", len(res.Path), res.Path)
		case ResolvedMissing:
			fmt.Fprintf(h, "missing:%d:%s\n", len(res.Path), res.Path)
		case ResolvedExternal:
			fmt.Fprintf(h, "external:%d:%s\n", len(res.External), res.External)
		case ResolvedLoop:
			fmt.Fprintf(h, "loop:%d:%s\n", len(res.Path), res.Path)
		}
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

// DeltaChanges is the validated pre-scanned path index produced by ScanDeltaChanges and consumed by StreamMergeWithChanges.
type DeltaChanges struct {
	changes changeMap
}

// BaseCursor is a pre-validated base tar stream positioned at its first entry (or EOF), produced by OpenBase so
// callers can fail synchronously on corrupt, oversized-window, or invalid base streams before writing response headers.
type BaseCursor struct {
	cursor *tarCursor
}

// OpenBase validates the start of a base tar stream and positions a BaseCursor at its first entry (or EOF).
func OpenBase(tr *tar.Reader) (*BaseCursor, error) {
	c := &tarCursor{tr: tr, allowWhiteouts: false}
	if err := c.advance(); err != nil {
		return nil, err
	}
	return &BaseCursor{cursor: c}, nil
}

// ScanDeltaChanges validates a delta tar stream with the same rules as UnpackTar and builds its bounded path change
// table without buffering file bodies.
func ScanDeltaChanges(tr *tar.Reader, maxChangedBytes int) (DeltaChanges, error) {
	if maxChangedBytes <= 0 {
		maxChangedBytes = DefaultMaxChangedBytes
	}
	c := &tarCursor{
		tr:             tr,
		allowWhiteouts: true,
		validateTree:   true,
		maxTreeBytes:   maxChangedBytes,
		seen:           make(map[string]struct{}),
		nonDir:         make(map[string]struct{}),
		hasChild:       make(map[string]struct{}),
	}
	if err := c.advance(); err != nil {
		return DeltaChanges{}, err
	}
	changed, mem := changeMap{}, 0
	charge := func(k string) error {
		if _, exists := changed[k]; exists {
			return nil
		}
		if mem += len(k) + 64; mem > maxChangedBytes {
			return errors.New("overlay delta changes too many paths to merge")
		}
		return nil
	}
	for c.hdr != nil {
		if c.isWhiteout {
			if err := charge(c.whiteoutTarget); err != nil {
				return DeltaChanges{}, err
			}
			changed[c.whiteoutTarget] = changeSubtree
		} else {
			made := changeSubtree
			if c.hdr.Typeflag == tar.TypeDir {
				made = changeItself
			}
			for at := c.path; at != "."; at, made = path.Dir(at), changeInside {
				if err := charge(at); err != nil {
					return DeltaChanges{}, err
				}
				changed[at] = max(changed[at], made)
			}
		}
		if err := c.advance(); err != nil {
			return DeltaChanges{}, err
		}
	}
	return DeltaChanges{changes: changed}, nil
}

// StreamMergeWithChanges merges a sorted delta tar stream over a pre-opened sorted base tar stream using a pre-scanned
// DeltaChanges.
func StreamMergeWithChanges(w io.Writer, base *BaseCursor, deltaReader *tar.Reader, dc DeltaChanges) error {
	delta := &tarCursor{tr: deltaReader, allowWhiteouts: true}
	if err := delta.advance(); err != nil {
		return err
	}
	tw := tar.NewWriter(w)
	buf := make([]byte, 32<<10)
	bcur := base.cursor
	for bcur.hdr != nil || delta.hdr != nil {
		var next *tarCursor
		var skip bool
		if bcur.hdr == nil || delta.hdr != nil && delta.path < bcur.path {
			next = delta
			skip = delta.isWhiteout
		} else {
			next = bcur
			skip = dc.changes.hides(bcur.path, bcur.hdr.Typeflag)
		}
		if !skip {
			hdr := *next.hdr
			hdr.Name = next.path
			if err := tw.WriteHeader(&hdr); err != nil {
				return err
			}
			if _, err := io.CopyBuffer(tw, next.tr, buf); err != nil {
				return err
			}
		}
		if err := next.advance(); err != nil {
			return err
		}
	}
	return tw.Close()
}

// StreamMergeTar merges a sorted delta tar stream over a sorted base tar stream directly into w without buffering file
// bodies in memory. It enforces the same path, entry-type, duplicate, ancestor, and whiteout validation rules as UnpackTar.
func StreamMergeTar(w io.Writer, openBase, openDelta func() (*tar.Reader, io.Closer, error), maxChangedBytes int) error {
	dtr, dclose, err := openDelta()
	if err != nil {
		return err
	}
	dc, err := ScanDeltaChanges(dtr, maxChangedBytes)
	if closeErr := dclose.Close(); err != nil || closeErr != nil {
		return errors.Join(err, closeErr)
	}
	btr, bclose, err := openBase()
	if err != nil {
		return err
	}
	defer func() { _ = bclose.Close() }()
	base, err := OpenBase(btr)
	if err != nil {
		return err
	}
	dtr2, dclose2, err := openDelta()
	if err != nil {
		return err
	}
	defer func() { _ = dclose2.Close() }()
	return StreamMergeWithChanges(w, base, dtr2, dc)
}

type changeKind uint8

const (
	changeInside changeKind = iota + 1
	changeItself
	changeSubtree
)

type changeMap map[string]changeKind

func (c changeMap) hides(p string, typeflag byte) bool {
	if at := c[p]; at >= changeItself || at == changeInside && typeflag != tar.TypeDir {
		return true
	}
	for dir := path.Dir(p); dir != "."; dir = path.Dir(dir) {
		if c[dir] == changeSubtree {
			return true
		}
	}
	return false
}

type tarCursor struct {
	tr             *tar.Reader
	allowWhiteouts bool
	validateTree   bool
	maxTreeBytes   int
	treeBytes      int
	seen           map[string]struct{}
	nonDir         map[string]struct{}
	hasChild       map[string]struct{}
	prevPath       string
	prevNonDir     string

	hdr            *tar.Header
	path           string
	isWhiteout     bool
	whiteoutTarget string
}

func (c *tarCursor) advance() error {
	for {
		hdr, err := c.tr.Next()
		if errors.Is(err, io.EOF) {
			c.hdr, c.path, c.isWhiteout, c.whiteoutTarget = nil, "", false, ""
			return nil
		}
		if err != nil {
			return err
		}
		cleaned, isRoot, err := CleanPath(hdr.Name)
		if err != nil {
			return err
		}
		if isRoot {
			if hdr.Typeflag != tar.TypeDir {
				return fmt.Errorf("overlay root entry %q must be a directory", hdr.Name)
			}
			continue
		}
		target, isWh, err := parseWhiteout(cleaned, c.allowWhiteouts)
		if err != nil {
			return err
		}
		if isWh {
			if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
				return fmt.Errorf("whiteout entry %q must be a regular file", cleaned)
			}
			if hdr.Size != 0 {
				return fmt.Errorf("whiteout entry %q must be empty", cleaned)
			}
		} else {
			switch hdr.Typeflag {
			case tar.TypeReg, tar.TypeRegA, tar.TypeDir:
			case tar.TypeSymlink:
				if hdr.Linkname == "" || strings.ContainsRune(hdr.Linkname, 0) {
					return fmt.Errorf("invalid symlink target for %q", cleaned)
				}
			default:
				return fmt.Errorf("unsupported tar entry type %q for %q", hdr.Typeflag, cleaned)
			}
		}
		if c.validateTree {
			key := cleaned
			if isWh {
				key = "\x00wh:" + target
			}
			if _, dup := c.seen[key]; dup {
				return fmt.Errorf("duplicate overlay entry %q", cleaned)
			}
			c.treeBytes += len(key) + 64
			if c.treeBytes > c.maxTreeBytes {
				return errors.New("overlay delta changes too many paths to merge")
			}
			c.seen[key] = struct{}{}
			if !isWh {
				for dir := path.Dir(cleaned); dir != "."; dir = path.Dir(dir) {
					if _, isND := c.nonDir[dir]; isND {
						return fmt.Errorf("overlay path %q has non-directory ancestor %q", cleaned, dir)
					}
					if _, tracked := c.hasChild[dir]; !tracked {
						c.treeBytes += len(dir) + 64
						if c.treeBytes > c.maxTreeBytes {
							return errors.New("overlay delta changes too many paths to merge")
						}
						c.hasChild[dir] = struct{}{}
					}
				}
				if hdr.Typeflag != tar.TypeDir {
					if _, hadChild := c.hasChild[cleaned]; hadChild {
						return fmt.Errorf("overlay path %q has non-directory ancestor %q", cleaned, cleaned)
					}
					c.nonDir[cleaned] = struct{}{}
				}
			}
		} else if !isWh {
			if c.prevPath != "" && cleaned == c.prevPath {
				return fmt.Errorf("duplicate overlay entry %q", cleaned)
			}
			if c.prevNonDir != "" && strings.HasPrefix(cleaned, c.prevNonDir+"/") {
				return fmt.Errorf("overlay path %q has non-directory ancestor %q", cleaned, c.prevNonDir)
			}
			c.prevPath = cleaned
			if hdr.Typeflag != tar.TypeDir {
				c.prevNonDir = cleaned
			}
		}
		c.hdr, c.path, c.isWhiteout, c.whiteoutTarget = hdr, cleaned, isWh, target
		return nil
	}
}

// Snapshot presents an immutable Tree backed by a blob opener as an io/fs.FS (plus ReadFileFS, ReadDirFS, StatFS,
// and ReadLinkFS).
type Snapshot struct {
	Tree     Tree
	OpenBlob func(digest string) (io.ReadCloser, error)
}

var (
	_ fs.FS         = Snapshot{}
	_ fs.ReadFileFS = Snapshot{}
	_ fs.ReadDirFS  = Snapshot{}
	_ fs.StatFS     = Snapshot{}
	_ fs.ReadLinkFS = Snapshot{}
)

func (s Snapshot) resolveParent(name string) (string, bool) {
	dir := path.Dir(name)
	if dir == "." {
		return name, true
	}
	res := s.Tree.ResolvePath(dir)
	if res.Kind != ResolvedDir {
		return "", false
	}
	if res.Path == "." {
		return path.Base(name), true
	}
	return res.Path + "/" + path.Base(name), true
}

func (s Snapshot) Open(name string) (fs.File, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrInvalid}
	}
	if name == "." {
		return &snapshotDir{name: ".", entries: s.children(".")}, nil
	}
	res := s.Tree.ResolvePath(name)
	if res.Kind != ResolvedRegular && res.Kind != ResolvedDir {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
	}
	origBase := path.Base(name)
	switch res.Kind {
	case ResolvedDir:
		return &snapshotDir{name: origBase, entry: res.Entry, entries: s.children(res.Path)}, nil
	case ResolvedRegular:
		if s.OpenBlob == nil {
			return nil, &fs.PathError{Op: "open", Path: name, Err: errors.New("no blob opener configured")}
		}
		rc, err := s.OpenBlob(res.Entry.Digest)
		if err != nil {
			return nil, &fs.PathError{Op: "open", Path: name, Err: err}
		}
		return &snapshotFile{ReadCloser: rc, info: entryInfo{name: origBase, entry: res.Entry}}, nil
	default:
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrInvalid}
	}
}

func (s Snapshot) ReadFile(name string) ([]byte, error) {
	f, err := s.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		return nil, &fs.PathError{Op: "read", Path: name, Err: errors.New("is a directory")}
	}
	return io.ReadAll(f)
}

func (s Snapshot) ReadDir(name string) ([]fs.DirEntry, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: fs.ErrInvalid}
	}
	if name == "." {
		return s.children("."), nil
	}
	res := s.Tree.ResolvePath(name)
	switch res.Kind {
	case ResolvedDir:
		return s.children(res.Path), nil
	case ResolvedRegular:
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: errors.New("not a directory")}
	default:
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: fs.ErrNotExist}
	}
}

func (s Snapshot) Stat(name string) (fs.FileInfo, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "stat", Path: name, Err: fs.ErrInvalid}
	}
	if name == "." {
		return entryInfo{name: ".", entry: Entry{Kind: KindDir, Perm: 0o755}}, nil
	}
	res := s.Tree.ResolvePath(name)
	if res.Kind != ResolvedRegular && res.Kind != ResolvedDir {
		return nil, &fs.PathError{Op: "stat", Path: name, Err: fs.ErrNotExist}
	}
	return entryInfo{name: path.Base(name), entry: res.Entry}, nil
}

func (s Snapshot) Lstat(name string) (fs.FileInfo, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "lstat", Path: name, Err: fs.ErrInvalid}
	}
	if name == "." {
		return entryInfo{name: ".", entry: Entry{Kind: KindDir, Perm: 0o755}}, nil
	}
	resolved, ok := s.resolveParent(name)
	if !ok {
		return nil, &fs.PathError{Op: "lstat", Path: name, Err: fs.ErrNotExist}
	}
	e, ok := s.Tree.entries[resolved]
	if !ok {
		return nil, &fs.PathError{Op: "lstat", Path: name, Err: fs.ErrNotExist}
	}
	return entryInfo{name: path.Base(name), entry: e}, nil
}

func (s Snapshot) ReadLink(name string) (string, error) {
	if !fs.ValidPath(name) {
		return "", &fs.PathError{Op: "readlink", Path: name, Err: fs.ErrInvalid}
	}
	if name == "." {
		return "", &fs.PathError{Op: "readlink", Path: name, Err: fs.ErrInvalid}
	}
	resolved, ok := s.resolveParent(name)
	if !ok {
		return "", &fs.PathError{Op: "readlink", Path: name, Err: fs.ErrNotExist}
	}
	e, ok := s.Tree.entries[resolved]
	if !ok {
		return "", &fs.PathError{Op: "readlink", Path: name, Err: fs.ErrNotExist}
	}
	if e.Kind != KindSymlink {
		return "", &fs.PathError{Op: "readlink", Path: name, Err: fs.ErrInvalid}
	}
	return e.Target, nil
}

func (s Snapshot) children(dir string) []fs.DirEntry {
	var out []fs.DirEntry
	for _, p := range s.Tree.Paths() {
		if path.Dir(p) == dir {
			out = append(out, entryInfo{name: path.Base(p), entry: s.Tree.entries[p]})
		}
	}
	return out
}

type entryInfo struct {
	name  string
	entry Entry
}

func (i entryInfo) Name() string               { return i.name }
func (i entryInfo) Size() int64                { return i.entry.Size }
func (i entryInfo) ModTime() time.Time         { return time.Time{} }
func (i entryInfo) IsDir() bool                { return i.entry.Kind == KindDir }
func (i entryInfo) Sys() any                   { return nil }
func (i entryInfo) Type() fs.FileMode          { return i.Mode().Type() }
func (i entryInfo) Info() (fs.FileInfo, error) { return i, nil }
func (i entryInfo) Mode() fs.FileMode {
	switch i.entry.Kind {
	case KindDir:
		return fs.ModeDir | i.entry.Perm
	case KindSymlink:
		return fs.ModeSymlink | 0o777
	default:
		return i.entry.Perm
	}
}

type snapshotFile struct {
	io.ReadCloser
	info entryInfo
}

func (f *snapshotFile) Stat() (fs.FileInfo, error) { return f.info, nil }

type snapshotDir struct {
	name    string
	entry   Entry
	entries []fs.DirEntry
	offset  int
}

func (d *snapshotDir) Stat() (fs.FileInfo, error) {
	e := d.entry
	if e.Kind == 0 {
		e = Entry{Kind: KindDir, Perm: 0o755}
	}
	return entryInfo{name: d.name, entry: e}, nil
}

func (d *snapshotDir) Read([]byte) (int, error) { return 0, errors.New("is a directory") }
func (d *snapshotDir) Close() error             { return nil }

func (d *snapshotDir) ReadDir(n int) ([]fs.DirEntry, error) {
	if n <= 0 {
		rem := d.entries[d.offset:]
		d.offset = len(d.entries)
		return rem, nil
	}
	if d.offset >= len(d.entries) {
		return nil, io.EOF
	}
	end := min(d.offset+n, len(d.entries))
	out := d.entries[d.offset:end]
	d.offset = end
	return out, nil
}
