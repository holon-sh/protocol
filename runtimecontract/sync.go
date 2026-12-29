package runtimecontract

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/url"
	"path"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/holon-sh/protocol"
)

const (
	SyncPath              = "/.holon/sync"
	StatusPath            = "/.holon/status"
	SyncMediaType         = "application/vnd.holon.sync.v1"
	CheckpointMediaType   = "application/vnd.holon.checkpoint.v1.tar+zstd"
	CheckpointPlanPath    = ".holon/plan.json"
	CheckpointFileEnv     = "HOLON_CHECKPOINT_FILE"
	CheckpointTokenHeader = "X-Holon-Checkpoint-Token"
	RootDirEnv            = "HOLON_ROOT"
	PageDevURLEnv         = "HOLON_PAGE_DEV_URL"
	PageSocketEnv         = "HOLON_PAGE_SOCKET"
	PageBaseEnv           = "HOLON_PAGE_BASE"
	PageAnnotation        = "sh.holon.source.page"
	MountAnnotation       = "sh.holon.source.mount"
	TreeDigestAnnotation  = "sh.holon.source.tree"

	SyncMagic             = "HSY1"
	MaxSyncHeaderBytes    = 4 << 20
	MaxSyncBlobFrameBytes = 128 << 20

	maxSymlinkHops       = 40
	maxManifestPathDepth = 64
)

type BlobEncoding uint8

const (
	BlobRaw  BlobEncoding = 0
	BlobZstd BlobEncoding = 1
)

type FileKind uint8

const (
	KindFile FileKind = iota + 1
	KindDir
	KindSymlink
)

type FileEntry struct {
	Kind   FileKind    `json:"k"`
	Mode   fs.FileMode `json:"m"`
	Digest string      `json:"d,omitempty"`
	Size   int64       `json:"s,omitempty"`
	Target string      `json:"t,omitempty"`
}

func (e FileEntry) NormalizedPerm() fs.FileMode {
	if e.Kind == KindDir || e.Mode&0o111 != 0 {
		return 0o755
	}
	return 0o644
}

type TreeManifest struct {
	Files     map[string]FileEntry `json:"files"`
	Generated map[string]FileEntry `json:"generated,omitempty"`
}

func (t TreeManifest) Validate() error {
	for p, e := range t.Files {
		if err := validateManifestEntry(p, e); err != nil {
			return fmt.Errorf("files[%q]: %w", p, err)
		}
		if _, overlap := t.Generated[p]; overlap {
			return fmt.Errorf("path %q appears in both files and generated", p)
		}
	}
	for p, e := range t.Generated {
		if err := validateManifestEntry(p, e); err != nil {
			return fmt.Errorf("generated[%q]: %w", p, err)
		}
	}
	// Ensure no entry uses a non-directory entry as a parent directory.
	checkAncestors := func(entries map[string]FileEntry) error {
		for p := range entries {
			for dir := path.Dir(p); dir != "."; dir = path.Dir(dir) {
				if parent, ok := t.Files[dir]; ok && parent.Kind != KindDir {
					return fmt.Errorf("path %q conflicts with non-directory ancestor %q", p, dir)
				}
				if parent, ok := t.Generated[dir]; ok && parent.Kind != KindDir {
					return fmt.Errorf("path %q conflicts with non-directory ancestor %q", p, dir)
				}
			}
		}
		return nil
	}
	if err := checkAncestors(t.Files); err != nil {
		return err
	}
	if err := checkAncestors(t.Generated); err != nil {
		return err
	}
	nodes := buildMergedNodes(t.Files, t.Generated)
	for p := range t.Files {
		if err := validateResolvedPath(nodes, p); err != nil {
			return fmt.Errorf("files[%q]: %w", p, err)
		}
	}
	for p := range t.Generated {
		if err := validateResolvedPath(nodes, p); err != nil {
			return fmt.Errorf("generated[%q]: %w", p, err)
		}
	}
	return nil
}

func buildMergedNodes(files, generated map[string]FileEntry) map[string]FileEntry {
	nodes := make(map[string]FileEntry, len(files)+len(generated))
	insert := func(entries map[string]FileEntry) {
		for p, e := range entries {
			nodes[p] = e
			for dir := path.Dir(p); dir != "."; dir = path.Dir(dir) {
				if _, exists := nodes[dir]; !exists {
					nodes[dir] = FileEntry{Kind: KindDir, Mode: 0o755}
				}
			}
		}
	}
	insert(files)
	insert(generated)
	return nodes
}

func validateResolvedPath(nodes map[string]FileEntry, p string) error {
	queue := strings.Split(p, "/")
	var stack []string
	hops := 0
	for len(queue) > 0 {
		seg := queue[0]
		queue = queue[1:]
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			if len(stack) == 0 {
				return errors.New("symlink target escapes tree root")
			}
			stack = stack[:len(stack)-1]
			continue
		}
		candidate := seg
		if len(stack) > 0 {
			candidate = strings.Join(stack, "/") + "/" + seg
		}
		if node, ok := nodes[candidate]; ok {
			switch node.Kind {
			case KindSymlink:
				hops++
				if hops > maxSymlinkHops {
					return errors.New("symlink cycle or too many levels of symbolic links")
				}
				queue = append(strings.Split(node.Target, "/"), queue...)
				continue
			case KindFile:
				if len(queue) > 0 {
					return fmt.Errorf("symlink traverses non-directory %q", candidate)
				}
			}
		}
		stack = append(stack, seg)
	}
	return nil
}

func validateManifestPath(p string) error {
	if p == "" {
		return errors.New("empty path")
	}
	if !utf8.ValidString(p) {
		return errors.New("path must be valid UTF-8")
	}
	if strings.Count(p, "/") >= maxManifestPathDepth {
		return fmt.Errorf("path exceeds maximum depth %d", maxManifestPathDepth)
	}
	if strings.HasPrefix(p, "/") || strings.HasSuffix(p, "/") {
		return errors.New("path must be relative without leading or trailing slash")
	}
	if strings.ContainsRune(p, '\\') {
		return errors.New("path must not contain backslashes")
	}
	if hasControlBytes(p) {
		return errors.New("path must not contain NUL or control bytes")
	}
	if p == "." || p == ".." || strings.HasPrefix(p, "../") || path.Clean(p) != p {
		return errors.New("path must be clean and relative")
	}
	if p == CheckpointPlanPath || strings.HasPrefix(p, CheckpointPlanPath+"/") {
		return fmt.Errorf("reserved path %q", CheckpointPlanPath)
	}
	return nil
}

func validateManifestEntry(p string, e FileEntry) error {
	if err := validateManifestPath(p); err != nil {
		return err
	}
	if e.Size < 0 {
		return errors.New("negative size")
	}
	switch e.Kind {
	case KindFile:
		if !protocol.ValidDigest(e.Digest) {
			return fmt.Errorf("invalid sha256 digest %q", e.Digest)
		}
		if e.Target != "" {
			return errors.New("file entry must not set target")
		}
	case KindDir:
		if e.Digest != "" {
			return errors.New("directory entry must not set digest")
		}
		if e.Target != "" {
			return errors.New("directory entry must not set target")
		}
	case KindSymlink:
		if e.Digest != "" {
			return errors.New("symlink entry must not set digest")
		}
		if e.Target == "" {
			return errors.New("symlink entry must set target")
		}
		if !utf8.ValidString(e.Target) {
			return errors.New("symlink target must be valid UTF-8")
		}
		if strings.Count(e.Target, "/") >= maxManifestPathDepth {
			return fmt.Errorf("symlink target exceeds maximum depth %d", maxManifestPathDepth)
		}
		if strings.ContainsRune(e.Target, '\\') || hasControlBytes(e.Target) {
			return errors.New("symlink target contains invalid characters")
		}
		if strings.HasPrefix(e.Target, "/") {
			return errors.New("symlink target must be relative")
		}
	default:
		return fmt.Errorf("invalid file kind %d", e.Kind)
	}
	return nil
}

func hasControlBytes(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func (t TreeManifest) Digest() (string, error) {
	if err := t.Validate(); err != nil {
		return "", err
	}
	h := sha256.New()
	writeHashString(h, "holon-tree-v1")
	writeHashSection(h, "files", t.Files)
	writeHashSection(h, "generated", t.Generated)
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

func writeHashSection(w io.Writer, name string, entries map[string]FileEntry) {
	writeHashString(w, name)
	keys := slices.Sorted(maps.Keys(entries))
	writeHashUint64(w, uint64(len(keys)))
	for _, p := range keys {
		e := entries[p]
		writeHashString(w, p)
		writeHashUint64(w, uint64(e.Kind))
		switch e.Kind {
		case KindFile:
			writeHashUint64(w, uint64(e.NormalizedPerm()))
			writeHashString(w, e.Digest)
			writeHashUint64(w, uint64(e.Size))
		case KindDir:
			writeHashUint64(w, uint64(e.NormalizedPerm()))
		case KindSymlink:
			writeHashString(w, e.Target)
		}
	}
}

func writeHashUint64(w io.Writer, v uint64) {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], v)
	_, _ = w.Write(buf[:])
}

func writeHashString(w io.Writer, s string) {
	writeHashUint64(w, uint64(len(s)))
	_, _ = io.WriteString(w, s)
}

func (t TreeManifest) UserFS(openBlob func(digest string) (io.ReadCloser, error)) fs.FS {
	return buildManifestFS(t.Files, nil, openBlob)
}

func (t TreeManifest) MergedFS(openBlob func(digest string) (io.ReadCloser, error)) fs.FS {
	return buildManifestFS(t.Files, t.Generated, openBlob)
}

type manifestFS struct {
	nodes    map[string]FileEntry
	children map[string][]string
	openBlob func(digest string) (io.ReadCloser, error)
}

var (
	_ fs.FS         = (*manifestFS)(nil)
	_ fs.StatFS     = (*manifestFS)(nil)
	_ fs.ReadDirFS  = (*manifestFS)(nil)
	_ fs.ReadLinkFS = (*manifestFS)(nil)
)

func buildManifestFS(primary, secondary map[string]FileEntry, openBlob func(digest string) (io.ReadCloser, error)) *manifestFS {
	m := &manifestFS{
		nodes: map[string]FileEntry{
			".": {Kind: KindDir, Mode: 0o755},
		},
		children: make(map[string][]string),
		openBlob: openBlob,
	}
	childSets := make(map[string]map[string]struct{})
	addChild := func(parent, child string) {
		set := childSets[parent]
		if set == nil {
			set = make(map[string]struct{})
			childSets[parent] = set
		}
		set[child] = struct{}{}
	}
	insert := func(entries map[string]FileEntry) {
		for p, e := range entries {
			if !fs.ValidPath(p) || p == "." {
				continue
			}
			m.nodes[p] = e
			for cur := p; cur != "."; {
				parent := path.Dir(cur)
				addChild(parent, cur)
				if parent != "." {
					if _, exists := m.nodes[parent]; !exists {
						m.nodes[parent] = FileEntry{Kind: KindDir, Mode: 0o755}
					}
				}
				cur = parent
			}
		}
	}
	insert(primary)
	insert(secondary)
	for parent, set := range childSets {
		m.children[parent] = slices.Sorted(maps.Keys(set))
	}
	return m
}

func (m *manifestFS) resolve(name string, followLast bool) (string, FileEntry, error) {
	if !fs.ValidPath(name) {
		return "", FileEntry{}, fs.ErrInvalid
	}
	if name == "." {
		return ".", m.nodes["."], nil
	}
	queue := strings.Split(name, "/")
	var stack []string
	links := 0
	for len(queue) > 0 {
		part := queue[0]
		queue = queue[1:]
		if part == "" || part == "." {
			continue
		}
		if part == ".." {
			if len(stack) == 0 {
				return "", FileEntry{}, fs.ErrInvalid
			}
			stack = stack[:len(stack)-1]
			continue
		}
		next := part
		if len(stack) > 0 {
			next = strings.Join(stack, "/") + "/" + part
		}
		node, ok := m.nodes[next]
		if !ok {
			return "", FileEntry{}, fs.ErrNotExist
		}
		if node.Kind == KindSymlink {
			if len(queue) == 0 && !followLast {
				return next, node, nil
			}
			links++
			if links > maxSymlinkHops {
				return "", FileEntry{}, fs.ErrInvalid
			}
			if node.Target == "" || strings.HasPrefix(node.Target, "/") || strings.ContainsRune(node.Target, '\\') || hasControlBytes(node.Target) {
				return "", FileEntry{}, fs.ErrInvalid
			}
			queue = append(strings.Split(node.Target, "/"), queue...)
			continue
		}
		if len(queue) > 0 && node.Kind != KindDir {
			return "", FileEntry{}, fs.ErrNotExist
		}
		stack = append(stack, part)
	}
	if len(stack) == 0 {
		return ".", m.nodes["."], nil
	}
	cur := strings.Join(stack, "/")
	return cur, m.nodes[cur], nil
}

func (m *manifestFS) Open(name string) (fs.File, error) {
	resolved, node, err := m.resolve(name, true)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: name, Err: err}
	}
	switch node.Kind {
	case KindDir:
		return &manifestDir{
			path:    name,
			info:    manifestFileInfo{name: path.Base(name), entry: node},
			entries: m.dirEntries(resolved),
		}, nil
	case KindFile:
		if m.openBlob == nil {
			return nil, &fs.PathError{Op: "open", Path: name, Err: errors.New("blob opener is nil")}
		}
		rc, err := m.openBlob(node.Digest)
		if err != nil {
			return nil, &fs.PathError{Op: "open", Path: name, Err: err}
		}
		return &manifestFile{
			rc:   rc,
			info: manifestFileInfo{name: path.Base(name), entry: node},
		}, nil
	default:
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrInvalid}
	}
}

func (m *manifestFS) Stat(name string) (fs.FileInfo, error) {
	_, node, err := m.resolve(name, true)
	if err != nil {
		return nil, &fs.PathError{Op: "stat", Path: name, Err: err}
	}
	return manifestFileInfo{name: path.Base(name), entry: node}, nil
}

func (m *manifestFS) Lstat(name string) (fs.FileInfo, error) {
	_, node, err := m.resolve(name, false)
	if err != nil {
		return nil, &fs.PathError{Op: "lstat", Path: name, Err: err}
	}
	return manifestFileInfo{name: path.Base(name), entry: node}, nil
}

func (m *manifestFS) ReadLink(name string) (string, error) {
	_, node, err := m.resolve(name, false)
	if err != nil {
		return "", &fs.PathError{Op: "readlink", Path: name, Err: err}
	}
	if node.Kind != KindSymlink {
		return "", &fs.PathError{Op: "readlink", Path: name, Err: fs.ErrInvalid}
	}
	return node.Target, nil
}

func (m *manifestFS) ReadDir(name string) ([]fs.DirEntry, error) {
	resolved, node, err := m.resolve(name, true)
	if err != nil {
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: err}
	}
	if node.Kind != KindDir {
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: fs.ErrInvalid}
	}
	return m.dirEntries(resolved), nil
}

func (m *manifestFS) dirEntries(dir string) []fs.DirEntry {
	kids := m.children[dir]
	entries := make([]fs.DirEntry, 0, len(kids))
	for _, child := range kids {
		node := m.nodes[child]
		entries = append(entries, manifestDirEntry{
			info: manifestFileInfo{name: path.Base(child), entry: node},
		})
	}
	return entries
}

type manifestFileInfo struct {
	name  string
	entry FileEntry
}

func (fi manifestFileInfo) Name() string { return fi.name }
func (fi manifestFileInfo) Size() int64 {
	switch fi.entry.Kind {
	case KindFile:
		return fi.entry.Size
	case KindSymlink:
		return int64(len(fi.entry.Target))
	default:
		return 0
	}
}
func (fi manifestFileInfo) Mode() fs.FileMode {
	switch fi.entry.Kind {
	case KindDir:
		return fs.ModeDir | fi.entry.NormalizedPerm()
	case KindSymlink:
		return fs.ModeSymlink | fi.entry.NormalizedPerm()
	default:
		return fi.entry.NormalizedPerm()
	}
}
func (fi manifestFileInfo) ModTime() time.Time { return time.Time{} }
func (fi manifestFileInfo) IsDir() bool        { return fi.entry.Kind == KindDir }
func (fi manifestFileInfo) Sys() any           { return nil }

type manifestDirEntry struct {
	info manifestFileInfo
}

func (de manifestDirEntry) Name() string               { return de.info.Name() }
func (de manifestDirEntry) IsDir() bool                { return de.info.IsDir() }
func (de manifestDirEntry) Type() fs.FileMode          { return de.info.Mode().Type() }
func (de manifestDirEntry) Info() (fs.FileInfo, error) { return de.info, nil }

type manifestFile struct {
	rc   io.ReadCloser
	info manifestFileInfo
}

func (f *manifestFile) Stat() (fs.FileInfo, error) { return f.info, nil }
func (f *manifestFile) Read(p []byte) (int, error) { return f.rc.Read(p) }
func (f *manifestFile) Close() error               { return f.rc.Close() }

type manifestDir struct {
	path    string
	info    manifestFileInfo
	entries []fs.DirEntry
	offset  int
}

func (d *manifestDir) Stat() (fs.FileInfo, error) { return d.info, nil }
func (d *manifestDir) Read([]byte) (int, error) {
	return 0, &fs.PathError{Op: "read", Path: d.path, Err: fs.ErrInvalid}
}
func (d *manifestDir) Close() error { return nil }
func (d *manifestDir) ReadDir(n int) ([]fs.DirEntry, error) {
	if n <= 0 {
		out := d.entries[d.offset:]
		d.offset = len(d.entries)
		return out, nil
	}
	if d.offset >= len(d.entries) {
		return nil, io.EOF
	}
	count := min(n, len(d.entries)-d.offset)
	end := d.offset + count
	out := d.entries[d.offset:end]
	d.offset = end
	return out, nil
}

type SyncHeader struct {
	Tree           TreeManifest `json:"tree"`
	TreeDigest     string       `json:"treeDigest"`
	Page           bool         `json:"page,omitempty"`
	Mount          string       `json:"mount,omitempty"`
	Hook           bool         `json:"hook,omitempty"`
	WaitCheckpoint bool         `json:"waitCheckpoint,omitempty"`
}

type SyncBlobFrame struct {
	Encoding BlobEncoding
	Digest   string
	Length   uint64
	Body     io.Reader
}

// Drain discards any unread bytes remaining in f.Body so the underlying stream
// is positioned at the next frame boundary.
func (f *SyncBlobFrame) Drain() error {
	if f == nil || f.Body == nil {
		return nil
	}
	_, err := io.Copy(io.Discard, f.Body)
	return err
}

const blobFrameHeaderSize = 1 + 32 + 8

func WriteSyncHeader(w io.Writer, h SyncHeader) error {
	payload, err := json.Marshal(h)
	if err != nil {
		return fmt.Errorf("marshal sync header: %w", err)
	}
	if len(payload) > MaxSyncHeaderBytes {
		return fmt.Errorf("sync header size %d exceeds max %d", len(payload), MaxSyncHeaderBytes)
	}
	var prefix [8]byte
	copy(prefix[0:4], SyncMagic)
	binary.BigEndian.PutUint32(prefix[4:8], uint32(len(payload)))
	if _, err := w.Write(prefix[:]); err != nil {
		return err
	}
	_, err = w.Write(payload)
	return err
}

func ReadSyncHeader(r io.Reader) (SyncHeader, error) {
	var prefix [8]byte
	if _, err := io.ReadFull(r, prefix[:]); err != nil {
		return SyncHeader{}, fmt.Errorf("read sync header prefix: %w", err)
	}
	if string(prefix[0:4]) != SyncMagic {
		return SyncHeader{}, fmt.Errorf("invalid sync magic %q", string(prefix[0:4]))
	}
	n := binary.BigEndian.Uint32(prefix[4:8])
	if n == 0 || n > MaxSyncHeaderBytes {
		return SyncHeader{}, fmt.Errorf("invalid sync header size %d (max %d)", n, MaxSyncHeaderBytes)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return SyncHeader{}, fmt.Errorf("read sync header payload: %w", err)
	}
	var h SyncHeader
	if err := json.Unmarshal(buf, &h); err != nil {
		return SyncHeader{}, fmt.Errorf("unmarshal sync header: %w", err)
	}
	computed, err := h.Tree.Digest()
	if err != nil {
		return SyncHeader{}, fmt.Errorf("invalid sync tree manifest: %w", err)
	}
	if h.TreeDigest == "" {
		h.TreeDigest = computed
	} else if h.TreeDigest != computed {
		return SyncHeader{}, fmt.Errorf("sync treeDigest mismatch: got %q, computed %q", h.TreeDigest, computed)
	}
	return h, nil
}

func WriteSyncBlobFrame(w io.Writer, enc BlobEncoding, digest string, payload []byte) error {
	if enc != BlobRaw && enc != BlobZstd {
		return fmt.Errorf("invalid blob encoding %d", enc)
	}
	if !protocol.ValidDigest(digest) {
		return fmt.Errorf("invalid blob digest %q", digest)
	}
	if uint64(len(payload)) > MaxSyncBlobFrameBytes {
		return fmt.Errorf("blob frame size %d exceeds max %d", len(payload), MaxSyncBlobFrameBytes)
	}
	var hdr [blobFrameHeaderSize]byte
	hdr[0] = byte(enc)
	if _, err := hex.Decode(hdr[1:33], []byte(strings.TrimPrefix(digest, "sha256:"))); err != nil {
		return fmt.Errorf("decode blob digest %q: %w", digest, err)
	}
	binary.BigEndian.PutUint64(hdr[33:41], uint64(len(payload)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if len(payload) == 0 {
		return nil
	}
	_, err := w.Write(payload)
	return err
}

// NextSyncBlobFrame reads the next blob frame header from r and returns a frame
// whose Body reads exactly frame.Length bytes from r. Callers must read
// frame.Body to io.EOF (for example by calling frame.Drain()) before calling
// NextSyncBlobFrame again on the same reader; otherwise unread payload bytes
// will be interpreted as the next frame header and desynchronize the stream.
func NextSyncBlobFrame(r io.Reader) (*SyncBlobFrame, error) {
	var hdr [blobFrameHeaderSize]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, io.EOF
		}
		return nil, fmt.Errorf("read sync blob frame header: %w", err)
	}
	enc := BlobEncoding(hdr[0])
	if enc != BlobRaw && enc != BlobZstd {
		return nil, fmt.Errorf("invalid blob encoding %d", enc)
	}
	length := binary.BigEndian.Uint64(hdr[33:41])
	if length > MaxSyncBlobFrameBytes {
		return nil, fmt.Errorf("blob frame size %d exceeds max %d", length, MaxSyncBlobFrameBytes)
	}
	return &SyncBlobFrame{
		Encoding: enc,
		Digest:   "sha256:" + hex.EncodeToString(hdr[1:33]),
		Length:   length,
		Body:     &exactReader{r: r, rem: length},
	}, nil
}

type exactReader struct {
	r   io.Reader
	rem uint64
}

func (e *exactReader) Read(p []byte) (int, error) {
	if e.rem == 0 {
		return 0, io.EOF
	}
	if uint64(len(p)) > e.rem {
		p = p[:e.rem]
	}
	n, err := e.r.Read(p)
	e.rem -= uint64(n)
	if errors.Is(err, io.EOF) {
		if e.rem > 0 {
			return n, io.ErrUnexpectedEOF
		}
		return n, nil
	}
	return n, err
}

type SyncReply struct {
	TreeDigest string   `json:"treeDigest,omitempty"`
	Missing    []string `json:"missing,omitempty"`
	Error      string   `json:"error,omitempty"`
	Output     string   `json:"output,omitempty"`
}

type StatusReply struct {
	Seq        uint64 `json:"seq"`
	TreeDigest string `json:"treeDigest,omitempty"`
	Busy       bool   `json:"busy"`
	AppReady   bool   `json:"appReady"`
	PageReady  bool   `json:"pageReady"`
}

type CheckpointPlan struct {
	Generated []string `json:"generated,omitempty"`
	Page      bool     `json:"page,omitempty"`
	Mount     string   `json:"mount,omitempty"`
}

type CheckpointRecord struct {
	Registry   string `json:"registry"`
	Repository string `json:"repository"`
	Tag        string `json:"tag"`
	Token      string `json:"token"`
}

func (r CheckpointRecord) Location() *url.URL {
	base, err := url.Parse(r.Registry)
	if err != nil || base.Host == "" || base.Scheme != "http" && base.Scheme != "https" || r.Repository == "" || r.Tag == "" ||
		r.Token == "" {
		return nil
	}
	return base.JoinPath("v2", r.Repository)
}
