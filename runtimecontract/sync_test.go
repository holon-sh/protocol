package runtimecontract_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/holon-sh/protocol"
	"github.com/holon-sh/protocol/runtimecontract"
)

func digestOf(data string) string {
	sum := sha256.Sum256([]byte(data))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func fileEntry(data string, mode fs.FileMode) runtimecontract.FileEntry {
	return runtimecontract.FileEntry{
		Kind:   runtimecontract.KindFile,
		Mode:   mode,
		Digest: digestOf(data),
		Size:   int64(len(data)),
	}
}

func TestFileEntryNormalizedPerm(t *testing.T) {
	cases := []struct {
		name  string
		entry runtimecontract.FileEntry
		want  fs.FileMode
	}{
		{"regular 0644", runtimecontract.FileEntry{Kind: runtimecontract.KindFile, Mode: 0o644}, 0o644},
		{"regular 0600", runtimecontract.FileEntry{Kind: runtimecontract.KindFile, Mode: 0o600}, 0o644},
		{"regular 0664", runtimecontract.FileEntry{Kind: runtimecontract.KindFile, Mode: 0o664}, 0o644},
		{"exec owner 0700", runtimecontract.FileEntry{Kind: runtimecontract.KindFile, Mode: 0o700}, 0o755},
		{"exec group 0610", runtimecontract.FileEntry{Kind: runtimecontract.KindFile, Mode: 0o610}, 0o755},
		{"exec other 0001", runtimecontract.FileEntry{Kind: runtimecontract.KindFile, Mode: 0o001}, 0o755},
		{"dir 0700", runtimecontract.FileEntry{Kind: runtimecontract.KindDir, Mode: 0o700}, 0o755},
		{"dir zero mode", runtimecontract.FileEntry{Kind: runtimecontract.KindDir, Mode: 0}, 0o755},
		{"symlink 0644", runtimecontract.FileEntry{Kind: runtimecontract.KindSymlink, Mode: 0o644, Target: "a"}, 0o644},
		{"symlink 0777", runtimecontract.FileEntry{Kind: runtimecontract.KindSymlink, Mode: 0o777, Target: "a"}, 0o755},
	}
	for _, tc := range cases {
		if got := tc.entry.NormalizedPerm(); got != tc.want {
			t.Errorf("%s: NormalizedPerm() = %o, want %o", tc.name, got, tc.want)
		}
	}
}

func TestTreeManifestValidate(t *testing.T) {
	validDigest := digestOf("hello")
	valid := runtimecontract.TreeManifest{
		Files: map[string]runtimecontract.FileEntry{
			"server.py":     fileEntry("hello", 0o644),
			"scripts/run":   fileEntry("#!/bin/sh\n", 0o755),
			"empty":         {Kind: runtimecontract.KindDir, Mode: 0o755},
			"a/b/link":      {Kind: runtimecontract.KindSymlink, Mode: 0o777, Target: "../../server.py"},
			"a/b/rootlink":  {Kind: runtimecontract.KindSymlink, Mode: 0o777, Target: "../.."},
			"dist/dangling": {Kind: runtimecontract.KindSymlink, Mode: 0o777, Target: "../other/future.txt"},
			"sub/up":        {Kind: runtimecontract.KindSymlink, Mode: 0o777, Target: ".."},
			"via_chain":     {Kind: runtimecontract.KindSymlink, Mode: 0o777, Target: "sub/up/server.py"},
			"generated":     {Kind: runtimecontract.KindDir, Mode: 0o755},
		},
		Generated: map[string]runtimecontract.FileEntry{
			"generated/holon-ui/client.ts": fileEntry("export {};\n", 0o644),
		},
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid manifest failed Validate(): %v", err)
	}

	// Empty manifest is valid.
	if err := (runtimecontract.TreeManifest{}).Validate(); err != nil {
		t.Fatalf("empty manifest failed Validate(): %v", err)
	}

	invalidCases := []struct {
		name     string
		manifest runtimecontract.TreeManifest
	}{
		{"empty path", runtimecontract.TreeManifest{Files: map[string]runtimecontract.FileEntry{"": fileEntry("a", 0o644)}}},
		{"leading slash", runtimecontract.TreeManifest{Files: map[string]runtimecontract.FileEntry{"/a.txt": fileEntry("a", 0o644)}}},
		{"trailing slash", runtimecontract.TreeManifest{Files: map[string]runtimecontract.FileEntry{"dir/": {Kind: runtimecontract.KindDir}}}},
		{"dot path", runtimecontract.TreeManifest{Files: map[string]runtimecontract.FileEntry{".": {Kind: runtimecontract.KindDir}}}},
		{"dotdot path", runtimecontract.TreeManifest{Files: map[string]runtimecontract.FileEntry{"..": {Kind: runtimecontract.KindDir}}}},
		{"parent escape", runtimecontract.TreeManifest{Files: map[string]runtimecontract.FileEntry{"../escape": fileEntry("a", 0o644)}}},
		{"unclean double slash", runtimecontract.TreeManifest{Files: map[string]runtimecontract.FileEntry{"a//b": fileEntry("a", 0o644)}}},
		{"unclean dot segment", runtimecontract.TreeManifest{Files: map[string]runtimecontract.FileEntry{"./a": fileEntry("a", 0o644)}}},
		{"unclean inner dotdot", runtimecontract.TreeManifest{Files: map[string]runtimecontract.FileEntry{"a/b/../c": fileEntry("a", 0o644)}}},
		{"backslash", runtimecontract.TreeManifest{Files: map[string]runtimecontract.FileEntry{`a\b`: fileEntry("a", 0o644)}}},
		{"NUL byte", runtimecontract.TreeManifest{Files: map[string]runtimecontract.FileEntry{"a\x00b": fileEntry("a", 0o644)}}},
		{"newline control byte", runtimecontract.TreeManifest{Files: map[string]runtimecontract.FileEntry{"a\nb": fileEntry("a", 0o644)}}},
		{"DEL control byte", runtimecontract.TreeManifest{Files: map[string]runtimecontract.FileEntry{"a\x7fb": fileEntry("a", 0o644)}}},
		{"checkpoint plan in files", runtimecontract.TreeManifest{Files: map[string]runtimecontract.FileEntry{runtimecontract.CheckpointPlanPath: fileEntry("{}", 0o644)}}},
		{"checkpoint plan in generated", runtimecontract.TreeManifest{Generated: map[string]runtimecontract.FileEntry{runtimecontract.CheckpointPlanPath: fileEntry("{}", 0o644)}}},
		{"overlapping files and generated", runtimecontract.TreeManifest{
			Files:     map[string]runtimecontract.FileEntry{"a.txt": fileEntry("a", 0o644)},
			Generated: map[string]runtimecontract.FileEntry{"a.txt": fileEntry("a", 0o644)},
		}},
		{"file ancestor conflict", runtimecontract.TreeManifest{
			Files: map[string]runtimecontract.FileEntry{
				"a":   fileEntry("x", 0o644),
				"a/b": fileEntry("y", 0o644),
			},
		}},
		{"symlink ancestor conflict across generated", runtimecontract.TreeManifest{
			Files: map[string]runtimecontract.FileEntry{
				"generated": {Kind: runtimecontract.KindSymlink, Target: "other"},
			},
			Generated: map[string]runtimecontract.FileEntry{
				"generated/client.ts": fileEntry("y", 0o644),
			},
		}},
		{"invalid file kind 0", runtimecontract.TreeManifest{Files: map[string]runtimecontract.FileEntry{"a": {Kind: 0}}}},
		{"invalid file kind 99", runtimecontract.TreeManifest{Files: map[string]runtimecontract.FileEntry{"a": {Kind: 99}}}},
		{"file missing digest", runtimecontract.TreeManifest{Files: map[string]runtimecontract.FileEntry{"a": {Kind: runtimecontract.KindFile, Size: 1}}}},
		{"file bad digest", runtimecontract.TreeManifest{Files: map[string]runtimecontract.FileEntry{"a": {Kind: runtimecontract.KindFile, Digest: "sha256:short", Size: 1}}}},
		{"file negative size", runtimecontract.TreeManifest{Files: map[string]runtimecontract.FileEntry{"a": {Kind: runtimecontract.KindFile, Digest: validDigest, Size: -1}}}},
		{"file with target", runtimecontract.TreeManifest{Files: map[string]runtimecontract.FileEntry{"a": {Kind: runtimecontract.KindFile, Digest: validDigest, Size: 5, Target: "b"}}}},
		{"dir with digest", runtimecontract.TreeManifest{Files: map[string]runtimecontract.FileEntry{"d": {Kind: runtimecontract.KindDir, Digest: validDigest}}}},
		{"dir with target", runtimecontract.TreeManifest{Files: map[string]runtimecontract.FileEntry{"d": {Kind: runtimecontract.KindDir, Target: "b"}}}},
		{"dir negative size", runtimecontract.TreeManifest{Files: map[string]runtimecontract.FileEntry{"d": {Kind: runtimecontract.KindDir, Size: -1}}}},
		{"symlink empty target", runtimecontract.TreeManifest{Files: map[string]runtimecontract.FileEntry{"l": {Kind: runtimecontract.KindSymlink}}}},
		{"symlink with digest", runtimecontract.TreeManifest{Files: map[string]runtimecontract.FileEntry{"l": {Kind: runtimecontract.KindSymlink, Target: "a", Digest: validDigest}}}},
		{"symlink absolute target", runtimecontract.TreeManifest{Files: map[string]runtimecontract.FileEntry{"l": {Kind: runtimecontract.KindSymlink, Target: "/etc/passwd"}}}},
		{"symlink escaping root from top", runtimecontract.TreeManifest{Files: map[string]runtimecontract.FileEntry{"l": {Kind: runtimecontract.KindSymlink, Target: "../secret"}}}},
		{"symlink escaping root exact dotdot", runtimecontract.TreeManifest{Files: map[string]runtimecontract.FileEntry{"l": {Kind: runtimecontract.KindSymlink, Target: ".."}}}},
		{"symlink escaping root from nested", runtimecontract.TreeManifest{Files: map[string]runtimecontract.FileEntry{"a/l": {Kind: runtimecontract.KindSymlink, Target: "../../secret"}}}},
		{"symlink backslash target", runtimecontract.TreeManifest{Files: map[string]runtimecontract.FileEntry{"a/l": {Kind: runtimecontract.KindSymlink, Target: `..\secret`}}}},
		{"symlink control byte target", runtimecontract.TreeManifest{Files: map[string]runtimecontract.FileEntry{"a/l": {Kind: runtimecontract.KindSymlink, Target: "a\x00b"}}}},
		{"2-hop symlink escape via up/..", runtimecontract.TreeManifest{Files: map[string]runtimecontract.FileEntry{
			"sub/up":  {Kind: runtimecontract.KindSymlink, Mode: 0o777, Target: ".."},
			"sub/esc": {Kind: runtimecontract.KindSymlink, Mode: 0o777, Target: "up/../secret.txt"},
		}}},
		{"2-hop symlink escape via ../..", runtimecontract.TreeManifest{Files: map[string]runtimecontract.FileEntry{
			"d1/d2/up":  {Kind: runtimecontract.KindSymlink, Mode: 0o777, Target: "../.."},
			"d1/d2/esc": {Kind: runtimecontract.KindSymlink, Mode: 0o777, Target: "up/../../../etc/passwd"},
		}}},
		{"3-hop symlink escape across dirs", runtimecontract.TreeManifest{Files: map[string]runtimecontract.FileEntry{
			"b":       {Kind: runtimecontract.KindSymlink, Mode: 0o777, Target: "sub/d"},
			"sub/d/c": {Kind: runtimecontract.KindSymlink, Mode: 0o777, Target: "../.."},
			"a":       {Kind: runtimecontract.KindSymlink, Mode: 0o777, Target: "b/c/.."},
		}}},
		{"cross Files and Generated 2-hop symlink escape", runtimecontract.TreeManifest{
			Files: map[string]runtimecontract.FileEntry{
				"sub/up": {Kind: runtimecontract.KindSymlink, Mode: 0o777, Target: ".."},
			},
			Generated: map[string]runtimecontract.FileEntry{
				"sub/esc": {Kind: runtimecontract.KindSymlink, Mode: 0o777, Target: "up/../secret.txt"},
			},
		}},
		{"symlink cycle", runtimecontract.TreeManifest{Files: map[string]runtimecontract.FileEntry{
			"a": {Kind: runtimecontract.KindSymlink, Mode: 0o777, Target: "b"},
			"b": {Kind: runtimecontract.KindSymlink, Mode: 0o777, Target: "a"},
		}}},
		{"symlink self cycle", runtimecontract.TreeManifest{Files: map[string]runtimecontract.FileEntry{
			"a": {Kind: runtimecontract.KindSymlink, Mode: 0o777, Target: "a"},
		}}},
		{"symlink traverses regular file", runtimecontract.TreeManifest{Files: map[string]runtimecontract.FileEntry{
			"f":    fileEntry("x", 0o644),
			"link": {Kind: runtimecontract.KindSymlink, Mode: 0o777, Target: "f/child"},
		}}},
		{"symlink traverses regular file with dotdot", runtimecontract.TreeManifest{Files: map[string]runtimecontract.FileEntry{
			"f":    fileEntry("x", 0o644),
			"link": {Kind: runtimecontract.KindSymlink, Mode: 0o777, Target: "f/../other"},
		}}},
		{"symlink traverses regular file with trailing slash", runtimecontract.TreeManifest{Files: map[string]runtimecontract.FileEntry{
			"f":    fileEntry("x", 0o644),
			"link": {Kind: runtimecontract.KindSymlink, Mode: 0o777, Target: "f/"},
		}}},
	}
	for _, tc := range invalidCases {
		if err := tc.manifest.Validate(); err == nil {
			t.Errorf("%s: Validate() = nil, want error", tc.name)
		}
	}

	// Verify 40-hop limit boundary: 40 hops passes, 41 hops fails.
	makeChain := func(hops int) runtimecontract.TreeManifest {
		files := map[string]runtimecontract.FileEntry{
			"target.txt": fileEntry("ok", 0o644),
		}
		for i := 0; i < hops; i++ {
			next := "target.txt"
			if i+1 < hops {
				next = fmt.Sprintf("l%d", i+1)
			}
			files[fmt.Sprintf("l%d", i)] = runtimecontract.FileEntry{
				Kind:   runtimecontract.KindSymlink,
				Mode:   0o777,
				Target: next,
			}
		}
		return runtimecontract.TreeManifest{Files: files}
	}
	if err := makeChain(40).Validate(); err != nil {
		t.Errorf("40-hop symlink chain failed Validate(): %v", err)
	}
	if err := makeChain(41).Validate(); err == nil {
		t.Error("41-hop symlink chain passed Validate(), want error")
	}
}

func TestTreeManifestDigest(t *testing.T) {
	// Empty vs nil maps must hash identically.
	dNil, err := (runtimecontract.TreeManifest{}).Digest()
	if err != nil {
		t.Fatalf("empty Digest: %v", err)
	}
	if !protocol.ValidDigest(dNil) {
		t.Fatalf("invalid digest format: %q", dNil)
	}
	dEmpty, err := (runtimecontract.TreeManifest{
		Files:     map[string]runtimecontract.FileEntry{},
		Generated: map[string]runtimecontract.FileEntry{},
	}).Digest()
	if err != nil {
		t.Fatalf("empty maps Digest: %v", err)
	}
	if dNil != dEmpty {
		t.Fatalf("nil maps %q != empty maps %q", dNil, dEmpty)
	}

	m1 := runtimecontract.TreeManifest{
		Files: map[string]runtimecontract.FileEntry{
			"a.txt": fileEntry("alpha", 0o644),
			"b.txt": fileEntry("beta", 0o664),
		},
		Generated: map[string]runtimecontract.FileEntry{
			"gen/c.txt": fileEntry("gamma", 0o644),
		},
	}
	m1SamePerm := runtimecontract.TreeManifest{
		Files: map[string]runtimecontract.FileEntry{
			"b.txt": fileEntry("beta", 0o644), // normalized perm matches 0o664
			"a.txt": fileEntry("alpha", 0o600),
		},
		Generated: map[string]runtimecontract.FileEntry{
			"gen/c.txt": fileEntry("gamma", 0o644),
		},
	}
	d1, err := m1.Digest()
	if err != nil {
		t.Fatalf("m1 Digest: %v", err)
	}
	d1Same, err := m1SamePerm.Digest()
	if err != nil {
		t.Fatalf("m1SamePerm Digest: %v", err)
	}
	if d1 != d1Same {
		t.Fatalf("normalized-equal manifests produced different digests: %q vs %q", d1, d1Same)
	}

	// Executable bit change must change Digest.
	mExec := runtimecontract.TreeManifest{
		Files: map[string]runtimecontract.FileEntry{
			"a.txt": fileEntry("alpha", 0o755),
			"b.txt": fileEntry("beta", 0o644),
		},
		Generated: m1.Generated,
	}
	dExec, _ := mExec.Digest()
	if dExec == d1 {
		t.Error("executable bit change did not change Digest")
	}

	// Moving an entry between Files and Generated must change Digest.
	mMoved := runtimecontract.TreeManifest{
		Files: map[string]runtimecontract.FileEntry{
			"a.txt":     fileEntry("alpha", 0o644),
			"b.txt":     fileEntry("beta", 0o644),
			"gen/c.txt": fileEntry("gamma", 0o644),
		},
	}
	dMoved, _ := mMoved.Digest()
	if dMoved == d1 {
		t.Error("moving entry from Generated to Files did not change Digest")
	}
}

func TestTreeManifestFS(t *testing.T) {
	blobs := map[string]string{
		digestOf("hello"):     "hello",
		digestOf("nested"):    "nested",
		digestOf("generated"): "generated",
	}
	opened := map[string]int{}
	openBlob := func(d string) (io.ReadCloser, error) {
		opened[d]++
		body, ok := blobs[d]
		if !ok {
			return nil, fs.ErrNotExist
		}
		return io.NopCloser(strings.NewReader(body)), nil
	}

	tree := runtimecontract.TreeManifest{
		Files: map[string]runtimecontract.FileEntry{
			"hello.txt":      fileEntry("hello", 0o644),
			"a/b/nested.txt": fileEntry("nested", 0o755),
			"empty-dir":      {Kind: runtimecontract.KindDir, Mode: 0o755},
		},
		Generated: map[string]runtimecontract.FileEntry{
			"gen/client.ts": fileEntry("generated", 0o644),
		},
	}

	userFS := tree.UserFS(openBlob)
	if len(opened) != 0 {
		t.Fatalf("UserFS eagerly opened blobs: %v", opened)
	}
	if err := fstest.TestFS(userFS, "hello.txt", "a", "a/b", "a/b/nested.txt", "empty-dir"); err != nil {
		t.Fatalf("fstest.TestFS(UserFS) failed: %v", err)
	}
	if _, err := fs.Stat(userFS, "gen/client.ts"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("UserFS exposed generated file: err=%v", err)
	}

	mergedFS := tree.MergedFS(openBlob)
	if err := fstest.TestFS(mergedFS, "hello.txt", "a", "a/b", "a/b/nested.txt", "empty-dir", "gen", "gen/client.ts"); err != nil {
		t.Fatalf("fstest.TestFS(MergedFS) failed: %v", err)
	}

	got, err := fs.ReadFile(mergedFS, "gen/client.ts")
	if err != nil || string(got) != "generated" {
		t.Fatalf("ReadFile(gen/client.ts) = %q, %v", got, err)
	}

	// Verify symlinks (file link, directory link, multi-hop chains, ReadLink/Lstat, escape guard, and loop guard).
	symTree := runtimecontract.TreeManifest{
		Files: map[string]runtimecontract.FileEntry{
			"top.txt":         fileEntry("hello", 0o644),
			"real/file.txt":   fileEntry("hello", 0o644),
			"sub/outside.txt": fileEntry("nested", 0o644),
			"link.txt":        {Kind: runtimecontract.KindSymlink, Mode: 0o777, Target: "real/file.txt"},
			"dirlink":         {Kind: runtimecontract.KindSymlink, Mode: 0o777, Target: "real"},
			"sub/up":          {Kind: runtimecontract.KindSymlink, Mode: 0o777, Target: ".."},
			"sub/esc":         {Kind: runtimecontract.KindSymlink, Mode: 0o777, Target: "up/../outside.txt"},
			"valid_chain":     {Kind: runtimecontract.KindSymlink, Mode: 0o777, Target: "sub/up/top.txt"},
			"a/b/rootlink":    {Kind: runtimecontract.KindSymlink, Mode: 0o777, Target: "../.."},
			"real/leaf":       {Kind: runtimecontract.KindSymlink, Mode: 0o777, Target: "file.txt"},
			"loop1":           {Kind: runtimecontract.KindSymlink, Mode: 0o777, Target: "loop2"},
			"loop2":           {Kind: runtimecontract.KindSymlink, Mode: 0o777, Target: "loop1"},
		},
	}
	symFS := symTree.UserFS(openBlob)
	if data, err := fs.ReadFile(symFS, "link.txt"); err != nil || string(data) != "hello" {
		t.Fatalf("ReadFile(link.txt) = %q, %v", data, err)
	}
	if data, err := fs.ReadFile(symFS, "dirlink/file.txt"); err != nil || string(data) != "hello" {
		t.Fatalf("ReadFile(dirlink/file.txt) = %q, %v", data, err)
	}
	if data, err := fs.ReadFile(symFS, "valid_chain"); err != nil || string(data) != "hello" {
		t.Fatalf("ReadFile(valid_chain) = %q, %v", data, err)
	}
	if entries, err := fs.ReadDir(symFS, "a/b/rootlink"); err != nil || len(entries) == 0 {
		t.Fatalf("ReadDir(a/b/rootlink) = %v, %v", entries, err)
	}
	if target, err := fs.ReadLink(symFS, "dirlink/leaf"); err != nil || target != "file.txt" {
		t.Fatalf("ReadLink(dirlink/leaf) = %q, %v", target, err)
	}
	if target, err := fs.ReadLink(symFS, "link.txt"); err != nil || target != "real/file.txt" {
		t.Fatalf("ReadLink(link.txt) = %q, %v", target, err)
	}
	if info, err := fs.Lstat(symFS, "link.txt"); err != nil || info.Mode()&fs.ModeSymlink == 0 {
		t.Fatalf("Lstat(link.txt) = %v, %v", info, err)
	}
	if _, err := fs.ReadFile(symFS, "sub/esc"); !errors.Is(err, fs.ErrInvalid) {
		t.Fatalf("ReadFile(sub/esc) err = %v, want fs.ErrInvalid", err)
	}
	if _, err := symFS.Open("loop1"); !errors.Is(err, fs.ErrInvalid) {
		t.Fatalf("Open(loop1) err = %v, want fs.ErrInvalid", err)
	}
}

func TestSyncFramingRoundTripAndLimits(t *testing.T) {
	tree := runtimecontract.TreeManifest{
		Files: map[string]runtimecontract.FileEntry{
			"server.py": fileEntry("print('hi')\n", 0o644),
			"empty.txt": fileEntry("", 0o644),
		},
	}
	digest, err := tree.Digest()
	if err != nil {
		t.Fatalf("tree.Digest: %v", err)
	}

	var buf bytes.Buffer
	header := runtimecontract.SyncHeader{
		Tree:           tree,
		TreeDigest:     digest,
		Page:           true,
		Mount:          "/chat/",
		Hook:           true,
		WaitCheckpoint: true,
	}
	if err := runtimecontract.WriteSyncHeader(&buf, header); err != nil {
		t.Fatalf("WriteSyncHeader: %v", err)
	}
	if err := runtimecontract.WriteSyncBlobFrame(&buf, runtimecontract.BlobRaw, digestOf("print('hi')\n"), []byte("print('hi')\n")); err != nil {
		t.Fatalf("WriteSyncBlobFrame raw: %v", err)
	}
	if err := runtimecontract.WriteSyncBlobFrame(&buf, runtimecontract.BlobZstd, digestOf(""), nil); err != nil {
		t.Fatalf("WriteSyncBlobFrame empty zstd: %v", err)
	}

	r := bytes.NewReader(buf.Bytes())
	gotHeader, err := runtimecontract.ReadSyncHeader(r)
	if err != nil {
		t.Fatalf("ReadSyncHeader: %v", err)
	}
	if gotHeader.TreeDigest != digest || !gotHeader.Page || gotHeader.Mount != "/chat/" || !gotHeader.Hook || !gotHeader.WaitCheckpoint {
		t.Fatalf("ReadSyncHeader mismatch: %+v", gotHeader)
	}

	frame1, err := runtimecontract.NextSyncBlobFrame(r)
	if err != nil {
		t.Fatalf("NextSyncBlobFrame 1: %v", err)
	}
	body1, err := io.ReadAll(frame1.Body)
	if err != nil {
		t.Fatalf("read frame 1 body: %v", err)
	}
	if frame1.Encoding != runtimecontract.BlobRaw || frame1.Digest != digestOf("print('hi')\n") || frame1.Length != 12 || string(body1) != "print('hi')\n" {
		t.Fatalf("frame 1 mismatch: %+v body=%q", frame1, body1)
	}

	frame2, err := runtimecontract.NextSyncBlobFrame(r)
	if err != nil {
		t.Fatalf("NextSyncBlobFrame 2: %v", err)
	}
	body2, err := io.ReadAll(frame2.Body)
	if err != nil {
		t.Fatalf("read frame 2 body: %v", err)
	}
	if frame2.Encoding != runtimecontract.BlobZstd || frame2.Digest != digestOf("") || frame2.Length != 0 || len(body2) != 0 {
		t.Fatalf("frame 2 mismatch: %+v body=%q", frame2, body2)
	}

	frame3, err := runtimecontract.NextSyncBlobFrame(r)
	if !errors.Is(err, io.EOF) || frame3 != nil {
		t.Fatalf("NextSyncBlobFrame at EOF = (%v, %v), want (nil, io.EOF)", frame3, err)
	}
}

func TestSyncBlobFrameDrain(t *testing.T) {
	p1 := []byte("first payload bytes")
	p2 := []byte("second payload")
	p3 := []byte("third")

	var buf bytes.Buffer
	for _, p := range [][]byte{p1, p2, p3} {
		if err := runtimecontract.WriteSyncBlobFrame(&buf, runtimecontract.BlobRaw, digestOf(string(p)), p); err != nil {
			t.Fatalf("WriteSyncBlobFrame: %v", err)
		}
	}

	r := bytes.NewReader(buf.Bytes())

	// Drain unread frame 1 so frame 2 parses cleanly.
	f1, err := runtimecontract.NextSyncBlobFrame(r)
	if err != nil {
		t.Fatalf("NextSyncBlobFrame 1: %v", err)
	}
	if err := f1.Drain(); err != nil {
		t.Fatalf("f1.Drain: %v", err)
	}
	// Draining an already-drained frame is a no-op.
	if err := f1.Drain(); err != nil {
		t.Fatalf("f1.Drain second call: %v", err)
	}

	// Partially read frame 2, then drain the rest so frame 3 parses cleanly.
	f2, err := runtimecontract.NextSyncBlobFrame(r)
	if err != nil {
		t.Fatalf("NextSyncBlobFrame 2: %v", err)
	}
	if f2.Digest != digestOf(string(p2)) {
		t.Fatalf("frame 2 digest = %q, want %q", f2.Digest, digestOf(string(p2)))
	}
	var prefix [6]byte
	if _, err := io.ReadFull(f2.Body, prefix[:]); err != nil {
		t.Fatalf("partial read frame 2: %v", err)
	}
	if err := f2.Drain(); err != nil {
		t.Fatalf("f2.Drain: %v", err)
	}

	f3, err := runtimecontract.NextSyncBlobFrame(r)
	if err != nil {
		t.Fatalf("NextSyncBlobFrame 3: %v", err)
	}
	body3, err := io.ReadAll(f3.Body)
	if err != nil || string(body3) != string(p3) {
		t.Fatalf("frame 3 body = %q, %v; want %q", body3, err, p3)
	}

	// Nil frame and nil Body are safe no-ops.
	var nilFrame *runtimecontract.SyncBlobFrame
	if err := nilFrame.Drain(); err != nil {
		t.Fatalf("nilFrame.Drain: %v", err)
	}
	if err := (&runtimecontract.SyncBlobFrame{}).Drain(); err != nil {
		t.Fatalf("emptyFrame.Drain: %v", err)
	}

	// Truncated frame body returns io.ErrUnexpectedEOF on Drain.
	var trunc bytes.Buffer
	if err := runtimecontract.WriteSyncBlobFrame(&trunc, runtimecontract.BlobRaw, digestOf("123456"), []byte("123456")); err != nil {
		t.Fatalf("WriteSyncBlobFrame trunc: %v", err)
	}
	ft, err := runtimecontract.NextSyncBlobFrame(bytes.NewReader(trunc.Bytes()[:trunc.Len()-2]))
	if err != nil {
		t.Fatalf("NextSyncBlobFrame trunc: %v", err)
	}
	if err := ft.Drain(); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("truncated Drain err = %v, want io.ErrUnexpectedEOF", err)
	}
}

func TestSyncFramingRejections(t *testing.T) {
	// Wrong magic.
	if _, err := runtimecontract.ReadSyncHeader(bytes.NewReader([]byte("NOPE\x00\x00\x00\x02{}"))); err == nil {
		t.Error("ReadSyncHeader accepted wrong magic")
	}

	// Oversized header length prefix rejected without allocating.
	var oversizedHdr [8]byte
	copy(oversizedHdr[0:4], runtimecontract.SyncMagic)
	binary.BigEndian.PutUint32(oversizedHdr[4:8], runtimecontract.MaxSyncHeaderBytes+1)
	if _, err := runtimecontract.ReadSyncHeader(bytes.NewReader(oversizedHdr[:])); err == nil {
		t.Error("ReadSyncHeader accepted length > MaxSyncHeaderBytes")
	}

	// Zero-length header rejected.
	var zeroHdr [8]byte
	copy(zeroHdr[0:4], runtimecontract.SyncMagic)
	if _, err := runtimecontract.ReadSyncHeader(bytes.NewReader(zeroHdr[:])); err == nil {
		t.Error("ReadSyncHeader accepted length == 0")
	}

	// Mismatched TreeDigest rejected.
	var mismatch bytes.Buffer
	tree := runtimecontract.TreeManifest{Files: map[string]runtimecontract.FileEntry{"a": fileEntry("a", 0o644)}}
	if err := runtimecontract.WriteSyncHeader(&mismatch, runtimecontract.SyncHeader{
		Tree:       tree,
		TreeDigest: digestOf("wrong"),
	}); err != nil {
		t.Fatalf("WriteSyncHeader: %v", err)
	}
	if _, err := runtimecontract.ReadSyncHeader(&mismatch); err == nil {
		t.Error("ReadSyncHeader accepted mismatched TreeDigest")
	}

	// Oversized blob frame rejected.
	var bigFrame [41]byte
	bigFrame[0] = byte(runtimecontract.BlobRaw)
	binary.BigEndian.PutUint64(bigFrame[33:41], runtimecontract.MaxSyncBlobFrameBytes+1)
	if _, err := runtimecontract.NextSyncBlobFrame(bytes.NewReader(bigFrame[:])); err == nil {
		t.Error("NextSyncBlobFrame accepted length > MaxSyncBlobFrameBytes")
	}

	// Invalid encoding rejected on both write and read.
	var sink bytes.Buffer
	if err := runtimecontract.WriteSyncBlobFrame(&sink, runtimecontract.BlobEncoding(9), digestOf("a"), []byte("a")); err == nil {
		t.Error("WriteSyncBlobFrame accepted invalid encoding")
	}
	var badEnc [41]byte
	badEnc[0] = 9
	if _, err := runtimecontract.NextSyncBlobFrame(bytes.NewReader(badEnc[:])); err == nil {
		t.Error("NextSyncBlobFrame accepted invalid encoding")
	}

	// Truncated blob frame header rejected with error (not io.EOF).
	if _, err := runtimecontract.NextSyncBlobFrame(bytes.NewReader(make([]byte, 10))); err == nil || errors.Is(err, io.EOF) {
		t.Errorf("truncated blob header err = %v, want non-EOF error", err)
	}

	// Truncated blob frame payload returns io.ErrUnexpectedEOF when reading Body.
	var trunc bytes.Buffer
	if err := runtimecontract.WriteSyncBlobFrame(&trunc, runtimecontract.BlobRaw, digestOf("123456"), []byte("123456")); err != nil {
		t.Fatalf("WriteSyncBlobFrame: %v", err)
	}
	short := trunc.Bytes()[:trunc.Len()-2]
	frame, err := runtimecontract.NextSyncBlobFrame(bytes.NewReader(short))
	if err != nil {
		t.Fatalf("NextSyncBlobFrame on truncated payload header: %v", err)
	}
	if _, err := io.ReadAll(frame.Body); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("ReadAll(truncated Body) err = %v, want io.ErrUnexpectedEOF", err)
	}
}

func TestCheckpointRecordLocation(t *testing.T) {
	valid := runtimecontract.CheckpointRecord{Registry: "https://registry.example", Repository: "upload/app", Tag: "session-uid", Token: "t"}
	if got, want := valid.Location().String(), "https://registry.example/v2/upload/app"; got != want {
		t.Fatalf("Location() = %s, want %s", got, want)
	}
	for name, change := range map[string]func(*runtimecontract.CheckpointRecord){
		"registry without host": func(r *runtimecontract.CheckpointRecord) { r.Registry = "https://" },
		"registry scheme":       func(r *runtimecontract.CheckpointRecord) { r.Registry = "ftp://registry.example" },
		"repository":            func(r *runtimecontract.CheckpointRecord) { r.Repository = "" },
		"tag":                   func(r *runtimecontract.CheckpointRecord) { r.Tag = "" },
		"token":                 func(r *runtimecontract.CheckpointRecord) { r.Token = "" },
	} {
		record := valid
		change(&record)
		if record.Location() != nil {
			t.Errorf("%s: Location() = %s, want nil", name, record.Location())
		}
	}
}

func TestManifestUTF8DepthAndReadDirOverflow(t *testing.T) {
	// Invalid UTF-8 rejected in path and symlink target.
	badPath := runtimecontract.TreeManifest{
		Files: map[string]runtimecontract.FileEntry{"bad\xff": fileEntry("x", 0o644)},
	}
	if err := badPath.Validate(); err == nil {
		t.Error("Validate accepted invalid UTF-8 path")
	}
	badTarget := runtimecontract.TreeManifest{
		Files: map[string]runtimecontract.FileEntry{
			"link": {Kind: runtimecontract.KindSymlink, Mode: 0o777, Target: "bad\xff"},
		},
	}
	if err := badTarget.Validate(); err == nil {
		t.Error("Validate accepted invalid UTF-8 symlink target")
	}

	// Excessive path depth rejected.
	deep := strings.Repeat("a/", 64) + "file.txt"
	deepTree := runtimecontract.TreeManifest{
		Files: map[string]runtimecontract.FileEntry{deep: fileEntry("x", 0o644)},
	}
	if err := deepTree.Validate(); err == nil {
		t.Error("Validate accepted path exceeding max depth")
	}

	// ReadDir(1) followed by ReadDir(int(^uint(0)>>1)) does not overflow or panic.
	tree := runtimecontract.TreeManifest{
		Files: map[string]runtimecontract.FileEntry{
			"a.txt": fileEntry("a", 0o644),
			"b.txt": fileEntry("b", 0o644),
		},
	}
	fsys := tree.UserFS(func(string) (io.ReadCloser, error) { return nil, fs.ErrNotExist })
	f, err := fsys.Open(".")
	if err != nil {
		t.Fatalf("Open(.): %v", err)
	}
	defer f.Close()
	rdf := f.(fs.ReadDirFile)
	first, err := rdf.ReadDir(1)
	if err != nil || len(first) != 1 {
		t.Fatalf("ReadDir(1) = (%d, %v), want 1", len(first), err)
	}
	rest, err := rdf.ReadDir(int(^uint(0) >> 1))
	if err != nil || len(rest) != 1 {
		t.Fatalf("ReadDir(MaxInt) = (%d, %v), want 1", len(rest), err)
	}
}
