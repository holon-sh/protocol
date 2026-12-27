package overlay_test

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"slices"
	"testing"
	"testing/fstest"

	"github.com/holon-sh/protocol/hookartifact"
	"github.com/holon-sh/protocol/overlay"
	"github.com/holon-sh/protocol/recipe"
)

type tarItem struct {
	name     string
	typeflag byte
	mode     int64
	body     string
	linkname string
}

func makeTar(t *testing.T, items ...tarItem) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, it := range items {
		tf := it.typeflag
		if tf == 0 {
			tf = tar.TypeReg
		}
		mode := it.mode
		if mode == 0 {
			if tf == tar.TypeDir {
				mode = 0o755
			} else {
				mode = 0o644
			}
		}
		hdr := &tar.Header{
			Name:     it.name,
			Typeflag: tf,
			Mode:     mode,
			Size:     int64(len(it.body)),
			Linkname: it.linkname,
		}
		if tf != tar.TypeReg {
			hdr.Size = 0
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if tf == tar.TypeReg && len(it.body) > 0 {
			if _, err := io.WriteString(tw, it.body); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func memStore(blobs map[string][]byte) func(io.Reader) (string, int64, error) {
	return func(r io.Reader) (string, int64, error) {
		data, err := io.ReadAll(r)
		if err != nil {
			return "", 0, err
		}
		sum := sha256.Sum256(data)
		dig := "sha256:" + hex.EncodeToString(sum[:])
		blobs[dig] = data
		return dig, int64(len(data)), nil
	}
}

func TestUnpackTarRejectsUnsafeAndInvalidEntries(t *testing.T) {
	cases := []struct {
		name           string
		allowWhiteouts bool
		items          []tarItem
	}{
		{"absolute path", true, []tarItem{{name: "/etc/passwd", body: "x"}}},
		{"parent traversal", true, []tarItem{{name: "../escape", body: "x"}}},
		{"opaque whiteout in full", false, []tarItem{{name: ".wh..wh..opq"}}},
		{"opaque whiteout in delta", true, []tarItem{{name: "dir/.wh..wh..opq"}}},
		{"metadata whiteout in delta", true, []tarItem{{name: ".wh..wh.plnk"}}},
		{"whiteout in full overlay", false, []tarItem{{name: ".wh.node_modules"}}},
		{"nested whiteout in full overlay", false, []tarItem{{name: "a/.wh.b"}}},
		{"whiteout in non-final segment", true, []tarItem{{name: ".wh.dir/file", body: "x"}}},
		{"non-empty whiteout", true, []tarItem{{name: ".wh.old", body: "oops"}}},
		{"directory whiteout", true, []tarItem{{name: ".wh.old", typeflag: tar.TypeDir}}},
		{"duplicate regular file", false, []tarItem{{name: "a.txt", body: "1"}, {name: "a.txt", body: "2"}}},
		{"file as ancestor of file", false, []tarItem{{name: "a", body: "1"}, {name: "a/b", body: "2"}}},
		{"symlink as ancestor of file", false, []tarItem{{name: "a", typeflag: tar.TypeSymlink, linkname: "x"}, {name: "a/b", body: "2"}}},
		{"hardlink unsupported", false, []tarItem{{name: "a", body: "1"}, {name: "b", typeflag: tar.TypeLink, linkname: "a"}}},
		{"empty symlink target", false, []tarItem{{name: "a", typeflag: tar.TypeSymlink, linkname: ""}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			data := makeTar(t, tc.items...)
			if _, err := overlay.UnpackTar(bytes.NewReader(data), tc.allowWhiteouts, nil); err == nil {
				t.Fatalf("UnpackTar accepted invalid archive %q", tc.name)
			}
		})
	}
}

func TestUnpackAndMergeSemantics(t *testing.T) {
	blobs := map[string][]byte{}
	baseTar := makeTar(t,
		tarItem{name: "./", typeflag: tar.TypeDir, mode: 0o755},
		tarItem{name: "dir", typeflag: tar.TypeDir, mode: 0o555},
		tarItem{name: "dir/keep.txt", mode: 0o111, body: "exec-only"},
		tarItem{name: "dir/drop.txt", body: "gone"},
		tarItem{name: "sub/a.txt", body: "old"},
		tarItem{name: "replace-me/child.txt", body: "nested"},
		tarItem{name: "file-to-dir", body: "was-file"},
	)
	baseDelta, err := overlay.UnpackTar(bytes.NewReader(baseTar), false, memStore(blobs))
	if err != nil {
		t.Fatalf("unpack base: %v", err)
	}
	// Directory mode 0o555 normalized to |0o700 -> 0o755; file 0o111 preserved verbatim.
	if e, _ := baseDelta.Tree.Entry("dir"); e.Perm != 0o755 {
		t.Fatalf("dir perm = %o, want 755", e.Perm)
	}
	if e, _ := baseDelta.Tree.Entry("dir/keep.txt"); e.Perm != 0o111 {
		t.Fatalf("keep.txt perm = %o, want 111", e.Perm)
	}

	deltaTar := makeTar(t,
		tarItem{name: "dir/.wh.drop.txt"},
		tarItem{name: "sub/.wh.a.txt"},
		tarItem{name: "replace-me", body: "now-file"},
		tarItem{name: "file-to-dir/nested.txt", body: "inside"},
		tarItem{name: "generated/holon-ui/client.ts", body: "export {};"},
	)
	delta, err := overlay.UnpackTar(bytes.NewReader(deltaTar), true, memStore(blobs))
	if err != nil {
		t.Fatalf("unpack delta: %v", err)
	}
	merged, err := overlay.Merge(baseDelta.Tree, delta)
	if err != nil {
		t.Fatalf("merge: %v", err)
	}
	// sub/ was implied in base and lost its only child -> pruned cleanly.
	if _, ok := merged.Entry("sub"); ok {
		t.Fatalf("empty implied dir 'sub' was not pruned")
	}
	// dir/ was explicit in base and still has keep.txt -> preserved.
	if e, ok := merged.Entry("dir"); !ok || e.Implied {
		t.Fatalf("explicit dir lost: %+v %v", e, ok)
	}
	// replace-me replaced directory and its descendant.
	if _, ok := merged.Entry("replace-me/child.txt"); ok {
		t.Fatalf("replaced dir descendant remained")
	}
	if e, ok := merged.Entry("replace-me"); !ok || e.Kind != overlay.KindRegular {
		t.Fatalf("replace-me = %+v %v", e, ok)
	}
	// file-to-dir became directory with child.
	if e, ok := merged.Entry("file-to-dir"); !ok || e.Kind != overlay.KindDir {
		t.Fatalf("file-to-dir = %+v %v", e, ok)
	}

	// ProjectOnly strips generated/holon-ui AND its empty implied parent generated/.
	proj := merged.ProjectOnly(recipe.Generated)
	if _, ok := proj.Entry("generated"); ok {
		t.Fatalf("ProjectOnly leaked empty implied generated/ dir")
	}
	if _, ok := proj.Entry("generated/holon-ui/client.ts"); ok {
		t.Fatalf("ProjectOnly kept generated file")
	}
	gen := merged.GeneratedOnly(recipe.Generated)
	if _, ok := gen.Entry("generated/holon-ui/client.ts"); !ok {
		t.Fatalf("GeneratedOnly missing client.ts")
	}
	if _, ok := gen.Entry("dir/keep.txt"); ok {
		t.Fatalf("GeneratedOnly included project file")
	}
}

func TestDiffWithinIgnoresImpliedPrefixAncestors(t *testing.T) {
	blobs := map[string][]byte{}
	a, err := overlay.UnpackTar(bytes.NewReader(makeTar(t, tarItem{name: "server.ts", body: "x"})), false, memStore(blobs))
	if err != nil {
		t.Fatal(err)
	}
	b, err := overlay.UnpackTar(bytes.NewReader(makeTar(t,
		tarItem{name: "server.ts", body: "x"},
		tarItem{name: "generated/holon-ui/index.ts", body: "export {};"},
	)), false, memStore(blobs))
	if err != nil {
		t.Fatal(err)
	}
	cs := a.Tree.Diff(b.Tree)
	if !cs.Within([]string{"ui", "generated/holon-ui"}) {
		t.Fatalf("Within returned false for implied ancestor of generated/holon-ui: %+v", cs.Paths())
	}
	c, err := overlay.UnpackTar(bytes.NewReader(makeTar(t,
		tarItem{name: "server.ts", body: "changed"},
		tarItem{name: "generated/holon-ui/index.ts", body: "export {};"},
	)), false, memStore(blobs))
	if err != nil {
		t.Fatal(err)
	}
	if a.Tree.Diff(c.Tree).Within([]string{"ui", "generated/holon-ui"}) {
		t.Fatalf("Within returned true when server.ts changed")
	}
}

func TestInstallKeyFollowsMultiHopAndBrokenSymlinks(t *testing.T) {
	keyOf := func(items ...tarItem) string {
		blobs := map[string][]byte{}
		d, err := overlay.UnpackTar(bytes.NewReader(makeTar(t, items...)), false, memStore(blobs))
		if err != nil {
			t.Fatal(err)
		}
		k, err := overlay.InstallKey(d.Tree, [][]string{{"pnpm", "install"}}, []string{"package.json"})
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	// Multi-hop symlink: package.json -> link1 -> real.json. Changing real.json MUST change the key!
	k1 := keyOf(
		tarItem{name: "package.json", typeflag: tar.TypeSymlink, linkname: "link1"},
		tarItem{name: "link1", typeflag: tar.TypeSymlink, linkname: "real.json"},
		tarItem{name: "real.json", body: `{"name":"a"}`},
	)
	k2 := keyOf(
		tarItem{name: "package.json", typeflag: tar.TypeSymlink, linkname: "link1"},
		tarItem{name: "link1", typeflag: tar.TypeSymlink, linkname: "real.json"},
		tarItem{name: "real.json", body: `{"name":"b"}`},
	)
	if k1 == k2 {
		t.Fatalf("multi-hop symlink content change did not change install key")
	}
	// Broken symlink vs missing vs external symlink MUST all produce distinct keys!
	kBroken := keyOf(tarItem{name: "package.json", typeflag: tar.TypeSymlink, linkname: "nope.json"})
	kMissing := keyOf(tarItem{name: "other.txt", body: "x"})
	kExternal := keyOf(tarItem{name: "package.json", typeflag: tar.TypeSymlink, linkname: "/etc/hosts"})
	kLoop := keyOf(
		tarItem{name: "package.json", typeflag: tar.TypeSymlink, linkname: "b"},
		tarItem{name: "b", typeflag: tar.TypeSymlink, linkname: "package.json"},
	)
	seen := map[string]string{}
	for name, k := range map[string]string{
		"k1": k1, "k2": k2, "broken": kBroken, "missing": kMissing, "external": kExternal, "loop": kLoop,
	} {
		if prev, dup := seen[k]; dup {
			t.Fatalf("install key collision between %s and %s (%s)", prev, name, k)
		}
		seen[k] = name
	}
}

func TestStreamMergeTarMatchesInMemoryMerge(t *testing.T) {
	baseBytes := makeTar(t,
		tarItem{name: "a.txt", body: "base-a"},
		tarItem{name: "dir", typeflag: tar.TypeDir},
		tarItem{name: "dir/keep.txt", body: "keep"},
		tarItem{name: "dir/remove.txt", body: "remove"},
		tarItem{name: "replaced", typeflag: tar.TypeDir},
		tarItem{name: "replaced/inner.txt", body: "gone"},
	)
	deltaBytes := makeTar(t,
		tarItem{name: "a.txt", body: "new-a"},
		tarItem{name: "dir/.wh.remove.txt"},
		tarItem{name: "replaced", body: "now-file"},
		tarItem{name: "z.txt", body: "added"},
	)
	var merged bytes.Buffer
	openOf := func(b []byte) func() (*tar.Reader, io.Closer, error) {
		return func() (*tar.Reader, io.Closer, error) {
			return tar.NewReader(bytes.NewReader(b)), io.NopCloser(nil), nil
		}
	}
	if err := overlay.StreamMergeTar(&merged, openOf(baseBytes), openOf(deltaBytes), 0); err != nil {
		t.Fatalf("StreamMergeTar: %v", err)
	}
	streamed, err := overlay.UnpackTar(bytes.NewReader(merged.Bytes()), false, nil)
	if err != nil {
		t.Fatalf("unpack streamed: %v", err)
	}
	baseTree, _ := overlay.UnpackTar(bytes.NewReader(baseBytes), false, nil)
	deltaTree, _ := overlay.UnpackTar(bytes.NewReader(deltaBytes), true, nil)
	memMerged, err := overlay.Merge(baseTree.Tree, deltaTree)
	if err != nil {
		t.Fatal(err)
	}
	if !streamed.Tree.Equal(memMerged) {
		t.Fatalf("streamed tree != in-memory merged tree:\nstreamed=%v\nmem=%v", streamed.Tree.Paths(), memMerged.Paths())
	}
}

func TestSnapshotWorksWithRecipeAndHookDiscover(t *testing.T) {
	blobs := map[string][]byte{}
	raw := makeTar(t,
		tarItem{name: "go.mod", body: "module example.com/app\n"},
		tarItem{name: "server.go", body: "package main\n"},
		tarItem{name: "hooks/pre-deploy.py", mode: 0o644, body: "def run(): pass\n"},
		tarItem{name: "hooks/post-deploy", mode: 0o755, body: "#!/bin/sh\necho ok\n"},
	)
	d, err := overlay.UnpackTar(bytes.NewReader(raw), false, memStore(blobs))
	if err != nil {
		t.Fatal(err)
	}
	snap := overlay.Snapshot{
		Tree: d.Tree,
		OpenBlob: func(dig string) (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(blobs[dig])), nil
		},
	}
	r, err := recipe.Read(snap, recipe.Deployment)
	if err != nil {
		t.Fatalf("recipe.Read(snap): %v", err)
	}
	if len(r.Compile) == 0 || !slices.Equal(r.Start, []string{".holon/server"}) {
		t.Fatalf("unexpected recipe: %+v", r)
	}
	hooks, err := hookartifact.Discover(snap)
	if err != nil || len(hooks) != 2 {
		t.Fatalf("hookartifact.Discover(snap) = %v, %v", hooks, err)
	}
	// Verify symlink hook is rejected via fs.DirEntry.Info().
	symRaw := makeTar(t,
		tarItem{name: "hooks/pre-deploy.py", typeflag: tar.TypeSymlink, linkname: "../server.go"},
		tarItem{name: "server.go", body: "x"},
	)
	sd, err := overlay.UnpackTar(bytes.NewReader(symRaw), false, memStore(blobs))
	if err != nil {
		t.Fatal(err)
	}
	symSnap := overlay.Snapshot{Tree: sd.Tree, OpenBlob: snap.OpenBlob}
	if _, err := hookartifact.Discover(symSnap); err == nil {
		t.Fatalf("hookartifact.Discover accepted symlink hook in Snapshot")
	}
	if _, err := fs.Stat(snap, "missing"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("expected fs.ErrNotExist for missing file, got %v", err)
	}
}

func TestSnapshotPassesFSTestWithSymlinksAndDigestFraming(t *testing.T) {
	blobs := map[string][]byte{}
	raw := makeTar(t,
		tarItem{name: "real_dir/file.txt", body: "hello"},
		tarItem{name: "dirlink", typeflag: tar.TypeSymlink, linkname: "real_dir"},
		tarItem{name: "real_dir/filelink", typeflag: tar.TypeSymlink, linkname: "file.txt"},
		tarItem{name: "sub/rootlink", typeflag: tar.TypeSymlink, linkname: ".."},
	)
	d, err := overlay.UnpackTar(bytes.NewReader(raw), false, memStore(blobs))
	if err != nil {
		t.Fatal(err)
	}
	snap := overlay.Snapshot{
		Tree: d.Tree,
		OpenBlob: func(dig string) (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(blobs[dig])), nil
		},
	}
	if err := fstest.TestFS(snap, "real_dir/file.txt", "real_dir/filelink", "dirlink"); err != nil {
		t.Fatalf("fstest.TestFS: %v", err)
	}
	if data, err := fs.ReadFile(snap, "dirlink/file.txt"); err != nil || string(data) != "hello" {
		t.Fatalf("ReadFile(dirlink/file.txt) = %q, %v", data, err)
	}
	if entries, err := fs.ReadDir(snap, "dirlink"); err != nil || len(entries) != 2 {
		t.Fatalf("ReadDir(dirlink) = %v, %v", entries, err)
	}
	if res := d.Tree.ResolvePath("sub/rootlink"); res.Kind != overlay.ResolvedDir || res.Path != "." {
		t.Fatalf("sub/rootlink = %+v, want ResolvedDir at '.'", res)
	}
	// Verify Tree.Digest length-prefixes symlink targets so newlines cannot collide with separate entries.
	t1 := overlay.NewTree(map[string]overlay.Entry{
		"a": {Kind: overlay.KindSymlink, Perm: 0o777, Target: "x\n1:b:1:755:0:0::0:"},
	})
	t2 := overlay.NewTree(map[string]overlay.Entry{
		"a": {Kind: overlay.KindSymlink, Perm: 0o777, Target: "x"},
		"b": {Kind: overlay.KindDir, Perm: 0o755},
	})
	if t1.Digest() == t2.Digest() {
		t.Fatalf("Tree.Digest collided on newline in symlink target: %s", t1.Digest())
	}
}
