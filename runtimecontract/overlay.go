package runtimecontract

import (
	"net/url"
)

const (
	ReloadPath       = "/.holon/reload"
	OverlayFileEnv   = "HOLON_OVERLAY_FILE"
	OverlayMediaType = "application/vnd.holon.source-overlay.v0.tar+zstd"
	// RegistryTokenHeader carries the registry token of one reload or build: the pod reads the overlay with it and
	// writes what the request makes, and keeps it no longer than the request.
	RegistryTokenHeader = "X-Holon-Registry-Token"
	// PageAnnotation marks the manifest of a save whose page the pod builds.
	PageAnnotation = "sh.holon.source.page"
	// MountAnnotation holds the Mount of the save that a manifest records.
	MountAnnotation = "sh.holon.source.mount"
)

// WhiteoutPrefix begins the name of an entry that removes a file from the overlay below it, as in an [image layer]:
// the entry docs/.wh.old.md of an overlay that lies over a Base removes docs/old.md, and all below it.
//
// [image layer]: https://github.com/opencontainers/image-spec/blob/v1.1.1/layer.md#whiteouts
const WhiteoutPrefix = ".wh."

// Reload names the overlay a pod runs, the digest of a blob in the app's repository, and the optional steps of the
// app's recipe that this save asks for.
type Reload struct {
	Source string `json:"source"`
	// Base is the digest of an overlay that Source lies over. Source then holds only what differs from Base: the
	// files that are new or changed, and a whiteout for each one that is gone. A save of a large source sends that
	// much instead of all of it, and a pod that keeps Base need not fetch it again.
	Base string `json:"base,omitempty"`
	Page bool   `json:"page,omitempty"`
	Hook bool   `json:"hook,omitempty"`
	// Mount is the path at which browsers load the app's page, such as "/chat/". With Page, it asks a pod whose
	// recipe can serve the page to serve it there from the project's development server, and not to build it.
	Mount string `json:"mount,omitempty"`
}

// MaxReloadOverlay is how large the Overlay of a ReloadRequest may be. An API holds it in memory for as long as the
// reload takes, and at 20 Mbit/s it is sent in about 0.1 s. A larger overlay goes to the app's repository first.
const MaxReloadOverlay = 256 << 10

// ReloadRequest is the body of a reload. Overlay holds the bytes that Source names, packed as they are in the app's
// repository: the pod runs them, and pushes them there before it records the save. Without them the pod fetches Source
// from there. Base is there in either case.
type ReloadRequest struct {
	Reload

	Overlay []byte `json:"overlay,omitempty"`
}

type ReloadReply struct {
	Error  string `json:"error,omitempty"`
	Output string `json:"output,omitempty"`
}

// OverlayRecord says where the platform keeps the app's overlays, and under which tag the pod records the one it
// runs. Its token reads; only a request's token writes.
type OverlayRecord struct {
	Registry   string `json:"registry"`
	Repository string `json:"repository"`
	Tag        string `json:"tag"`
	Token      string `json:"token"`
}

func (r OverlayRecord) Location() *url.URL {
	base, err := url.Parse(r.Registry)
	if err != nil || base.Host == "" || base.Scheme != "http" && base.Scheme != "https" || r.Repository == "" || r.Tag == "" ||
		r.Token == "" {
		return nil
	}
	return base.JoinPath("v2", r.Repository)
}
