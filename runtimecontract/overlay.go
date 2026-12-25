package runtimecontract

import (
	"net/url"
)

const (
	ReloadPath       = "/.holon/reload"
	SyncPath         = "/.holon/sync"
	OverlayFileEnv   = "HOLON_OVERLAY_FILE"
	OverlayMediaType = "application/vnd.holon.source-overlay.v0.tar+zstd"
	PlanFile         = ".holon/plan.json"
	SyncFile         = ".holon/sync.json"
)

// Sync is the first entry, at SyncFile, of the overlay posted to SyncPath. The overlay's other entries are the files in
// which two sources differ, so a save sends what it changed in place of the whole source. The runtime applies them only
// to the source Base names, and answers 409 Conflict when it holds another, which a reload of the whole source repairs.
type Sync struct {
	// Base names the source the runtime must hold: the digest of the overlay it last reloaded, or the Source of the sync
	// it last applied.
	Base string `json:"base"`
	// Source names the source the overlay makes of Base.
	Source string `json:"source"`
	// Removed lists the files of Base that Source lacks, as slash-separated paths relative to the source directory.
	Removed []string `json:"removed,omitempty"`
}

type Plan struct {
	Install Install    `json:"install"`
	Prepare [][]string `json:"prepare,omitempty"`
	Start   []string   `json:"start"`
	Page    *Page      `json:"page,omitempty"`
}

// Page is the development server of an app's page. A plan with one has the runtime serve the page from it, where a plan
// without one builds the page in Prepare for the app to serve.
type Page struct {
	// Serve starts the server in the source directory. The runtime gives it a loopback HOST and PORT to serve the page on.
	Serve []string `json:"serve"`
	// Mount is the path the platform serves the page at, such as "/chat/".
	Mount string `json:"mount"`
	// Paths are the files and directories that only the page reads, as slash-separated paths relative to the source
	// directory. A sync that changes nothing outside them leaves the app running.
	Paths []string `json:"paths,omitempty"`
}

type Install struct {
	Inputs   string     `json:"inputs"`
	Commands [][]string `json:"commands,omitempty"`
}

type ReloadReply struct {
	Error  string `json:"error,omitempty"`
	Output string `json:"output,omitempty"`
}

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
