package runtimecontract

const (
	BuildPath    = "/.holon/build"
	BaseImageEnv = "HOLON_BASE_IMAGE"
)

// Build names the overlay a pod prepares as a deployment runs it, and what to do with the result: freeze it into an
// image, run a command in it, or both.
type Build struct {
	Source string   `json:"source"`
	Page   bool     `json:"page,omitempty"`
	Freeze *Freeze  `json:"freeze,omitempty"`
	Run    []string `json:"run,omitempty"`
}

type Freeze struct {
	Labels map[string]string `json:"labels,omitempty"`
}

type BuildReply struct {
	ReloadReply
	Image string `json:"image,omitempty"`
	Ran   *Ran   `json:"ran,omitempty"`
}

type Ran struct {
	ExitCode int    `json:"exitCode"`
	Stdout   string `json:"stdout,omitempty"`
	Stderr   string `json:"stderr,omitempty"`
}
