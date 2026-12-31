package protocol

const (
	ToolImportRegistryPackage = "import_registry_package"
	ToolGetImport             = "get_import"
)

type RegistrySource struct {
	RegistryRef

	Package *PackageSelection `json:"package,omitempty"`
}

type PackageSelection struct {
	RegistryType string `enum:"oci,npm,pypi"         json:"registryType" jsonschema:"MCP package registry type." required:"true"`
	Identifier   string `json:"identifier,omitempty"`
}

type ImportRegistryPackageRequest struct {
	App      string         `json:"app"`
	Registry RegistrySource `json:"registry"`
}

type GetImportRequest struct {
	ID string `json:"id"`
}

type Import struct {
	ID      string       `json:"id"`
	Phase   string       `json:"phase"`
	Message string       `json:"message,omitempty"`
	Build   *AppBuildRef `json:"build,omitempty"`
}
