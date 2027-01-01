// Package detection replaces the detection of IaC file types, which links the
// Terraform plan parser and a JSON schema validator. Package analyzer derives
// its config analyzer types from these names.
package detection

type FileType string

const (
	FileTypeAnsible               FileType = "ansible"
	FileTypeAzureARM              FileType = "azure-arm"
	FileTypeCloudFormation        FileType = "cloudformation"
	FileTypeDockerfile            FileType = "dockerfile"
	FileTypeHelm                  FileType = "helm"
	FileTypeJSON                  FileType = "json"
	FileTypeKubernetes            FileType = "kubernetes"
	FileTypeTerraform             FileType = "terraform"
	FileTypeTerraformPlanJSON     FileType = "terraformplan-json"
	FileTypeTerraformPlanSnapshot FileType = "terraformplan-snapshot"
	FileTypeYAML                  FileType = "yaml"
)
