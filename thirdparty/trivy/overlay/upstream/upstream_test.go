package upstream

import (
	"testing"

	"github.com/aquasecurity/trivy/pkg/db"
	"github.com/aquasecurity/trivy/pkg/iac/detection"
	"github.com/aquasecurity/trivy/pkg/iac/rego"
	"github.com/aquasecurity/trivy/pkg/javadb"
	"github.com/aquasecurity/trivy/pkg/policy"
	"github.com/aquasecurity/trivy/pkg/report"
	"github.com/aquasecurity/trivy/pkg/result"

	ourdb "trivy-cdxgen/overlay/packages/github.com/aquasecurity/trivy/pkg/db"
	ourdetection "trivy-cdxgen/overlay/packages/github.com/aquasecurity/trivy/pkg/iac/detection"
	ourrego "trivy-cdxgen/overlay/packages/github.com/aquasecurity/trivy/pkg/iac/rego"
	ourjavadb "trivy-cdxgen/overlay/packages/github.com/aquasecurity/trivy/pkg/javadb"
	ourpolicy "trivy-cdxgen/overlay/packages/github.com/aquasecurity/trivy/pkg/policy"
	ourreport "trivy-cdxgen/overlay/packages/github.com/aquasecurity/trivy/pkg/report"
	ourresult "trivy-cdxgen/overlay/packages/github.com/aquasecurity/trivy/pkg/result"
)

func TestReplacementValuesMatchUpstream(t *testing.T) {
	for _, c := range []struct {
		name           string
		ours, upstream any
	}{
		{"db.SchemaVersion", ourdb.SchemaVersion, db.SchemaVersion},
		{"db.DefaultGCRRepository", ourdb.DefaultGCRRepository, db.DefaultGCRRepository},
		{"db.DefaultGHCRRepository", ourdb.DefaultGHCRRepository, db.DefaultGHCRRepository},
		{"javadb.SchemaVersion", ourjavadb.SchemaVersion, javadb.SchemaVersion},
		{"javadb.DefaultGCRRepository", ourjavadb.DefaultGCRRepository, javadb.DefaultGCRRepository},
		{"javadb.DefaultGHCRRepository", ourjavadb.DefaultGHCRRepository, javadb.DefaultGHCRRepository},
		{"policy.BundleRepository", ourpolicy.BundleRepository, policy.BundleRepository},
		{"policy.BundleVersion", ourpolicy.BundleVersion, policy.BundleVersion},
		{"rego.DefaultAllowedRegoErrors", ourrego.DefaultAllowedRegoErrors, rego.DefaultAllowedRegoErrors},
		{"report.SchemaVersion", ourreport.SchemaVersion, report.SchemaVersion},
		{"result.DefaultIgnoreFile", ourresult.DefaultIgnoreFile, result.DefaultIgnoreFile},
	} {
		if c.ours != c.upstream {
			t.Errorf("%s is %v in overlay/packages and %v in Trivy", c.name, c.ours, c.upstream)
		}
	}
}

func TestReplacementFileTypesMatchUpstream(t *testing.T) {
	for ours, upstream := range map[ourdetection.FileType]detection.FileType{
		ourdetection.FileTypeAnsible:               detection.FileTypeAnsible,
		ourdetection.FileTypeAzureARM:              detection.FileTypeAzureARM,
		ourdetection.FileTypeCloudFormation:        detection.FileTypeCloudFormation,
		ourdetection.FileTypeDockerfile:            detection.FileTypeDockerfile,
		ourdetection.FileTypeHelm:                  detection.FileTypeHelm,
		ourdetection.FileTypeJSON:                  detection.FileTypeJSON,
		ourdetection.FileTypeKubernetes:            detection.FileTypeKubernetes,
		ourdetection.FileTypeTerraform:             detection.FileTypeTerraform,
		ourdetection.FileTypeTerraformPlanJSON:     detection.FileTypeTerraformPlanJSON,
		ourdetection.FileTypeTerraformPlanSnapshot: detection.FileTypeTerraformPlanSnapshot,
		ourdetection.FileTypeYAML:                  detection.FileTypeYAML,
	} {
		if string(ours) != string(upstream) {
			t.Errorf("file type %q in overlay/packages is %q in Trivy", ours, upstream)
		}
	}
}
