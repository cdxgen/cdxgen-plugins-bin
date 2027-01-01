package flag

// K8sOptions is embedded in Options. The flags of `trivy k8s`, which link the
// Kubernetes API types, are left out: no command of the wrapper has them.
type K8sOptions struct{}

// NewK8sFlagGroup is called by HiddenFlags, which the wrapper never calls.
func NewK8sFlagGroup() FlagGroup {
	panic("trivy-cdxgen: the Kubernetes flags are not linked")
}
