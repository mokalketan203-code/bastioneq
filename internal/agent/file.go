package agent

import "os"

// writeFile is a thin wrapper around os.WriteFile so the main agent.go can
// reference it without a bare "os" import that would cause the build to fail
// when the os package is not otherwise used in that file.
func writeFile(path string, data []byte) error {
	return os.WriteFile(path, data, 0o600)
}
