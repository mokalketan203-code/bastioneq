// cmd/securemesh-cli: SecureMesh Operator Command Line Tool.
//
// The CLI enables operations engineers and security administrators to inspect
// workload inventories, evaluate zero-trust communication policies, check control
// plane health, and run simulations directly from the terminal.
//
// Usage:
//
//	securemesh-cli [global flags] <command> [subcommand] [command flags]
//
// Examples:
//
//	securemesh-cli health
//	securemesh-cli workloads list
//	securemesh-cli workloads get <workload-id>
//	securemesh-cli policies list
//	securemesh-cli policies simulate <policy-id> --source <spiffe-id> --dest <spiffe-id>
package main

import (
	"context"
	"os"
	"strings"

	"github.com/securemesh/securemesh/internal/cli"
)

func main() {
	cfg := cli.DefaultConfig()

	// Parse leading global flags if present
	args := os.Args[1:]
	var filteredArgs []string

	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--url" || arg == "-u":
			if i+1 < len(args) {
				cfg.BaseURL = strings.TrimRight(args[i+1], "/")
				i++
			}
		case strings.HasPrefix(arg, "--url="):
			cfg.BaseURL = strings.TrimRight(strings.TrimPrefix(arg, "--url="), "/")
		case arg == "--token" || arg == "-t":
			if i+1 < len(args) {
				cfg.Token = args[i+1]
				i++
			}
		case strings.HasPrefix(arg, "--token="):
			cfg.Token = strings.TrimPrefix(arg, "--token=")
		case arg == "--org":
			if i+1 < len(args) {
				cfg.OrgID = args[i+1]
				i++
			}
		case strings.HasPrefix(arg, "--org="):
			cfg.OrgID = strings.TrimPrefix(arg, "--org=")
		case arg == "--format" || arg == "-f":
			if i+1 < len(args) {
				cfg.OutputFormat = args[i+1]
				i++
			}
		case strings.HasPrefix(arg, "--format="):
			cfg.OutputFormat = strings.TrimPrefix(arg, "--format=")
		default:
			filteredArgs = append(filteredArgs, arg)
		}
	}

	client := cli.NewClient(cfg)
	runner := cli.NewRunner(os.Stdout, os.Stderr, client)

	code := runner.Run(context.Background(), filteredArgs)
	os.Exit(code)
}
