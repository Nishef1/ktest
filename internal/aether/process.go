package aether

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/Nishef1/ktest/internal/coreprocess"
)

// Run is the original Aether launcher, with explicit client-owned paths and
// context. Registration output must use RunEnrollment, not a UI/log writer.
func Run(ctx context.Context, binary string, args []string, output io.Writer) error {
	return RunWithMTU(ctx, binary, args, "", output)
}

func RunWithMTU(ctx context.Context, binary string, args []string, mtu string, output io.Writer) error {
	cmd := coreprocess.Command(ctx, binary, args...)
	cmd.Env = managedEnvironment(args)
	if mtu != "" {
		cmd.Env = append(cmd.Env, "AETHER_MASQUE_MTU="+mtu)
	}
	cmd.Stdout, cmd.Stderr = output, output
	return coreprocess.Run(cmd)
}

func RunEnrollment(ctx context.Context, binary string, args []string) error {
	cmd := coreprocess.Command(ctx, binary, args...)
	cmd.Env = managedEnvironment(args)
	// Native registration may print account tokens and private keys.
	cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
	return coreprocess.Run(cmd)
}

func InspectProfiles(ctx context.Context, binary string, profiles []Profile) ([]Profile, error) {
	help, err := inspectHelp(ctx, binary)
	if err != nil {
		return nil, err
	}
	return SupportedProfiles(profiles, help), nil
}

// InspectOptions reads capabilities from the actual executable, not a release note.
func InspectOptions(ctx context.Context, binary string) (map[string]bool, error) {
	help, err := inspectHelp(ctx, binary)
	if err != nil {
		return nil, err
	}
	return DocumentedOptions(help), nil
}

// InspectProfileHelp returns the CLI capability text for a session-owned cache.
// Callers must scope reuse to the same verified executable and connection.
func InspectProfileHelp(ctx context.Context, binary string) (string, error) {
	return inspectHelp(ctx, binary)
}

func inspectHelp(ctx context.Context, binary string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := coreprocess.Command(ctx, binary, "--help")
	var help bytes.Buffer
	cmd.Stdout = &help
	if err := coreprocess.Run(cmd); err != nil {
		return "", fmt.Errorf("cannot inspect Aether capabilities: %w", err)
	}
	return help.String(), nil
}

// KTest owns its native command line. Shell AETHER_* defaults can otherwise
// override unexpressed Chrome/fragment/peer/upstream settings and invalidate
// the measurement, or redirect registration. Preserve unrelated environment.
func managedEnvironment(args []string) []string {
	var env []string
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(strings.ToUpper(name), "AETHER_") ||
			(strings.EqualFold(name, "RUST_LOG") && (Profile{Args: args}.Has("--log-level") || Profile{Args: args}.Has("--verbose"))) {
			continue
		}
		env = append(env, entry)
	}
	return append(append(env, "AETHER_REPROVISION=0"), torEnvironment(runtime.GOOS, args)...)
}

func torEnvironment(goos string, args []string) []string {
	p := Profile{Args: args}
	if goos != "android" || !(p.Has("--tor-only") || p.Has("--tor") || p.Has("--tor-reverse")) {
		return nil
	}
	return []string{"FS_MISTRUST_DISABLE_PERMISSIONS_CHECKS=true"}
}
