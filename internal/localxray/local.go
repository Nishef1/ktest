package localxray

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

const DefaultPort = 10808

type Config struct {
	XrayBinary string
	Variant    string
	AssetDir   string
	Port       int
	Output     io.Writer
}

func (c Config) port() int {
	if c.Port == 0 {
		return DefaultPort
	}
	return c.Port
}

var versionPattern = regexp.MustCompile(`(?m)\bXray\s+(\d+)\.(\d+)\.(\d+)\b`)

func CheckVersion(raw string) error {
	matches := versionPattern.FindStringSubmatch(raw)
	if len(matches) != 4 {
		return errors.New("unable to identify Xray version; use a verified official release")
	}
	var y, mo, day int
	if _, err := fmt.Sscanf(strings.Join(matches[1:], "."), "%d.%d.%d", &y, &mo, &day); err != nil {
		return err
	}
	if y < 26 || (y == 26 && (mo < 6 || (mo == 6 && day < 27))) {
		return fmt.Errorf("Xray %d.%d.%d is too old; need 26.6.27 or newer", y, mo, day)
	}
	return nil
}

func LocalTCPProfile(port int, variant string) ([]byte, error) {
	if port < 1 || port > 65535 {
		return nil, errors.New("invalid local port")
	}
	packets, length, interval := "1-3", "1-8", "1-2"
	switch variant {
	case "A":
	case "B":
		packets, length, interval = "1-5", "8-32", "5-10"
	default:
		return nil, errors.New("local TCP variant must be A or B")
	}
	return []byte(fmt.Sprintf(`{
  "log":{"loglevel":"warning","access":"none"},
  "inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"socks","settings":{"auth":"noauth","udp":false}}],
  "outbounds":[{"protocol":"freedom","settings":{"fragment":{"packets":%q,"length":%q,"interval":%q}}}]
}`, port, packets, length, interval)), nil
}

func RunLocalTCP(ctx context.Context, c Config) error {
	if c.XrayBinary == "" {
		return errors.New("local TCP requires an Xray binary")
	}
	profile, err := LocalTCPProfile(c.port(), c.Variant)
	if err != nil {
		return err
	}
	return runProfile(ctx, c, profile)
}

func runProfile(ctx context.Context, c Config, profile []byte) error {
	checkCtx, cancel := context.WithTimeout(ctx, 15_000_000_000)
	defer cancel()
	ver, err := exec.CommandContext(checkCtx, c.XrayBinary, "version").CombinedOutput()
	if err != nil {
		return fmt.Errorf("query Xray version: %w", err)
	}
	if err := CheckVersion(string(ver)); err != nil {
		return err
	}
	f, err := os.CreateTemp("", "ktest-local-xray-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if err := f.Chmod(0600); err != nil {
		return err
	}
	if _, err := f.Write(profile); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	env := os.Environ()
	if c.AssetDir != "" {
		abs, err := filepath.Abs(c.AssetDir)
		if err != nil {
			return err
		}
		env = append(env, "XRAY_LOCATION_ASSET="+abs)
	}
	test := exec.CommandContext(checkCtx, c.XrayBinary, "run", "-test", "-c", f.Name())
	test.Env = env
	result, err := test.CombinedOutput()
	if err != nil {
		return fmt.Errorf("Xray rejected the profile: %v: %s", err, strings.TrimSpace(string(result)))
	}
	output := c.Output
	if output == nil {
		output = os.Stderr
	}
	fmt.Fprintf(output, "Local-only SOCKS5 TCP fragmentation: 127.0.0.1:%d (generated variant %s; no remote exit)\n", c.port(), c.Variant)
	fmt.Fprintln(output, "Use an application that explicitly supports this proxy. Other traffic, including Windscribe WireGuard, is unchanged.")
	cmd := exec.CommandContext(ctx, c.XrayBinary, "run", "-c", f.Name())
	cmd.Env = env
	cmd.Stdout = output
	cmd.Stderr = output
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return fmt.Errorf("Xray exited: %w", err)
	}
	if ctx.Err() == nil {
		return errors.New("Xray exited unexpectedly")
	}
	return nil
}
