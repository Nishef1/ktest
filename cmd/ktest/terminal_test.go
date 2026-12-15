package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type transientEOFReader struct {
	first  bool
	reader io.Reader
	ended  chan struct{}
}

func (r *transientEOFReader) Read(p []byte) (int, error) {
	if !r.first {
		r.first = true
		if r.ended != nil {
			close(r.ended)
		}
		return 0, io.EOF
	}
	return r.reader.Read(p)
}

func TestConsoleInterruptEOFDoesNotCloseMenuInput(t *testing.T) {
	src := newLineSource()
	finished := make(chan struct{})
	interrupts := make(chan struct{}, 1)
	ended := make(chan struct{})
	go func() { <-ended; time.Sleep(10 * time.Millisecond); interrupts <- struct{}{} }()
	go scanMenuInput(&transientEOFReader{reader: strings.NewReader("9\n"), ended: ended}, src, finished, interrupts, true)
	src.request() // cancelled by the Ctrl+C that follows the transient EOF
	// The menu asks again after Ctrl+C; keep asking until the line arrives.
	deadline := time.After(2 * time.Second)
	for {
		src.request()
		select {
		case line, ok := <-src.lines:
			if !ok || line != "9" {
				t.Fatalf("transient Ctrl+C EOF closed the input: %q %v", line, ok)
			}
			close(finished)
			return
		case <-time.After(20 * time.Millisecond):
		case <-deadline:
			t.Fatal("no line after the interrupt")
		}
	}
}

func TestRedirectedEOFDoesNotRetryOnAnInterrupt(t *testing.T) {
	src := newLineSource()
	interrupts := make(chan struct{}, 1)
	interrupts <- struct{}{}
	go scanMenuInput(&transientEOFReader{reader: strings.NewReader("must not be read\n")}, src, make(chan struct{}), interrupts, false)
	src.request()
	if line, ok := <-src.lines; ok {
		t.Fatalf("redirected EOF unexpectedly retried: %q", line)
	}
}

type countingReader struct {
	mu    sync.Mutex
	reads int
	r     io.Reader
}

func (c *countingReader) Read(p []byte) (int, error) {
	c.mu.Lock()
	c.reads++
	c.mu.Unlock()
	return c.r.Read(p)
}

func (c *countingReader) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.reads
}

// A console read pending while the menu leaves the alternate screen fails on
// the next keypress and closes the program, so stdin is only read on request.
func TestLineSourceCanRequestNextLineImmediately(t *testing.T) {
	const count = 1000
	var input strings.Builder
	for i := 0; i < count; i++ {
		fmt.Fprintf(&input, "line-%d\n", i)
	}
	src := newLineSource()
	finished := make(chan struct{})
	defer close(finished)
	go scanMenuInput(strings.NewReader(input.String()), src, finished, make(chan struct{}), false)

	deadline := time.After(3 * time.Second)
	for i := 0; i < count; i++ {
		src.request()
		select {
		case line, ok := <-src.lines:
			if !ok {
				t.Fatalf("input closed after %d lines", i)
			}
			if want := fmt.Sprintf("line-%d", i); line != want {
				t.Fatalf("line %d = %q, want %q", i, line, want)
			}
		case <-deadline:
			t.Fatalf("line source lost a back-to-back request at line %d", i)
		}
	}
}

func TestStdinIsOnlyReadWhenALineIsRequested(t *testing.T) {
	reader := &countingReader{r: strings.NewReader("1\n2\n3\n")}
	src := newLineSource()
	finished := make(chan struct{})
	defer close(finished)
	go scanMenuInput(reader, src, finished, make(chan struct{}), false)
	time.Sleep(50 * time.Millisecond)
	if reader.count() != 0 {
		t.Fatalf("stdin was read %d times before any request", reader.count())
	}
	src.request()
	src.request() // an outstanding read is not doubled
	if line := <-src.lines; line != "1" {
		t.Fatalf("line = %q", line)
	}
	time.Sleep(50 * time.Millisecond)
	if n := reader.count(); n != 1 {
		t.Fatalf("stdin was read %d times for one request; a read is pending between prompts", n)
	}
	src.request()
	if line := <-src.lines; line != "2" {
		t.Fatalf("line = %q", line)
	}
}

func menuOutput(t *testing.T, input string) string {
	t.Helper()
	t.Setenv("KTEST_SETTINGS_FILE", filepath.Join(t.TempDir(), "settings.json"))
	var out bytes.Buffer
	if code := runInteractive(strings.NewReader(input), &out, t.TempDir()); code != 0 {
		t.Fatal(code)
	}
	return out.String()
}

func TestMenuExits(t *testing.T) {
	for _, in := range []string{"0\n", "q\n", ""} { // "" is stdin closed
		if !strings.Contains(menuOutput(t, in), "Select >") {
			t.Fatalf("no menu for %q", in)
		}
	}
}

func TestSetupCertificateBackReturnsToSetupThenMainMenu(t *testing.T) {
	t.Setenv("KTEST_CA_DIR", t.TempDir())
	out := menuOutput(t, "10\n1\n\n0\n0\n")
	if strings.Count(out, "Certificate health and optional exit components.") != 2 || strings.Count(out, "Free access toolkit") != 2 {
		t.Fatal("certificate Back did not return to Setup before the main menu:", out)
	}
}

func TestSubmenusKeepInvalidInputAndNestedBackInTheirOwnMenu(t *testing.T) {
	t.Setenv("KTEST_CA_DIR", t.TempDir())
	t.Setenv("KTEST_WARP_DIR", t.TempDir())
	for _, tc := range []struct {
		name, input, screen string
		visits              int
	}{
		{"coverage", "8\ninvalid\nback\n0\n", "traffic coverage", 2},
		{"diagnostics", "9\ninvalid\n0\n0\n", "Diagnose (Enter", 2},
		{"setup", "10\ninvalid\n0\n0\n", "Certificate health and optional exit components.", 2},
		{"certificate", "10\n1\ninvalid\n0\n0\n0\n", "Certificate health and optional exit components.", 2},
		{"certificate offer", "1\ninvalid\nback\n0\n", "Type y to set it up now", 2},
		{"exit paths", "10\n2\ninvalid\n0\n0\n0\n", "Certificate health and optional exit components.", 2},
		{"CDN provider", "11\ninvalid\n0\n0\n", "Provider: cloudflare", 2},
		{"CDN hostname back", "11\ncloudflare\n0\n0\n0\n", "Provider: cloudflare", 2},
		{"CDN hostname invalid", "11\ncloudflare\nhttps://invalid\n0\n0\n", "Provider: cloudflare", 2},
		{"Windscribe target", "12\n2\nback\n0\n0\n", "Location or TCP IP", 1},
		{"Windscribe SNI back", "12\n2\nexample\n0\n0\n0\n0\n", "Location or TCP IP", 2},
		{"Windscribe SNI invalid", "12\n2\nexample\nhttps://invalid\n0\n0\n0\n", "Location or TCP IP", 2},
		{"Windscribe modes", "5\ninvalid\n0\n0\n", "Windscribe >", 2},
		{"Aether method back", "3\n2\n0\n0\n0\n", "Aether >", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := menuOutput(t, tc.input)
			if strings.Count(out, "Free access toolkit") != 2 || strings.Count(out, tc.screen) != tc.visits || strings.Contains(out, "Unknown option") {
				t.Fatal("submenu skipped a parent or exited unexpectedly:", out)
			}
		})
	}
}

func TestCtrlCDuringAJobQuitsAfterItsCleanup(t *testing.T) {
	menu := &terminal{ui: plainTerm(&bytes.Buffer{})}
	quit := make(chan struct{})
	lines := make(chan string)
	cleaned := make(chan struct{})
	started := make(chan struct{})
	result := make(chan bool, 1)
	go func() {
		alive, _ := menu.run(func(ctx context.Context) {
			close(started)
			<-ctx.Done()
			close(cleaned) // stands in for restoring the proxy and TUN
		}, lines)
		result <- alive
	}()
	<-started
	menu.handleInterrupt(quit)
	select {
	case alive := <-result:
		if alive {
			t.Fatal("Ctrl+C during a job returned to the menu like Enter")
		}
	case <-time.After(time.Second):
		t.Fatal("job was not cancelled")
	}
	select {
	case <-cleaned:
	default:
		t.Fatal("program would quit before the job cleaned up")
	}
	if _, ok := (&input{lines: lines, quit: quit}).read(); ok {
		t.Fatal("a prompt after Ctrl+C still waited for input")
	}
}

func TestMenuKeysStayStableAfterRetiringMode(t *testing.T) {
	expected := []string{"1", "2", "3", "4", "5", "6", "8", "9", "10", "11", "12"}
	var keys []string
	for _, section := range menuSections {
		for _, item := range section.items {
			if item.action == nil {
				t.Fatalf("missing action for %s", item.key)
			}
			keys = append(keys, item.key)
		}
	}
	if strings.Join(keys, ",") != strings.Join(expected, ",") {
		t.Fatalf("unexpected menu keys: %v", keys)
	}
}

func TestEnterConnectsWithSavedPolicyWithoutRepeatingSelection(t *testing.T) {
	t.Setenv("KTEST_CA_DIR", t.TempDir())
	t.Setenv("KTEST_SETTINGS_FILE", filepath.Join(t.TempDir(), "settings.json"))
	settings, path, _, err := loadPreferences(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	settings.Connect["mode"] = "fast"
	if err := saveSettings(path, settings); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	// EOF at the certificate offer ends the operation before networking/UAC.
	if code := runInteractive(strings.NewReader("\n"), &output, t.TempDir()); code != 0 {
		t.Fatal(code)
	}
	if !strings.Contains(output.String(), "Connect with Fast") || !strings.Contains(output.String(), "Policy: fast.") || strings.Contains(output.String(), "Unknown option") {
		t.Fatalf("Enter did not select the saved policy: %s", output.String())
	}
}

func TestUnknownOptionNamesTheRange(t *testing.T) {
	if out := menuOutput(t, "42\n0\n"); !strings.Contains(out, "Unknown option. Use 1-6, 8-12, Enter, or 0.") {
		t.Fatal(out)
	}
}

func TestMainMenuShowsCoverageAndDoesNotMixAetherWithPsiphon(t *testing.T) {
	for _, wholePC := range []bool{false, true} {
		var output bytes.Buffer
		menu := &terminal{options: connectOptions{tun: wholePC}, ui: plainTerm(&output)}
		menu.mainMenu(t.TempDir())
		want := "Proxy apps only"
		if wholePC {
			want = "Whole PC (beta)"
		}
		if !strings.Contains(output.String(), want) {
			t.Fatalf("wholePC=%t: missing coverage summary: %s", wholePC, output.String())
		}
		if !strings.Contains(output.String(), "WARP exit only") ||
			strings.Contains(output.String(), "WARP / Psiphon") {
			t.Fatalf("Aether mode is misrepresented as including Psiphon: %s", output.String())
		}
	}
}

func TestMenuDoesNotAdvertiseConfiguredExitsAsConnected(t *testing.T) {
	if out := menuOutput(t, "0\n"); !strings.Contains(out, "Disconnected") || strings.Contains(out, "exit paths (WARP/Psiphon):") || strings.Contains(out, "READY") {
		t.Fatal("configuration was presented as a connection:", out)
	}
}

func TestCoverageSaveFailureDoesNotClaimSuccess(t *testing.T) {
	var out bytes.Buffer
	menu := &terminal{ui: plainTerm(&out), options: connectOptions{tun: true}}
	lines := make(chan string, 1)
	lines <- "1"
	if !menu.chooseCoverage(&input{lines: lines}) {
		t.Fatal("coverage selection ended the menu")
	}
	menu.mainMenu(t.TempDir())
	if menu.options.tun || !strings.Contains(out.String(), "Not saved:") || strings.Contains(out.String(), "Saved: Proxy") {
		t.Fatal("unsaved coverage change was presented as durable:", out.String())
	}
}

func TestMenuCoveragePreservesPolicyAndKeepsWindscribeSeparate(t *testing.T) {
	for _, wholePC := range []bool{false, true} {
		var output bytes.Buffer
		menu := &terminal{options: connectOptions{tun: wholePC}, ui: plainTerm(&output)}
		menu.mainMenu(t.TempDir())
		want := "8 Current Mode: Proxy"
		if wholePC {
			want = "8 Current Mode: TUN"
		}
		found := false
		for _, line := range strings.Split(output.String(), "\n") {
			if strings.Join(strings.Fields(line), " ") == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("wholePC=%t: expected only %q on coverage row:\n%s", wholePC, want, output.String())
		}
	}
	for _, mode := range []ConnectionMode{ModeBalanced, ModeFast, ModeAether, ModePsiphon, ModeTor, ModeWindscribe} {
		for _, wholePC := range []bool{false, true} {
			menu := &terminal{options: connectOptions{tun: wholePC}}
			o := menu.menuConnectOptions("example-base", mode)
			if o.mode != mode || o.tun != (wholePC && mode != ModeWindscribe) {
				t.Fatalf("mode=%s wholePC=%t produced mode=%s tun=%t", mode, wholePC, o.mode, o.tun)
			}
		}
	}
}

func TestElevationPreservesEffectivePolicyAcrossUserProfiles(t *testing.T) {
	o := defaultConnectOptions("example-base")
	o.mode, o.tun = ModeTor, true
	o.exitSocks = "127.0.0.1:19001"
	o.noDirect, o.noFront, o.verbose = true, true, true
	o.ws.sni, o.ws.direct = "python.org", false
	o.cert = true // already performed by the parent; never replay it
	args := elevatedConnectArgs(o)
	if args[0] != "connect" || args[1] != elevatedSessionArg {
		t.Fatalf("child could load another user's defaults: %v", args)
	}
	child := defaultConnectOptions("another-admin-package")
	child.mode, child.strategies = ModeFast, 3
	flags := connectFlagSet(&child)
	if err := flags.Parse(args[2:]); err != nil {
		t.Fatal(err)
	}
	// Ignore the completed one-shot action when comparing the full snapshot.
	o.cert = false
	if child != o {
		t.Fatalf("effective options changed across UAC:\nchild: %+v\nparent: %+v", child, o)
	}
	if err := validateConnectOptions(child); err != nil {
		t.Fatal(err)
	}
}

func TestAetherMethodWarningDoesNotStick(t *testing.T) {
	var out bytes.Buffer
	menu := &terminal{ui: plainTerm(&out)}
	lines := make(chan string, 3)
	lines <- "99"
	lines <- "x"
	lines <- "0"
	if !menu.chooseAetherMethod(&input{lines: lines}) {
		t.Fatal("method menu ended the program")
	}
	if got := strings.Count(out.String(), "Select 1-"); got != 2 {
		t.Fatalf("stale warning repeated %d times, want one per bad answer (2):\n%s", got, out.String())
	}
}

func TestInputTypedDuringAJobDoesNotAnswerTheNextPrompt(t *testing.T) {
	menu := &terminal{ui: plainTerm(io.Discard)}
	lines := make(chan string, 2)
	lines <- "" // Enter that stops the job
	lines <- "" // second Enter pressed while it was stopping
	alive, finished := menu.run(func(ctx context.Context) { <-ctx.Done() }, lines)
	if !alive || finished {
		t.Fatalf("alive=%t finished=%t", alive, finished)
	}
	select {
	case line := <-lines:
		t.Fatalf("stale input %q survived the job", line)
	default:
	}
}

func TestFinishedJobWaitsForEnterOnlyOnLiveMenus(t *testing.T) {
	plain := &terminal{ui: plainTerm(io.Discard)}
	if !plain.holdResult(&input{lines: make(chan string)}) {
		t.Fatal("plain output must not wait")
	}
	var out bytes.Buffer
	live := &terminal{ui: &term{w: &out, live: true}}
	lines := make(chan string, 1)
	lines <- ""
	if !live.holdResult(&input{lines: lines}) || !strings.Contains(out.String(), "Press Enter to return") {
		t.Fatal("live menu redrew over finished output without waiting:", out.String())
	}
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) count(s string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return strings.Count(b.buf.String(), s)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// session drives runInteractiveWith with a live stdin pipe and injected Ctrl+C.
type session struct {
	t          *testing.T
	out        *syncBuffer
	stdin      *io.PipeWriter
	interrupts chan os.Signal
	code       chan int
}

func startSession(t *testing.T) *session {
	t.Helper()
	t.Setenv("KTEST_SETTINGS_FILE", filepath.Join(t.TempDir(), "settings.json"))
	t.Setenv("KTEST_CA_DIR", t.TempDir())
	t.Setenv("KTEST_WARP_DIR", t.TempDir())
	r, w := io.Pipe()
	s := &session{t: t, out: &syncBuffer{}, stdin: w, interrupts: make(chan os.Signal, 1), code: make(chan int, 1)}
	go func() { s.code <- runInteractiveWith(r, s.out, t.TempDir(), s.interrupts) }()
	t.Cleanup(func() { w.Close() })
	return s
}

func (s *session) waitFor(text string, count int) {
	s.t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for s.out.count(text) < count {
		if time.Now().After(deadline) {
			s.t.Fatalf("timed out waiting for %d x %q:\n%s", count, text, s.out.String())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (s *session) send(line string) { fmt.Fprintln(s.stdin, line) }

func (s *session) ctrlC() { s.interrupts <- os.Interrupt }

func (s *session) expectExit() {
	s.t.Helper()
	select {
	case code := <-s.code:
		if code != 0 {
			s.t.Fatalf("exit code %d", code)
		}
	case <-time.After(3 * time.Second):
		s.t.Fatalf("program did not exit:\n%s", s.out.String())
	}
}

func TestCtrlCAtTheIdleMainMenuExitsCleanly(t *testing.T) {
	s := startSession(t)
	s.waitFor("Select >", 1)
	s.ctrlC()
	s.expectExit()
}

func TestPersianAndArabicDigitsSelectMenuOptions(t *testing.T) {
	s := startSession(t)
	s.waitFor("Select >", 1)
	s.send("۳") // Persian 3: Aether
	s.waitFor("Aether >", 1)
	s.send("٠") // Arabic-Indic 0: back
	s.waitFor("Select >", 2)
	s.send("۰") // Persian 0: exit
	s.expectExit()
}

func TestAsciiDigitsNormalizesLayoutsAndInvisibleMarks(t *testing.T) {
	for in, want := range map[string]string{"۱۰": "10", "٣": "3", "１１": "11", "1\u200c": "1", "\ufeff7": "7", "cloudflare": "cloudflare"} {
		if got := asciiDigits(in); got != want {
			t.Fatalf("asciiDigits(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestMenuInputAcceptsLongPastedLine(t *testing.T) {
	src := newLineSource()
	done := make(chan struct{})
	defer close(done)
	input := strings.Repeat("x", 70<<10)
	go scanMenuInput(strings.NewReader(input+"\n"), src, done, make(chan struct{}), false)
	src.request()
	got, ok := <-src.lines
	if !ok || got != input {
		t.Fatalf("pasted input truncated or treated as EOF: len=%d, ok=%t", len(got), ok)
	}
}
func TestMenuInputReportsOversizedLine(t *testing.T) {
	src := newLineSource()
	go scanMenuInput(strings.NewReader(strings.Repeat("x", 1<<20)+"\n"), src, make(chan struct{}), make(chan struct{}), false)
	src.request()
	if _, ok := <-src.lines; ok {
		t.Fatal("oversized input accepted")
	}
	select {
	case err := <-src.errors:
		if !strings.Contains(err.Error(), "token too long") {
			t.Fatalf("unexpected scanner error: %v", err)
		}
	default:
		t.Fatal("menu closed without an input error")
	}
}

func TestLongMenuNoticeUsesScrollableScreen(t *testing.T) {
	var out bytes.Buffer
	u := &term{w: &out, columns: 80, live: true}
	menu := &terminal{ui: u, notice: strings.Repeat("A detailed connection warning. ", 30)}
	menu.mainMenu(t.TempDir())
	if strings.Contains(out.String(), "\x1b[?1049h") {
		t.Fatal("wrapped notice entered an alternate screen too short to scroll")
	}
	if !strings.Contains(out.String(), "A detailed connection warning.") {
		t.Fatal("notice disappeared when the scrollable fallback was selected")
	}
}

func TestCtrlCQuitsFromAnywhereInTheMenus(t *testing.T) {
	for _, tc := range []struct {
		name, wait string
		keys       []string
	}{
		{"main menu", "Select >", nil},
		{"submenu", "Windscribe >", []string{"5"}},
		{"nested submenu", "Windscribe test >", []string{"5", "4"}},
		{"nested prompt", "Provider: cloudflare", []string{"11"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := startSession(t)
			s.waitFor("Select >", 1)
			for _, k := range tc.keys {
				s.send(k)
			}
			s.waitFor(tc.wait, 1)
			s.ctrlC()
			s.expectExit()
		})
	}
}

func TestEnterKeepsItsMeaningInMenus(t *testing.T) {
	s := startSession(t)
	s.waitFor("Select >", 1)
	s.send("5")
	s.waitFor("Windscribe >", 1)
	s.send("") // Enter is not Back
	s.waitFor("Select 1-4, or 0", 1)
	s.send("0")
	s.waitFor("Select >", 2)
	s.send("0")
	s.expectExit()
}

func TestWindscribeZapretMenuDetectsTargetsWithoutManualInput(t *testing.T) {
	out := menuOutput(t, "5\n3\n0\n0\n0\n")
	for _, want := range []string{
		"Zapret2 bridge (Windows experimental)",
		"Diagnostics and tests",
		"Click Connect in Windscribe; its requested node is detected automatically.",
		"Free access toolkit",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("Windscribe option three did not explain its experimental limitations, missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "Windscribe location or TCP IP") {
		t.Fatal("live Zapret2 bridge still asks the user to identify the node")
	}
}

func TestMenuOptionLongNameFitsNarrowTerminal(t *testing.T) {
	var out bytes.Buffer
	u := &term{w: &out, columns: 64}
	u.menuOption("10", "Advanced connection and routing policy", "Country, endpoint, MTU and transport options")
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		if visibleLen(line) >= 64 {
			t.Fatalf("menu line exceeds width: %q", line)
		}
	}
	if !strings.Contains(out.String(), "Country, endpoint") {
		t.Fatal("description lost")
	}
}
