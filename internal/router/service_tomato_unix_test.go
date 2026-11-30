//go:build unix

package router

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kardianos/service"
)

// renderTomatoScript renders the Tomato service script for a fake ctrld at
// bin, with the log and PID files moved into dir so the test needs no root.
func renderTomatoScript(t *testing.T, dir, bin string) (script, logFile string) {
	t.Helper()
	var buf bytes.Buffer
	to := &struct {
		*service.Config
		Path string
	}{&service.Config{Name: "ctrld", Arguments: []string{"run"}}, bin}
	if err := (&tomatoSvc{}).template().Execute(&buf, to); err != nil {
		t.Fatal(err)
	}
	logFile = filepath.Join(dir, "ctrld.err.log")
	text := buf.String()
	for old, repl := range map[string]string{
		`ERR_LOG_FILE="/var/log/${NAME}.err.log"`: `ERR_LOG_FILE="` + logFile + `"`,
		`PID_FILE="/tmp/$NAME.pid"`:               `PID_FILE="` + filepath.Join(dir, "ctrld.pid") + `"`,
	} {
		if !strings.Contains(text, old) {
			t.Fatalf("service script no longer contains %q", old)
		}
		text = strings.Replace(text, old, repl, 1)
	}
	script = filepath.Join(dir, "ctrld.sh")
	if err := os.WriteFile(script, []byte(text), 0o755); err != nil {
		t.Fatal(err)
	}
	return script, logFile
}

// runTomatoStart runs "<script> start" with logger stubbed out, then waits
// for the fake ctrld to exit and returns the log file content.
func runTomatoStart(t *testing.T, dir, script, logFile string) string {
	t.Helper()
	stubs := filepath.Join(dir, "stubs")
	if err := os.MkdirAll(stubs, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stubs, "logger"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("/bin/sh", script, "start")
	cmd.Env = append(os.Environ(), "PATH="+stubs+string(os.PathListSeparator)+os.Getenv("PATH"))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("start: %v\n%s", err, out)
	}
	done := filepath.Join(dir, "done")
	for deadline := time.Now().Add(5 * time.Second); ; {
		if _, err := os.Stat(done); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("fake ctrld did not finish")
		}
		time.Sleep(20 * time.Millisecond)
	}
	b, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// writeFakeCtrld writes a ctrld stand-in that dies the way ctrld does when a
// router refuses it memory: a Go runtime fatal error on stderr, exit code 2.
func writeFakeCtrld(t *testing.T, dir string) string {
	t.Helper()
	bin := filepath.Join(dir, "ctrld")
	body := "#!/bin/sh\n" +
		"echo 'normal log line'\n" +
		"echo 'fatal error: runtime: cannot allocate memory' >&2\n" +
		": > '" + filepath.Join(dir, "done") + "'\n" +
		"exit 2\n"
	if err := os.WriteFile(bin, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin
}

// A ctrld that the kernel refuses memory dies with a message only on stderr.
// The service script used to discard it, which left a stopped service and no
// trace of why on a FreshTomato router.
func TestTomatoServiceScriptKeepsStderr(t *testing.T) {
	dir := t.TempDir()
	script, logFile := renderTomatoScript(t, dir, writeFakeCtrld(t, dir))

	got := runTomatoStart(t, dir, script, logFile)
	if !strings.Contains(got, "fatal error: runtime: cannot allocate memory") {
		t.Fatalf("stderr not kept in %s, got %q", logFile, got)
	}
	if strings.Contains(got, "normal log line") {
		t.Fatalf("stdout must not be written to %s, it is in RAM; got %q", logFile, got)
	}
}

// /var/log is a tmpfs on Tomato, so the stderr file is moved aside at start
// once it is larger than 64 KiB rather than growing across restarts. A ctrld
// --log file at /var/log/ctrld.log is a separate file and must not be touched.
func TestTomatoServiceScriptCapsStderrLog(t *testing.T) {
	dir := t.TempDir()
	script, logFile := renderTomatoScript(t, dir, writeFakeCtrld(t, dir))
	if err := os.WriteFile(logFile, bytes.Repeat([]byte("x"), 70000), 0o644); err != nil {
		t.Fatal(err)
	}
	ctrldLog := filepath.Join(dir, "ctrld.log")
	if err := os.WriteFile(ctrldLog, bytes.Repeat([]byte("y"), 70000), 0o644); err != nil {
		t.Fatal(err)
	}

	got := runTomatoStart(t, dir, script, logFile)
	if strings.Contains(got, "xxx") {
		t.Fatalf("oversized log was appended to instead of moved aside")
	}
	if st, err := os.Stat(logFile + ".1"); err != nil || st.Size() != 70000 {
		t.Fatalf("previous log not kept as %s.1: %v", logFile, err)
	}
	if st, err := os.Stat(ctrldLog); err != nil || st.Size() != 70000 {
		t.Fatalf("ctrld's own log %s was moved or changed: %v", ctrldLog, err)
	}
	if _, err := os.Stat(ctrldLog + ".1"); !os.IsNotExist(err) {
		t.Fatalf("ctrld's own log backup %s.1 was written: %v", ctrldLog, err)
	}
}
