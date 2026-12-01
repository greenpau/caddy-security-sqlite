package sqlite

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func fileVaultBrowserExecutable(t *testing.T) string {
	t.Helper()
	if configured := os.Getenv("AUTHCRUNCH_TEST_BROWSER"); configured != "" {
		return configured
	}
	for _, name := range []string{"google-chrome", "chromium", "chromium-browser", "chrome"} {
		if path, err := exec.LookPath(name); err == nil {
			return path
		}
	}
	if runtime.GOOS == "darwin" {
		path := "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
		if _, err := os.Stat(path); err == nil {
			return path
		}
	}
	t.Fatal("Chrome/Chromium is required for browser E2E; set AUTHCRUNCH_TEST_BROWSER to its executable")
	return ""
}

// Start with a bounded readiness wait and reap the process before reading its
// diagnostics. Chrome can exit before creating DevToolsActivePort; waiting only
// for the file hides the actual startup failure behind a timeout.
func startFileVaultBrowser(ctx context.Context, chrome *exec.Cmd, profile string) (string, func(), error) {
	var diagnostic bytes.Buffer
	chrome.Stdout = &diagnostic
	chrome.Stderr = &diagnostic
	chrome.WaitDelay = time.Second
	if err := chrome.Start(); err != nil {
		return "", nil, fmt.Errorf("start browser %q: %w", chrome.Path, err)
	}
	done := make(chan struct{})
	var waitErr error
	go func() {
		waitErr = chrome.Wait()
		close(done)
	}()
	stop := func() {
		select {
		case <-done:
		default:
			_ = chrome.Process.Kill()
			<-done
		}
	}
	failure := func(err error) (string, func(), error) {
		stop()
		return "", nil, fmt.Errorf("browser %q startup failed: %w\n%s", chrome.Path, err, diagnostic.String())
	}
	// Keep startup bounded inside the overall E2E deadline, including on
	// loaded CI runners.
	startup, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-done:
			if startup.Err() != nil {
				return failure(fmt.Errorf("waiting for debugging endpoint: %w", startup.Err()))
			}
			if waitErr != nil {
				return failure(fmt.Errorf("exited before exposing a debugging endpoint: %w", waitErr))
			}
			return failure(fmt.Errorf("exited before exposing a debugging endpoint"))
		case <-startup.Done():
			return failure(fmt.Errorf("waiting for debugging endpoint: %w", startup.Err()))
		case <-ticker.C:
			data, err := os.ReadFile(filepath.Join(profile, "DevToolsActivePort"))
			if err != nil {
				continue
			}
			lines := strings.Split(strings.TrimSpace(string(data)), "\n")
			if len(lines) == 2 && lines[0] != "" && strings.HasPrefix(lines[1], "/devtools/browser/") {
				return "ws://127.0.0.1:" + lines[0] + lines[1], stop, nil
			}
		}
	}
}
