package sqlite

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestE2ECaddySQLiteFileVaultBrowser(t *testing.T) {
	fixture := newSQLiteVaultFixture(t, true)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	var untrustedHits atomic.Int64
	untrusted := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		untrustedHits.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	untrusted.Config.ErrorLog = log.New(io.Discard, "", 0)
	untrusted.StartTLS()
	defer untrusted.Close()
	type evidence struct {
		Kind, Phase, Account, UserID string
	}
	var recovery, files []json.RawMessage
	for _, phase := range []string{"create", "recover"} {
		if phase == "recover" {
			fixture.stop()
			fixture.start()
		}
		fileVaultRequest(t, fixture.client, "GET", fixture.origin+fixture.mount+"/api/documents/bootstrap", fixture.origin, "", nil, 401)
		profile, endpoint, stop := newTrustedVaultBrowser(t, ctx, fixture.cert)
		evidencePath := filepath.Join(profile, phase+".jsonl")
		assets := fixture.origin + "/_documents_test/"
		encodedConfig, err := json.Marshal(map[string]any{
			"origin": fixture.origin, "mount": fixture.mount, "fixtureURL": assets, "cryptoURL": assets + "crypto.mjs",
			"expectedUsers": fixture.accountIDs, "phase": phase, "evidenceFile": evidencePath, "untrustedURL": untrusted.URL,
		})
		if err != nil {
			t.Fatal(err)
		}
		encodedInput, err := json.Marshal(map[string]any{
			"credentials": map[string]string{"alice": vaultTestPassword, "bob": vaultTestPassword, "admin": vaultTestPassword},
			"recovery":    recovery, "files": files,
		})
		if err != nil {
			t.Fatal(err)
		}
		driver := exec.CommandContext(ctx, "node", "testdata/browser/documents_browser_e2e.cjs", endpoint, string(encodedConfig))
		driver.Stdin = bytes.NewReader(encodedInput)
		driver.WaitDelay = time.Second
		output, err := driver.CombinedOutput()
		stop()
		if err != nil || string(output) != "Documents browser "+phase+" passed\n" {
			t.Fatalf("File Vault browser %s failed: %v\n%s", phase, err, output)
		}
		info, err := os.Lstat(evidencePath)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() > 128<<10 {
			t.Fatal("expected bounded private browser evidence", err)
		}
		data, err := os.ReadFile(evidencePath)
		if err != nil {
			t.Fatal(err)
		}
		var completed bool
		for line := range bytes.SplitSeq(bytes.TrimSpace(data), []byte{'\n'}) {
			var record evidence
			if err := json.Unmarshal(line, &record); err != nil || completed {
				t.Fatal("invalid phase evidence")
			}
			switch record.Kind {
			case "recovery":
				if phase != "create" || record.UserID == "" || record.UserID != fixture.accountIDs[record.Account] {
					t.Fatal("browser recovery changed the immutable account")
				}
				recovery = append(recovery, bytes.Clone(line))
			case "file":
				if phase != "create" {
					t.Fatal("File Vault recovery created an unexpected file")
				}
				files = append(files, bytes.Clone(line))
			case "phase":
				completed = record.Phase == phase
			}
		}
		if !completed || len(recovery) != 2 || len(files) != 2 {
			t.Fatal("File Vault browser did not complete both recovery and file assertions")
		}
	}
	if untrustedHits.Load() != 0 {
		t.Fatal("browser accepted an untrusted TLS endpoint")
	}
}

func newTrustedVaultBrowser(t *testing.T, ctx context.Context, cert string) (string, string, func()) {
	t.Helper()
	profile := t.TempDir()
	trust := exec.CommandContext(ctx, "node", "testdata/browser/token_refresh_browser_trust.cjs", profile, cert)
	trust.WaitDelay = time.Second
	if output, err := trust.CombinedOutput(); err != nil {
		t.Fatalf("set up private Chrome trust: %v\n%s", err, output)
	}
	chrome := exec.CommandContext(ctx, fileVaultBrowserExecutable(t),
		"--headless=new", "--remote-debugging-port=0", "--user-data-dir="+profile,
		"--no-first-run", "--no-default-browser-check", "--disable-background-networking",
		"--disable-component-update", "--disable-default-apps", "--disable-sync", "--disable-quic",
		"--disable-breakpad", "--disable-crash-reporter", "--no-proxy-server",
		"--password-store=basic", "--use-mock-keychain", "about:blank")
	endpoint, stop, err := startFileVaultBrowser(ctx, chrome, profile)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stop)
	return profile, endpoint, stop
}
