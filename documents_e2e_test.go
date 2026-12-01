package sqlite

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	"github.com/greenpau/go-authcrunch-sqlite/identitystore"
	"github.com/greenpau/go-authcrunch/pkg/authn/documents"
)

const vaultTestPassword = "synthetic-file-vault-account-password"

type sqliteVaultFixture struct {
	origin, mount, cert, path string
	client                    *http.Client
	accountIDs                map[string]string
	start, stop               func()
}

func newSQLiteVaultFixture(t *testing.T, browserAssets bool) sqliteVaultFixture {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	accountPath, vaultPath := filepath.Join(dir, "accounts.db"), filepath.Join(dir, "vault.db")
	realm := "staff"
	if browserAssets {
		realm = "local"
	}
	accounts, err := identitystore.New(t.Context(), &identitystore.Config{Name: "accounts", Realm: realm, Path: accountPath, Timeout: "15s"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = accounts.Close() })
	accountIDs := make(map[string]string)
	for _, username := range []string{"alice", "bob", "admin"} {
		roles := []string{"authp/user"}
		if username == "admin" {
			roles = append(roles, "authp/admin")
		}
		account, err := accounts.Create(t.Context(), &identitystore.Account{
			Username: username, Email: username + "@example.test", Roles: roles,
		}, vaultTestPassword)
		if err != nil {
			t.Fatal(err)
		}
		accountIDs[username] = account["id"].(string)
	}
	origin, cert, privateKey, client := newCaddyTLS(t)
	const mount = "/auth"
	const storeName = "staff-vault"
	static := ""
	if browserAssets {
		static = fmt.Sprintf("handle_path /_documents_test/* {\n root * %q\n file_server\n}", fileVaultBrowserAssets(t))
	}
	source := fmt.Sprintf(`{
	admin off
	persist_config off
	auto_https off
	storage file_system %[1]q
	log {
		level ERROR
	}
	security {
		identity store sqlite accounts {
			path %[2]q
			realm %[10]s
			timeout 15s
		}
		documents store %[3]s {
			driver sqlite
			path %[4]q
		}
		authentication portal vault {
			enable identity store accounts
			enable admin api
			crypto key sign-verify synthetic-file-vault-caddy-signing-key-for-tests-0123456789
			enable documents api
			documents api store %[3]s
			documents api realms %[10]s
			documents api public origin %[5]s
			documents api base path %[6]s
		}
	}
}
%[5]s {
	tls %[7]q %[8]q
	%[9]s
	route %[6]s/* {
		authenticate with vault at %[6]s
	}
}
`, filepath.Join(dir, "caddy"), accountPath, storeName, vaultPath, origin, mount, cert, privateKey, static, realm)
	adapted, _, err := caddyconfig.GetAdapter("caddyfile").Adapt([]byte(source), nil)
	if err != nil {
		t.Fatal(err)
	}
	start := func() {
		t.Helper()
		if err := caddy.Load(adapted, true); err != nil {
			t.Fatal("start Caddy File Vault:", err)
		}
	}
	stop := func() {
		t.Helper()
		client.CloseIdleConnections()
		if err := caddy.Stop(); err != nil {
			t.Error("stop Caddy:", err)
		}
	}
	t.Cleanup(stop)
	start()
	return sqliteVaultFixture{origin: origin, mount: mount, cert: cert, path: vaultPath, client: client, accountIDs: accountIDs, start: start, stop: stop}
}

func fileVaultBrowserAssets(t *testing.T) string {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "go", "list", "-mod=readonly", "-m", "-f", "{{.Dir}}", "github.com/greenpau/go-authcrunch")
	output, err := cmd.Output()
	if err != nil {
		t.Fatal("locate AuthCrunch browser module", err)
	}
	path := filepath.Join(strings.TrimSpace(string(output)), "pkg/authn/documents/client/crypto.mjs")
	cryptoSource, err := os.ReadFile(path)
	if err != nil || len(cryptoSource) == 0 || len(cryptoSource) > 128<<10 {
		t.Fatal("read AuthCrunch crypto module", err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "crypto.mjs"), cryptoSource, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("<!doctype html><title>File Vault fixture</title>"), 0600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestE2ECaddySQLiteFileVault(t *testing.T) {
	fixture := newSQLiteVaultFixture(t, false)
	origin, mount, client := fixture.origin, fixture.mount, fixture.client
	login := func(username string) *http.Client {
		t.Helper()
		return loginFileVaultBrowser(t, client, origin, mount, username, vaultTestPassword)
	}
	alice, bob := login("alice"), login("bob")
	call := func(browser *http.Client, method, path string, body any, status int) []byte {
		t.Helper()
		var payload []byte
		if body != nil {
			var err error
			payload, err = json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
		}
		data, headers := fileVaultRequest(t, browser, method, origin+mount+"/api/documents"+path, origin, "application/json", payload, status)
		if headers.Get("Cache-Control") != "no-store" {
			t.Fatal("File Vault response was cacheable")
		}
		return data
	}
	bootstrap := func(browser *http.Client, username string) string {
		t.Helper()
		var reply struct {
			PortalID string `json:"portal_id"`
			UserID   string `json:"user_id"`
			Protocol string `json:"protocol"`
		}
		decodeFileVaultResponse(t, call(browser, "GET", "/bootstrap", nil, 200), &reply)
		if reply.UserID != fixture.accountIDs[username] || !documents.ValidID(reply.PortalID) || reply.Protocol != documents.Protocol {
			t.Fatal("File Vault did not use the authenticated account and portal IDs")
		}
		return reply.PortalID
	}
	call(client, "GET", "/bootstrap", nil, 401)
	portalID := bootstrap(alice, "alice")
	if bootstrap(bob, "bob") != portalID {
		t.Fatal("accounts resolved different portal identities")
	}
	encode := base64.RawURLEncoding.EncodeToString
	enroll := func(browser *http.Client, username string) documents.Key {
		t.Helper()
		private, err := ecdh.P256().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		public := private.PublicKey().Bytes()
		digest := sha256.Sum256(public)
		key := documents.Key{UserID: fixture.accountIDs[username], KeyID: encode(digest[:]), PublicKey: encode(public), Vault: &documents.Vault{
			Salt: encode(make([]byte, 32)), Nonce: encode(make([]byte, 12)), Ciphertext: encode(make([]byte, 48)),
		}}
		call(browser, "PUT", "/keys/register", map[string]any{"key": key}, 200)
		return key
	}
	aliceKey, bobKey := enroll(alice, "alice"), enroll(bob, "bob")
	var bobPublic documents.Key
	decodeFileVaultResponse(t, call(alice, "GET", "/key/"+bobKey.UserID+"/lookup", nil, 200), &bobPublic)
	if bobPublic.KeyID != bobKey.KeyID || bobPublic.Vault != nil {
		t.Fatal("recipient lookup did not return only the public key")
	}
	envelope := func(key documents.Key) documents.Envelope {
		return documents.Envelope{KeyID: key.KeyID, EphemeralKey: key.PublicKey, Ciphertext: encode(make([]byte, 48))}
	}
	block, err := aes.NewCipher(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	plaintext := [][]byte{bytes.Repeat([]byte{'z'}, documents.ChunkSize), []byte("synthetic plaintext confined to the client")}
	var sealed [][]byte
	var nonces [][]byte
	size := 0
	for _, part := range plaintext {
		nonce := make([]byte, gcm.NonceSize())
		if _, err := rand.Read(nonce); err != nil {
			t.Fatal(err)
		}
		chunk := gcm.Seal(nil, nonce, part, nil)
		nonces = append(nonces, nonce)
		sealed = append(sealed, chunk)
		size += len(chunk)
	}
	var file documents.File
	decodeFileVaultResponse(t, call(alice, "POST", "/files/allocate", map[string]int{"size": size, "chunks": len(sealed)}, 200), &file)
	if file.Owner != aliceKey.UserID || file.State != "uploading" || !documents.ValidID(file.ID) {
		t.Fatal("unbound file allocation")
	}
	path := "/file/" + file.ID
	manifest := documents.Manifest{Metadata: encode(make([]byte, 32)), Envelope: envelope(aliceKey)}
	call(alice, "PUT", path+"/manifest", map[string]any{"manifest": manifest}, 200)
	call(alice, "POST", path+"/commit", nil, 409)
	for i, chunk := range sealed {
		request := map[string]string{"ciphertext": encode(chunk)}
		put := path + "/chunk/" + strconv.Itoa(i) + "/put"
		call(alice, "PUT", put, request, 200)
		call(alice, "PUT", put, request, 200)
	}
	call(alice, "POST", path+"/commit", nil, 200)
	call(bob, "GET", path+"/fetch", nil, 404)
	share := path + "/share/" + bobKey.UserID
	call(alice, "PUT", share+"/put", map[string]any{"envelope": envelope(bobKey)}, 200)
	var list documents.Page
	decodeFileVaultResponse(t, call(bob, "GET", "/files", nil, 200), &list)
	if len(list.Files) != 1 || list.Files[0].ID != file.ID || list.Files[0].Envelope != nil {
		t.Fatal("list did not expose the shared file's summary")
	}
	var shared documents.File
	decodeFileVaultResponse(t, call(bob, "GET", path+"/fetch", nil, 200), &shared)
	if shared.Envelope == nil || shared.Envelope.KeyID != bobKey.KeyID || shared.Owner != aliceKey.UserID {
		t.Fatal("file descriptor did not expose the recipient's envelope")
	}

	fixture.stop()
	fixture.start()
	call(alice, "GET", "/bootstrap", nil, 401)
	alice, bob = login("alice"), login("bob")
	if bootstrap(alice, "alice") != portalID {
		t.Fatal("restart changed the vault encryption domain")
	}
	for i, original := range plaintext {
		var response struct{ Ciphertext string }
		decodeFileVaultResponse(t, call(bob, "GET", path+"/chunk/"+strconv.Itoa(i)+"/fetch", nil, 200), &response)
		data, err := base64.RawURLEncoding.DecodeString(response.Ciphertext)
		if err != nil {
			t.Fatal(err)
		}
		cleartext, err := gcm.Open(nil, nonces[i], data, nil)
		if err != nil || !bytes.Equal(cleartext, original) {
			t.Fatal("retrieved ciphertext could not be opened by the client", err)
		}
	}
	onDisk, err := os.ReadFile(fixture.path)
	if err != nil || !bytes.Contains(onDisk, sealed[1]) || bytes.Contains(onDisk, plaintext[1]) {
		t.Fatal("SQLite did not retain only the encrypted transfer bytes", err)
	}
	call(alice, "DELETE", share+"/delete", nil, 200)
	call(bob, "GET", path+"/chunk/0/fetch", nil, 404)
	call(alice, "DELETE", path+"/delete", nil, 200)
	call(alice, "GET", path+"/fetch", nil, 404)

}

func loginFileVaultBrowser(t *testing.T, base *http.Client, origin, mount, username, password string) *http.Client {
	t.Helper()
	browser := *base
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	browser.Jar = jar
	browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	form := "application/x-www-form-urlencoded"
	_, headers := fileVaultRequest(t, &browser, "POST", origin+mount+"/login?redirect_url=", origin, form,
		[]byte(url.Values{"username": {username}, "realm": {"staff"}}.Encode()), 303)
	sandbox := headers.Get("Location")
	if !strings.HasPrefix(sandbox, origin+mount+"/sandbox/") {
		t.Fatal("login redirected outside the portal sandbox")
	}
	fileVaultRequest(t, &browser, "POST", sandbox, origin, form, []byte(url.Values{"secret": {password}}.Encode()), 303)
	fileVaultRequest(t, &browser, "GET", sandbox, origin, "", nil, 303)
	return &browser
}

func fileVaultRequest(t *testing.T, client *http.Client, method, target, origin, media string, data []byte, status int) ([]byte, http.Header) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, target, bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Origin", origin)
	if len(data) != 0 {
		req.Header.Set("Content-Type", media)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal("HTTPS request failed:", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil || resp.TLS == nil || len(resp.TLS.VerifiedChains) == 0 || len(body) == 2<<20 {
		t.Fatal("response did not arrive over verified TLS within the size limit")
	}
	if resp.StatusCode != status {
		t.Fatalf("%s returned %d, want %d", method, resp.StatusCode, status)
	}
	return body, resp.Header
}

func decodeFileVaultResponse(t *testing.T, data []byte, target any) {
	t.Helper()
	if err := json.Unmarshal(data, target); err != nil {
		t.Fatal(err)
	}
}
