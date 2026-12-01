package sqlite

import (
	"fmt"
	"io"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/mail"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	"github.com/emersion/go-smtp"
	"github.com/greenpau/go-authcrunch-sqlite/identitystore"
)

type receivedConfirmation struct{ recipient, body string }

type confirmationSession struct {
	mailbox    chan<- receivedConfirmation
	recipients []string
}

func (s *confirmationSession) Reset()      { s.recipients = nil }
func (*confirmationSession) Logout() error { return nil }

func (*confirmationSession) Mail(string, *smtp.MailOptions) error { return nil }

func (s *confirmationSession) Rcpt(address string, _ *smtp.RcptOptions) error {
	s.recipients = append(s.recipients, address)
	return nil
}

func (s *confirmationSession) Data(reader io.Reader) error {
	message, err := mail.ReadMessage(io.LimitReader(reader, 256<<10))
	if err != nil {
		return err
	}
	if len(s.recipients) != 1 {
		return fmt.Errorf("confirmation requires one recipient")
	}
	body, err := io.ReadAll(quotedprintable.NewReader(message.Body))
	if err != nil {
		return err
	}
	select {
	case s.mailbox <- receivedConfirmation{s.recipients[0], string(body)}:
		return nil
	default:
		return fmt.Errorf("confirmation mailbox is full")
	}
}

func TestE2ECaddySQLiteRegistrationAndSMTP(t *testing.T) {
	const mount = "/auth"
	const password = "Synthetic-SQLite-Registration-Password-2026!"
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	accountConfig := &identitystore.Config{Name: "accounts", Realm: "staff", Path: filepath.Join(dir, "accounts.db"), Timeout: "15s"}
	initial, err := identitystore.New(t.Context(), accountConfig)
	if err != nil {
		t.Fatal(err)
	}
	if err := initial.Close(); err != nil {
		t.Fatal(err)
	}
	mailbox := make(chan receivedConfirmation, 4)
	smtpServer := smtp.NewServer(smtp.BackendFunc(func(*smtp.Conn) (smtp.Session, error) {
		return &confirmationSession{mailbox: mailbox}, nil
	}))
	smtpServer.Domain = "mail.example.test"
	smtpServer.ReadTimeout = 5 * time.Second
	smtpServer.WriteTimeout = 5 * time.Second
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	served := make(chan error, 1)
	go func() { served <- smtpServer.Serve(listener) }()
	t.Cleanup(func() {
		_ = smtpServer.Close()
		_ = listener.Close()
		<-served
	})

	origin, cert, key, client := newCaddyTLS(t)
	source := fmt.Sprintf(`{
	admin off
	storage file_system %[1]q
	auto_https off
	persist_config off
	log {
		level ERROR
	}
	security {
		identity store sqlite accounts {
			path %[2]q
			realm staff
			timeout 15s
		}
		messaging email provider smtp-local {
			address %[3]s
			protocol smtp
			passwordless
			sender registration@example.test
		}
		messaging sqlite provider notifications {
			path %[4]q
			timeout 10s
			delivery smtp-local
		}
		user registration sqlite signup {
			path %[5]q
			identity_store accounts
			realm staff
			email_provider notifications
			public_origin %[6]s
			base_path %[7]s
			timeout 15s
		}
		authentication portal staff {
			enable identity store accounts
			enable user registration signup
			crypto key sign-verify synthetic-sqlite-registration-signing-key-0123456789
		}
	}
}
%[6]s {
	tls %[8]q %[9]q
	route %[7]s/* {
		authenticate with staff at %[7]s
	}
}
`, filepath.Join(dir, "caddy"), accountConfig.Path, listener.Addr().String(), filepath.Join(dir, "mail.db"),
		filepath.Join(dir, "pending.db"), origin, mount, cert, key)
	adapted, _, err := caddyconfig.GetAdapter("caddyfile").Adapt([]byte(source), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := caddy.Load(adapted, true); err != nil {
		t.Fatal("start registration with the SQLite outbox worker", err)
	}
	t.Cleanup(func() {
		client.CloseIdleConnections()
		if err := caddy.Stop(); err != nil {
			t.Error(err)
		}
	})
	client.Jar, err = cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	form := "application/x-www-form-urlencoded"
	registrationURL := origin + mount + "/register/staff"
	fileVaultRequest(t, client, "GET", registrationURL, origin, "", nil, 200)
	fileVaultRequest(t, client, "POST", registrationURL, origin, form, []byte(url.Values{
		"registrant": {"alice"}, "registrant_password": {password}, "registrant_email": {"alice@example.test"},
	}.Encode()), 200)
	var confirmation receivedConfirmation
	select {
	case confirmation = <-mailbox:
	case <-time.After(15 * time.Second):
		t.Fatal("Caddy did not deliver the registration notification through SMTP")
	}
	link := regexp.MustCompile(`href="([^"]+)"`).FindStringSubmatch(confirmation.body)
	code := regexp.MustCompile(`<code>([A-Za-z0-9]{6,8})</code>`).FindStringSubmatch(confirmation.body)
	if confirmation.recipient != "alice@example.test" || len(code) != 2 || len(link) != 2 || !strings.HasPrefix(link[1], registrationURL+"/ack/") {
		t.Fatal("delivered registration notification lost its portal binding")
	}
	formBody := []byte(url.Values{"registration_code": {code[1]}}.Encode())
	_, headers := fileVaultRequest(t, client, "POST", link[1], origin, form, formBody, 303)
	if !strings.HasPrefix(headers.Get("Location"), origin+mount+"/login") {
		t.Fatal("confirmation did not return to the selected portal")
	}
	fileVaultRequest(t, client, "POST", link[1], origin, form, formBody, 200)
	session := loginFileVaultBrowser(t, client, origin, mount, "alice", password)
	portal, err := url.Parse(origin + mount + "/")
	if err != nil {
		t.Fatal(err)
	}
	var signedIn bool
	for _, cookie := range session.Jar.Cookies(portal) {
		signedIn = signedIn || cookie.Name == "AUTHP_ACCESS_TOKEN" && cookie.Value != ""
	}
	if !signedIn {
		t.Fatal("confirmed account did not receive a browser session")
	}
	accounts, err := identitystore.New(t.Context(), accountConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer accounts.Close()
	if _, err := accounts.FetchUserData("alice", "alice@example.test"); err != nil {
		t.Fatal("confirmed account was not available across SQLite handles", err)
	}
}
