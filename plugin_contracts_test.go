package sqlite

import (
	"errors"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	credentialscompanion "github.com/greenpau/caddy-security-sqlite/plugins/credential-authenticators-sqlite"
	documentscompanion "github.com/greenpau/caddy-security-sqlite/plugins/documents-storage-sqlite"
	ticketcompanion "github.com/greenpau/caddy-security-sqlite/plugins/identity-providers-sqlite"
	identitycompanion "github.com/greenpau/caddy-security-sqlite/plugins/identity-stores-sqlite"
	messagingcompanion "github.com/greenpau/caddy-security-sqlite/plugins/messaging-sqlite"
	oauthcompanion "github.com/greenpau/caddy-security-sqlite/plugins/oauth-login-storage-sqlite"
	registrationcompanion "github.com/greenpau/caddy-security-sqlite/plugins/registration-workflows-sqlite"
	secretscompanion "github.com/greenpau/caddy-security-sqlite/plugins/secrets-sqlite"
	refreshcompanion "github.com/greenpau/caddy-security-sqlite/plugins/session-and-refresh-storage-sqlite"
	"github.com/greenpau/caddy-security/pkg/plugin"
	outbox "github.com/greenpau/go-authcrunch-sqlite/messaging"
	"github.com/greenpau/go-authcrunch/pkg/authn/documents"
	"github.com/greenpau/go-authcrunch/pkg/identity/attachment"
	"github.com/greenpau/go-authcrunch/pkg/messaging"
)

func TestSQLiteFileStorageContracts(t *testing.T) {
	path := filepath.Join(registrationTestDirectory(t), "metadata.db")
	check := func(storage plugin.FileStorage) {
		t.Helper()
		metadata, err := storage.StorageFile()
		if err != nil || metadata.Path != path || metadata.Compatibility == "" ||
			!slices.Equal(metadata.Sidecars, []string{"-journal", "-wal", "-shm"}) {
			t.Fatalf("invalid file namespace metadata %+v, %v", metadata, err)
		}
		metadata.Sidecars[0] = "different"
		if next, err := storage.StorageFile(); err != nil || next.Sidecars[0] != "-journal" {
			t.Fatal("file namespace metadata retained a shared slice")
		}
	}
	type legacyFileStorage interface {
		plugin.FileStorage
		SQLiteStoragePath() string
	}
	tickets := &ticketcompanion.SQLiteTicketIdentityProvider{Name: "tickets", Path: path, Realm: "staff", PublicOrigin: "https://auth.example.test", IssuerURL: "https://issuer.example.test/login"}
	signup := &registrationcompanion.SQLiteRegistrationWorkflow{Name: "signup", Path: path, IdentityStore: "accounts", Realm: "staff", EmailProvider: "notifications", PublicOrigin: "https://auth.example.test"}
	for _, tc := range []struct{ valid, absent legacyFileStorage }{
		{&credentialscompanion.SQLiteCredentialAuthenticator{Name: "keys", Path: path, Realm: "staff"}, (*credentialscompanion.SQLiteCredentialAuthenticator)(nil)},
		{tickets, (*ticketcompanion.SQLiteTicketIdentityProvider)(nil)},
		{&identitycompanion.SQLiteIdentityStore{Name: "accounts", Path: path, Realm: "staff"}, (*identitycompanion.SQLiteIdentityStore)(nil)},
		{&messagingcompanion.SQLiteMessagingProvider{Name: "notifications", Path: path}, (*messagingcompanion.SQLiteMessagingProvider)(nil)},
		{signup, (*registrationcompanion.SQLiteRegistrationWorkflow)(nil)},
		{&secretscompanion.SQLiteSecretsManager{Name: "secrets", Record: "signing", Path: path}, (*secretscompanion.SQLiteSecretsManager)(nil)},
	} {
		check(tc.valid)
		if tc.valid.SQLiteStoragePath() != path || tc.absent.SQLiteStoragePath() != "" {
			t.Fatal("opening path alias contract changed")
		}
		if _, err := tc.absent.StorageFile(); err == nil {
			t.Fatal("missing plugin exposed storage metadata")
		}
	}
	var oauth *oauthcompanion.Factory
	if _, err := oauth.StorageFile(); err == nil {
		t.Fatal("missing OAuth factory exposed file metadata")
	}
	factory, err := (&oauthcompanion.SQLiteOAuthLoginStore{Name: "pending", Path: path}).PrepareOAuthLoginStore()
	if err != nil {
		t.Fatal(err)
	}
	check(factory.(plugin.FileStorage))
	var refresh *refreshcompanion.Factory
	if _, err := refresh.StorageFile(); err == nil {
		t.Fatal("missing refresh factory exposed file metadata")
	}
	refreshFactory, err := (&refreshcompanion.SQLiteRefreshStore{Name: "sessions", Path: path}).PrepareRefreshStore()
	if err != nil {
		t.Fatal(err)
	}
	check(refreshFactory.(plugin.FileStorage))

	if name, err := tickets.AttachmentStoreName(); err != nil || name != "" || !tickets.SupportsLocalIdentityAttachment() {
		t.Fatal("implicit ticket attachment", name, err)
	}
	tickets.Attachment = &attachment.Config{LocalIdentityStore: "accounts"}
	if name, err := tickets.AttachmentStoreName(); err != nil || name != "accounts" {
		t.Fatal("explicit ticket attachment", name, err)
	}
	for _, provider := range []plugin.PortalMountMetadata{tickets, signup} {
		if mount, err := provider.PortalBasePath(); err != nil || mount != "/auth" {
			t.Fatal("default plugin mount", mount, err)
		}
	}
	for _, provider := range []plugin.PortalMountMetadata{(*ticketcompanion.SQLiteTicketIdentityProvider)(nil), (*registrationcompanion.SQLiteRegistrationWorkflow)(nil)} {
		if _, err := provider.PortalBasePath(); err == nil {
			t.Fatal("missing plugin exposed mount")
		}
	}
	if _, err := (*ticketcompanion.SQLiteTicketIdentityProvider)(nil).AttachmentStoreName(); err == nil {
		t.Fatal("missing plugin exposed attachment")
	}
}

func TestSQLiteDocumentsFactoryContract(t *testing.T) {
	path := filepath.Join(registrationTestDirectory(t), "documents.db")
	m := new(documentscompanion.SQLiteDocumentsStore)
	for _, bad := range []string{"", "vault surplus {}", "vault", "vault {\n unsupported yes\n}"} {
		if err := m.UnmarshalCaddyfile(caddyfile.NewTestDispenser(bad)); err == nil {
			t.Fatal("accepted invalid documents declaration")
		}
	}
	if err := m.UnmarshalCaddyfile(caddyfile.NewTestDispenser("vault {\n path " + path + "\n timeout 5s\n}")); err != nil {
		t.Fatal(err)
	}
	if err := m.Validate(); err != nil {
		t.Fatal(err)
	}
	f, err := m.PrepareDocumentsStore()
	if err != nil || f.DocumentsStoreName() != "vault" {
		t.Fatal("failed to freeze documents store", err)
	}
	metadata, err := f.(plugin.FileStorage).StorageFile()
	if err != nil || metadata.Path != path {
		t.Fatal("documents backend lost its opening path", err)
	}
	m.Path = "other"
	if err := m.Validate(); err == nil {
		t.Fatal("invalid private path was accepted")
	}
	var missing *documentscompanion.SQLiteDocumentsStore
	if _, err := missing.PrepareDocumentsStore(); err == nil {
		t.Fatal("missing documents module returned a factory")
	}
	config := documents.Config{Store: "vault", PublicOrigin: "https://auth.example.test", BasePath: "/auth", Realms: []string{"staff"}}
	store, err := f.NewDocumentsStore(t.Context(), config, "portal")
	if err != nil || !documents.ValidID(store.PortalID()) {
		t.Fatal("frozen factory did not open its vault", err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	config.Store = "wrong"
	if store, err := f.NewDocumentsStore(t.Context(), config, "portal"); store != nil || err == nil {
		t.Fatal("factory opened a mismatched vault")
	}
}

func TestSQLiteMessagingDeliveryContract(t *testing.T) {
	dir := registrationTestDirectory(t)
	m := &messagingcompanion.SQLiteMessagingProvider{Name: "notifications", Path: filepath.Join(dir, "outbox.db"), Delivery: "smtp"}
	identity := &identitycompanion.SQLiteIdentityStore{Name: "accounts", Realm: "staff", Path: filepath.Join(dir, "accounts.db")}
	signup := &registrationcompanion.SQLiteRegistrationWorkflow{}
	if signup.ValidateRegistrationBindings(identity, m) != nil || signup.ValidateRegistrationBindings(nil, m) == nil || signup.ValidateRegistrationBindings(identity, nil) == nil {
		t.Fatal("registration module dependency admission changed")
	}
	if m.DeliveryProviderName() != "smtp" {
		t.Fatal("lost delivery transport")
	}
	if _, err := m.NewMessagingDelivery(nil); err == nil {
		t.Fatal("accepted a non-outbox delivery source")
	}
	provider, err := m.NewMessagingProvider(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	store := provider.(*outbox.Outbox)
	t.Cleanup(func() { _ = store.Close() })
	queue, err := m.NewMessagingDelivery(provider)
	if err != nil {
		t.Fatal(err)
	}
	if item, err := queue.ClaimDelivery(t.Context()); item != nil || err != nil {
		t.Fatal("empty outbox returned a delivery", err)
	}
	if err := store.Send(&messaging.SendInput{Subject: "subject", Body: "body", Recipients: []string{"user@example.test"}}); err != nil {
		t.Fatal(err)
	}
	item, err := queue.ClaimDelivery(t.Context())
	if err != nil || item.Subject != "subject" || item.Body != "body" || len(item.Recipients) != 1 || !item.LeaseExpires.After(time.Now()) {
		t.Fatal("delivery did not preserve leased message", err)
	}
	if err := item.Acknowledge(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := queue.ClaimDelivery(t.Context()); !errors.Is(err, outbox.ErrUnavailable) {
		t.Fatal("closed queue published a delivery", err)
	}
}
