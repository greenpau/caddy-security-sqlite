// Package sqlite registers the SQLite companions for Caddy Security.
package sqlite

import (
	"github.com/greenpau/caddy-security"
	_ "github.com/greenpau/caddy-security-sqlite/plugins/credential-authenticators-sqlite"
	_ "github.com/greenpau/caddy-security-sqlite/plugins/documents-storage-sqlite"
	_ "github.com/greenpau/caddy-security-sqlite/plugins/identity-providers-sqlite"
	_ "github.com/greenpau/caddy-security-sqlite/plugins/identity-stores-sqlite"
	_ "github.com/greenpau/caddy-security-sqlite/plugins/messaging-sqlite"
	_ "github.com/greenpau/caddy-security-sqlite/plugins/oauth-login-storage-sqlite"
	_ "github.com/greenpau/caddy-security-sqlite/plugins/registration-workflows-sqlite"
	_ "github.com/greenpau/caddy-security-sqlite/plugins/secrets-sqlite"
	_ "github.com/greenpau/caddy-security-sqlite/plugins/session-and-refresh-storage-sqlite"
	"github.com/spf13/cobra"
)

func init() {
	security.RegisterSecurityCommands(func(command *cobra.Command) {
		addSecuritySecretsCommands(command)
		addSecurityAPIKeyCommands(command)
		addSecurityIdentityCommands(command)
	})
}
