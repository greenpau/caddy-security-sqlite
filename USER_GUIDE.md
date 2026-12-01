# Caddy Security with SQLite

Build Caddy with Caddy Security and this companion. A single import registers
the SQLite adapters and their management subcommands. Choose compatible tags
of both modules for a reproducible build.

```sh
xcaddy build v2.11.9 \
  --with github.com/greenpau/caddy-security@v1.8.1 \
  --with github.com/greenpau/caddy-security-sqlite@v1.1.1 \
  --output ./caddy-sqlite

./caddy-sqlite list-modules | grep -F .sqlite
./caddy-sqlite security --help
```

| Capability | Caddy module | Global declaration inside `security` |
| --- | --- | --- |
| Password accounts | `security.identity_stores.sqlite` | `identity store sqlite NAME` |
| Application-issued HTTP login tickets | `security.identity_providers.sqlite` | `identity provider sqlite NAME` |
| API keys | `security.credential_authenticators.sqlite` | `credential authenticator sqlite NAME` |
| Configuration secrets | `security.secrets.sqlite` | `secrets sqlite NAME` |
| Notification outbox | `security.messaging.sqlite` | `messaging sqlite provider NAME` |
| Email-confirmed registration | `security.registration_workflows.sqlite` | `user registration sqlite NAME` |
| Upstream OAuth login transactions | `security.oauth_login_stores.sqlite` | `oauth login store sqlite NAME` |
| Refresh families | `security.refresh_stores.sqlite` | `token refresh store sqlite NAME` |
| Encrypted File Vault | `security.documents_stores.sqlite` | `documents store NAME` with `driver sqlite` in its block |

## Upgrade a built-in SQLite deployment

Drain the old process and back up the databases as a deployment. Build the
replacement with the companion, then check that the required module IDs appear
in `list-modules`. Keep each `path` absolute and in a private directory owned
by the Caddy service account. Keep names, realms and login settings for the
existing databases. Keep a vault's portal name, mount, and origin so the
client can decrypt its existing files. The Go user guide describes database
ownership and binding. [SQLite database migration](https://github.com/greenpau/go-authcrunch-sqlite/blob/main/USER_GUIDE.md#use-existing-databases)

The identity, OAuth, refresh, messaging, registration, ticket, secrets and
API-key declarations keep their existing SQLite driver and names. Outboxes
can name an SMTP delivery provider with `delivery NAME`. The portal must
select its registration workflow, OAuth login store, and refresh store where
configured. Run `caddy-sqlite security --help` for the secrets, API-key, and
identity database commands. Use `caddy-sqlite adapt --config Caddyfile --validate`
to verify the whole configuration before starting the replacement.

## Provision an identity database

For a fresh deployment, create the first account before starting Caddy. Put
the request in a `0600` JSON file in a `0700` directory owned by the service
account. Use the same name, realm and database path in the Caddyfile.

```json
{
  "config": {
    "name": "accounts",
    "realm": "staff",
    "path": "/var/lib/caddy/private/accounts.db"
  },
  "username": "alice",
  "email": "alice@example.com",
  "roles": ["authp/user"]
}
```

Run the following as the Caddy service account. The command prompts for and
confirms the password without echoing it.

```sh
caddy-sqlite security identity create --config /var/lib/caddy/private/alice.json
```

## File Vault

Move the old `documents api database` path into a named `documents store`
declaration. This example uses an existing vault and an existing identity store.

```caddyfile
{
	security {
		identity store sqlite accounts {
			path /var/lib/caddy/private/accounts.db
			realm staff
		}
		documents store staff-vault {
			driver sqlite
			path /var/lib/caddy/private/documents.db
		}
		authentication portal staff {
			enable identity store accounts
			crypto key sign-verify {$AUTHCRUNCH_SIGNING_KEY}
			enable documents api
			documents api store staff-vault
			documents api public origin https://auth.example.com
			documents api base path /auth
			documents api realms staff
		}
	}
}

auth.example.com {
	route /auth/* {
		authenticate with staff at /auth
	}
}
```

Native JSON declares the backend under `apps.security.documents_stores`
with `driver`, `name`, `path`, and optional `timeout` fields. The portal
selects it with `documents.store`. The timeout defaults to `5s`. For a
configured vault at the site root, use `/` as the portal mount.

## API-key authentication

Use a credential database for API requests and a password identity store for
interactive login. Add this fragment to the global `security` block. Set
`AUTHCRUNCH_SIGNING_KEY` before adapting, and attach your policy with
`authorize with service` on the protected route.

```caddyfile
credential authenticator sqlite service-keys {
    path /var/lib/caddy/private/credentials.db
    realm services
}
authorization policy service {
    crypto key verify {$AUTHCRUNCH_SIGNING_KEY}
    with api key auth portal service-keys realm services
    allow roles authp/user
    disable auth redirect
}
```

Use the same name, path and realm in a private issue document. Replace
`REPLACE_WITH_EXPIRY` with an RFC 3339 timestamp within the next 30 days.

```json
{
  "config": {
    "name": "service-keys",
    "path": "/var/lib/caddy/private/credentials.db",
    "realm": "services"
  },
  "subject": "deploy-agent",
  "email": "deploy-agent@example.com",
  "roles": ["authp/user"],
  "expires": "REPLACE_WITH_EXPIRY"
}
```

```sh
caddy-sqlite security api-key issue \
  --config /var/lib/caddy/private/issue.json \
  --output /var/lib/caddy/private/deploy-agent.key
```

Issue the first key before starting the serving adapter. The command creates a
new mode-`0600` file and refuses to overwrite a destination. Send the key in
`X-API-Key` and the selected realm in `X-Auth-Realm` over HTTPS, or use an
equivalent configured request transport. Keep credentials out of URLs and
request logs. To revoke, create a second private JSON input with the same
`config` and `"key_file": "/var/lib/caddy/private/deploy-agent.key"` as its
only other field. The running adapter sees revocation on subsequent requests.

```sh
caddy-sqlite security api-key revoke --config /var/lib/caddy/private/revoke.json
```

## Configuration secrets

Create a private provisioning document with a `config` and a `values` object.
Replace the example value with your actual signing key. Use a restrictive
umask or permissions when preparing the document.

```json
{
  "config": {
    "name": "signing",
    "path": "/var/lib/caddy/private/secrets.db",
    "record": "access"
  },
  "values": {
    "key": "replace-with-your-private-signing-key"
  }
}
```

```sh
caddy-sqlite security secrets put --config /var/lib/caddy/private/signing.json
```

Declare the manager inside `security` and use the exact record key in a
consumer. Keep the database private. Stored values are plaintext on disk.

```caddyfile
secrets sqlite signing {
    path /var/lib/caddy/private/secrets.db
    record access
}
authorization policy protected {
    crypto key verify secrets:signing:key
    validate bearer header
    allow roles authp/user
}
```

Changing the record does not change the serving snapshot. Reload successfully
to adopt the new values. Deployments using persistent root state require a
complete stop and start. To remove a record, submit a separate private JSON
file containing only `config`, and run the delete command. Remove dependent
configuration before deleting a required record.

```sh
caddy-sqlite security secrets delete --config /var/lib/caddy/private/delete-signing.json
```

## Email-confirmed registration and SMTP

Add these blocks inside `security`, alongside the previously configured
`accounts` store, and update the existing portal. The SMTP example uses a
trusted loopback relay. For a remote relay, configure authenticated TLS on
the email transport. Give the account store, pending workflow and outbox
three distinct private files.

```caddyfile
messaging email provider smtp-local {
    address 127.0.0.1:1025
    protocol smtp
    passwordless
    sender auth@example.com
}
messaging sqlite provider notifications {
    path /var/lib/caddy/private/outbox.db
    delivery smtp-local
}
user registration sqlite signup {
    path /var/lib/caddy/private/pending.db
    identity_store accounts
    realm staff
    email_provider notifications
    public_origin https://auth.example.com
    base_path /auth
}
```

In the mounted portal, add `enable user registration signup` and retain
`enable identity store accounts`. Mount the portal at `/auth` and use the
origin users actually visit. Email confirmation activates the password
account in the selected store.

The outbox stores queued mail and confirmation links on disk. Acceptance into
the queue precedes SMTP delivery. Omitting `delivery smtp-local` requires a
separate queue consumer. A crash after SMTP acceptance can cause duplicate
delivery. Preserve the outbox alongside account and enrollment databases
across a restart.

## Application-issued login tickets

Use an authenticated trusted issuer that opens the same local ticket database
using the Go ticket package. The issuer decides who can sign in and supplies
their verified subject and roles. The browser returns to Caddy with a single-use
ticket bound to its login request.

In the global `security` block, add the ticket provider, select it with
`enable identity provider application` in the portal, and mount the portal
at `/auth`.

```caddyfile
identity provider sqlite application {
    path /var/lib/caddy/private/tickets.db
    realm application
    public_origin https://auth.example.com
    issuer_url https://issuer.example.com/login
    base_path /auth
    cookie_name APP_TICKET_BINDING
}
```

Configure the HTTPS issuer and portal exactly as deployed. Exclude request
URIs and response `Location` headers from logs on Caddy, the issuer and
intermediate proxies because redirects contain login evidence. Use the Go
integration contract to build the issuer. [Ticket API](https://pkg.go.dev/github.com/greenpau/go-authcrunch-sqlite/ticket)

## Pending upstream OAuth logins

Declare a private pending-login database in the `security` block.

```caddyfile
oauth login store sqlite pending {
    path /var/lib/caddy/private/oauth-logins.db
    capacity 10000
    timeout 1s
}
```

Add `login store pending namespace deployment-a` inside the existing
`oauth identity provider` block. Preserve that provider's issuer validation,
callback and client configuration. Use identical settings and namespace for
processes sharing one local database. Pending transactions survive compatible
restart until their original expiry. Completed portal sessions and refresh
families have separate storage.

## Refresh families

Declare persistent root state and the refresh backend inside the global
`security` block. Use distinct paths for the root-state directory, account
database and refresh database.

```caddyfile
state {
    directory /var/lib/caddy/private/runtime
}
token refresh store sqlite sessions {
    path /var/lib/caddy/private/refresh.db
    max sessions 10000
    max rotations 1024
    timeout 1s
}
```

Add the following inside the portal that already enables the `staff` realm
and is mounted at `/auth`. Keep the portal's normalized limits equal to the
store's limits.

```caddyfile
token refresh {
    store sessions
    realms staff
    public origin https://auth.example.com
    base path /auth
    max sessions 10000
    max rotations 1024
}
```

Retain the root-state directory, signing configuration, identities and
refresh database together for a complete restart. Stop the current persistent
runtime before starting its replacement. Use a fresh login after an uncertain
refresh exchange.
