---
name: sqlite-companion
description: Maintain SQLite Caddy module registration, directive adaptation, factory ownership, storage namespace declarations, and management commands.
---

# SQLite Caddy companion

The bundle imports all driver families in `plugin.go`. Keep `sqlite` module
IDs in their owning Caddy Security namespaces. Register the existing SQLite
management commands through the host command hook. Adapt Caddyfile statements
through the matching backend parser and preserve quoting, block boundaries and
literal input validation. Keep database layout and queries in the Go backend.

Factories prepare detached descriptors before opening. File-backed factories
declare the primary and ancillary files so the host can reject namespace
overlap across modules, persistent state and reloads. Attach only the selected
identity or outbox handles to registration. Keep the outbox worker borrowed
and stop it before closing the queue. File Vault uses `documents store NAME`
with `driver sqlite` and the portal chooses `documents api store NAME`. The
host constructs the runtime during startup and the portal closes the handle.

Check adaptation, native JSON loading, failed setup, ownership, shutdown and
configuration replacement. Test signed browser traffic with real TLS, private
SQLite files and a loopback SMTP recipient. Run the bundle, unit, E2E, and
release checks in the [developer guide](../../../DEVELOPER.md).
Qualify releases with `GOWORK=off` and the published module versions in
`go.mod`. The bundled Caddy binary must record those versions without
replacements in its build metadata.

Keep the `USER_GUIDE.md` examples in sync with the real adapter grammar.
Adapt each changed fragment in its global or portal scope using the bundled
Caddy binary. Test command documents with a private temporary directory and
synthetic values. The SQLite key, secrets and identity commands share the
host's private provisioning helpers. A failed result write after successful
mutation reports the failure without undoing the private record.

For any file namespace, `StorageFile` returns the normalized opening path
and a detached sibling-suffix list. Compatible peers use the same nonempty
format/settings identifier and sidecar set. Include effective limits for OAuth
login storage and refresh storage; keep credentials outside these identifiers.
Test the declared file against existing inode aliases before live construction.

Assembled acceptance provisions real SQLite resources. Keep the TLS checks
for secret snapshot reload and API-key revocation, trusted ticket issuance and
single use, SMTP confirmation and account login, OAuth callback completion
after restart, refresh rotation and replay, and File Vault recovery through
Chrome. Keep backend transaction fault tests in the Go repository and host
lifetime tests in Caddy Security.
