# Repository Guidelines

This module owns Caddy adapter registration, Caddyfile and native configuration,
runtime factory handoff, and SQLite administrative commands. Backend behavior
and database schemas belong to the separate Go SQLite module.

Use [sqlite-companion](.codex/skills/sqlite-companion/SKILL.md) to maintain SQLite adapter, CLI, lifecycle and test behavior.
Use [skill-authoring](.codex/skills/skill-authoring/SKILL.md) to create, route, or validate local skills.
Use [source-code-management](.codex/skills/source-code-management/SKILL.md) to prepare commit messages.

The adapters were extracted from Caddy Security v1.7.0, commit
`3225a2b426889e4e1abe5101ee6261a50af8b47f`. Use the
[host integration guidance](https://github.com/greenpau/caddy-security/blob/v1.8.1/.codex/skills/coding-directives/references/host-plugins.md)
for the released host contract. Use [DEVELOPER.md](DEVELOPER.md) for build, test and
release procedures and [USER_GUIDE.md](USER_GUIDE.md) for configuration.
