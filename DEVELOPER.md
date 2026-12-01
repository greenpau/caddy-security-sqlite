# Develop the Caddy Security SQLite companion

For building Caddy and configuring SQLite, see the [user guide](USER_GUIDE.md).

## Standalone validation

Use the released host, AuthCrunch library and SQLite backend versions in
`go.mod`. Run these commands in this checkout.

```sh
GOWORK=off make ci-check
```

`make check-bundle` builds `tmp/caddy-sqlite` and checks every driver and
the SQLite management command group. Browser journeys need Node.js 24 or
later and Chrome or Chromium. Set `AUTHCRUNCH_TEST_BROWSER` when it is
installed outside a conventional location. CI uses a private Chrome profile.

For development against sibling changes, use an ignored Go workspace.

```sh
mkdir -p tmp/workspace
(
  cd tmp/workspace
  GOWORK=off go work init ../.. ../../../go-authcrunch ../../../caddy-security ../../../go-authcrunch-sqlite
)
GOWORK="$PWD/tmp/workspace/go.work" make check-bundle test-unit test-e2e
```

## Test and inspect coverage

Run `make version-check test-tools` to verify the version and pinned test tools.
`make test-unit` runs race-enabled Go unit tests. Its weighted statement
coverage target is above 95% across production packages. `make test-e2e`
runs the separately selected consumer journeys and produces its own report.
No cloud account or external database service is required.

Open `.coverage/unit/index.html` and `.coverage/e2e/index.html` for HTML
reports and inspect `summary.json`, `junit.xml`, or the raw coverage files
for local automation. GitHub Actions retains both reports for 14 days and
includes the validated version, commit and run attempt in each artifact name.
`make ci-check` also runs Go vet and the release fixtures.

## Maintainer releases

Release the storage-neutral AuthCrunch API first. Publish the compatible
Caddy Security host and Go SQLite backend before releasing the Caddy
companion. Select the released versions in the dependent `go.mod` and
refresh the sums with `GOWORK=off go mod tidy`.

Use a clean `main` checkout containing `origin/main` and run
`make release-git-check` to verify the branch and module state.
`make initial-release` publishes the first release at the committed `VERSION`.
`make release` and `make minor-release` validate and publish the next patch
or minor version with its annotated tag. `make release-push` can resume
publication of a prepared tag. GitHub Actions validates the exact tag, then
GoReleaser publishes the tagged source archive and SHA-256 checksum.

Use `make test-release` to rehearse versioning, tagging and recovery with
disposable repositories. Put GoReleaser v2.18.1 on `PATH` to exercise the
archive and checksum tests. `VERSION` is the version source and
`go tool versioned` validates its exact form.
