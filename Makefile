COVERAGE_DIR ?= .coverage
TEST_TIMEOUT ?= 15m
TEST_PARALLELISM ?= 2

.PHONY: test test-unit test-e2e test-tools test-release version version-check ci-check check-bundle initial-release release minor-release release-git-check release-push release-verify

test: test-unit

test-tools:
	@go tool tested version
	@go tool versioned -version

version version-check:
	@test -f VERSION && test ! -L VERSION && \
		version=$$(go tool versioned) && \
		printf '%s\n' "$$version" | grep -Eq '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$$' && \
		printf '%s\n' "$$version" | cmp -s VERSION - && printf '%s\n' "$$version"

test-unit:
	@packages=$$(go list -mod=readonly ./...) && \
		production=$$(printf '%s\n' "$$packages" | awk '!/\/internal\/caddyfiletest$$/' | paste -sd ',' -) && \
		test -n "$$production" && \
		go tool tested run --output-dir "$(COVERAGE_DIR)/unit" \
			--title "caddy-security-sqlite unit tests" --minimum-coverage 95.000001 \
			-- -mod=readonly -race -count=1 -p "$(TEST_PARALLELISM)" -timeout "$(TEST_TIMEOUT)" \
			-coverpkg "$$production" -skip 'E2E|Browser' ./...

test-e2e:
	@packages=$$(go list -mod=readonly ./...) && \
		production=$$(printf '%s\n' "$$packages" | awk '!/\/internal\/caddyfiletest$$/' | paste -sd ',' -) && \
		test -n "$$production" && \
		go tool tested run --output-dir "$(COVERAGE_DIR)/e2e" --title "caddy-security-sqlite end-to-end tests" \
			-- -mod=readonly -race -count=1 -p "$(TEST_PARALLELISM)" -timeout "$(TEST_TIMEOUT)" \
			-coverpkg "$$production" -run 'E2E|Browser' ./...

test-release:
	python3 scripts/test_release.py

ci-check: version-check
	$(MAKE) test-release
	go vet -mod=readonly ./...
	$(MAKE) test-unit
	$(MAKE) test-e2e
	$(MAKE) check-bundle

check-bundle:
	@mkdir -p tmp
	CGO_ENABLED=0 go build -mod=readonly -trimpath -o tmp/caddy-sqlite ./testdata/caddy
	@modules=$$(tmp/caddy-sqlite list-modules) && \
		for category in credential_authenticators documents_stores identity_stores identity_providers messaging oauth_login_stores refresh_stores registration_workflows secrets; do \
			module="security.$$category.sqlite"; \
			printf '%s\n' "$$modules" | grep -Fx "$$module" || exit 1; \
		done
	@tmp/caddy-sqlite security --help

# Publication targets create and atomically push only the selected release.
release-git-check:
	@bash scripts/release.sh check

initial-release:
	@bash scripts/release.sh initial

release:
	@bash scripts/release.sh patch

minor-release:
	@bash scripts/release.sh minor

release-push:
	@bash scripts/release.sh push

release-verify:
	@bash scripts/release.sh verify
