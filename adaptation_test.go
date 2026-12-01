package sqlite

import (
	"testing"

	"github.com/greenpau/caddy-security-sqlite/internal/caddyfiletest"
)

func TestSQLiteAdaptationFixtures(t *testing.T) {
	caddyfiletest.Run(t, "testdata/caddyfile_adapt")
}
