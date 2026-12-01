package caddyfileutil

import (
	"slices"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	cfgutil "github.com/greenpau/go-authcrunch/pkg/util/cfg"
)

func TestFlatBlockPreservesArgumentsAndNextDirective(t *testing.T) {
	d := caddyfile.NewTestDispenser("vault {\n path \"/private/vault file.db\"\n label \"}\"\n}\nnext entry")
	if !d.Next() {
		t.Fatal("missing fixture block name")
	}
	body, err := ReadFlatBlock(d, "vault")
	if err != nil || len(body) != 2 || !slices.Equal(body[0], []string{"path", "/private/vault file.db"}) || !slices.Equal(body[1], []string{"label", "}"}) {
		t.Fatalf("flat block = %v, %v", body, err)
	}
	if !d.Next() || d.Val() != "next" {
		t.Fatal("flat block consumed the following declaration")
	}
}

func TestFlatBlockRejectsMalformedBoundaries(t *testing.T) {
	for _, source := range []string{
		"vault \"{\"\n path /private\n}",
		"vault {\n nested {\n path /private\n }\n}",
		"vault {\n path \"\"\n}",
		"vault {\n path /private",
		"vault {\n path /private }\n}",
		"vault {\n path /private\n } extra",
	} {
		d := caddyfile.NewTestDispenser(source)
		d.Next()
		if _, err := ReadFlatBlock(d, "vault"); err == nil {
			t.Errorf("accepted malformed directive %q", source)
		}
	}
}

func TestDirectiveEncodingPreservesExactTokens(t *testing.T) {
	for _, value := range []string{"ordinary", "/private/vault file.db", "ends in NBSP\u00a0", "quoted \" text", "ends in tab\t"} {
		args := []string{"path", value}
		encoded := EncodeDirective(args)
		decoded, err := cfgutil.DecodeArgs(encoded)
		if err != nil || !slices.Equal(decoded, args) {
			t.Fatalf("escaped %q produced %q, %v", args, decoded, err)
		}
	}
	for _, value := range []string{" \t", "\x00", "\xff", "a\r\nb"} {
		if err := ValidateTokens([]string{"path", value}); err == nil || strings.Contains(err.Error(), value) {
			t.Fatalf("invalid value did not produce a redacted error: %v", err)
		}
	}
}
