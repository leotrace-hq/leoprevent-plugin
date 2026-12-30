package pathgate

import (
	"strings"
	"testing"
	"unicode"
)

// secretNames has a path for every name, extension and shape IsSecretPath knows. They are written
// out, not read from the tables, so that taking one out of a table fails a test. policyPaths
// exports each in every spelling, which is how the dashboards' port and the server are tested.
var secretNames = []string{
	"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519",
	".netrc", ".pgpass", ".htpasswd", ".npmrc",
	".git-credentials", ".pypirc", ".dockerconfigjson", "credentials", ".aws/credentials", "credentials.json",
	".env", ".env.production", "prod.env",
	"server.pem", "tls.key", "cert.pfx", "store.p12", "release.keystore", "app.jks", "vault.kdbx",
	"prod.tfvars", "terraform.tfstate", "capture.har", "terraform.tfstate.backup", "prod.tfvars.json",
}

// notSecretNames are the neighbours: a name that only looks like one above, in any case.
var notSecretNames = []string{
	"id_rsa.pub", "netrc", "npmrc.md", "env.go", "ENV.ts", "Environment.ts", ".envrc", "dotenv.ts",
	"parseEnv.go", "KEY.ts", "keyboard.js", "credentials.ts", "Credentials/index.ts", ".aws/config",
	"credentials.json.md", "CREDENTIALS.JSON/handler.ts", "my-credentials", "my-credentials.json",
}

// spellings returns a path as written, in capitals and in mixed case (Id_Rsa, .Env.Production).
func spellings(p string) []string {
	start := true
	mixed := strings.Map(func(r rune) rune {
		if !unicode.IsLetter(r) {
			start = true
			return r
		}
		if start {
			start = false
			return unicode.ToUpper(r)
		}
		return r
	}, p)
	return []string{p, strings.ToUpper(p), mixed}
}

func TestIsSecretPathInAnyCase(t *testing.T) {
	for _, name := range secretNames {
		for _, p := range spellings(name) {
			for _, in := range []string{p, "deploy/" + p, `C:\work\app\` + strings.ReplaceAll(p, "/", `\`), "/home/me/app/" + p} {
				if !IsSecretPath(in) {
					t.Errorf("IsSecretPath(%q) = false: the file would leave the machine", in)
				}
			}
		}
	}
	for _, name := range notSecretNames {
		for _, p := range []string{name, "src/" + name, strings.ToUpper(name), strings.ToLower(name)} {
			if IsSecretPath(p) {
				t.Errorf("IsSecretPath(%q) = true: the file would not be reviewed", p)
			}
		}
	}
}

// A name in a table that no path above covers would go untested in the plugin, the server and the
// dashboards alike.
func TestSecretNamesCoverEveryTable(t *testing.T) {
	covered := func(match func(p string) bool) bool {
		for _, p := range secretNames {
			if match(p) {
				return true
			}
		}
		return false
	}
	for name := range secretBasenames {
		if !covered(func(p string) bool { return p == name }) {
			t.Errorf("secretNames has no row for %q", name)
		}
	}
	for _, s := range append(keys(secretExts), secretSuffixes...) {
		if !covered(func(p string) bool { return strings.HasSuffix(p, s) }) {
			t.Errorf("secretNames has no row for %q", s)
		}
	}
}
