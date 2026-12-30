// Package pathgate answers which paths must never be read or sent for review.
//
// It is shared rather than client-internal because BOTH modules need the same answer:
// the Stop hook reads a working tree, and the server drops the same paths from /review
// and from the repository-context scan. A second copy of this list is how a newly
// recognised secret shape comes to be refused on one path and egressed on the other,
// silently and in the direction that matters.
package pathgate

import (
	"path/filepath"
	"strings"
)

// Every name below is written in lower case and matches a file in any case: macOS and Windows
// open .ENV as .env, and a changed src/.ENV used to be sent whole (LEO-1379).

// secretBasenames are credential/secret files whose CONTENT is secrets, not code —
// never egressed for review. Matched on the file's base name.
var secretBasenames = map[string]bool{
	"id_rsa": true, "id_dsa": true, "id_ecdsa": true, "id_ed25519": true,
	".netrc": true, ".pgpass": true, ".htpasswd": true, ".npmrc": true,
	".git-credentials":  true, // git's credential store: https://user:token@host
	".pypirc":           true, // the PyPI upload password or token
	".dockerconfigjson": true, // registry logins, under the name Kubernetes gives them
	"credentials":       true, // .aws/credentials, and the store of Cargo, RubyGems and git
	// Often a Google service account key or OAuth client. It can be a test's made-up data too, and
	// skipping that costs little: a JSON file of this name has no code to review.
	"credentials.json": true,
}

// secretExts are file types that hold key / credential material.
var secretExts = map[string]bool{
	".pem": true, ".key": true, ".pfx": true, ".p12": true, ".keystore": true, ".jks": true,
	".kdbx": true, // KeePass password database
	// Credential-bearing artifacts — treated as NEVER-EGRESS (dropped before the file
	// is read or sent), not merely inert: leaking a token off the machine is worse than
	// skipping a review. .tfvars/.tfstate carry plaintext Terraform secrets; .har is an
	// HTTP capture that routinely contains auth headers, cookies, and bearer tokens.
	".tfvars": true, ".tfstate": true, ".har": true,
}

// secretSuffixes are the same Terraform secrets under a second extension, which
// filepath.Ext reads as `.backup` / `.json` and so secretExts misses. LEO-748: a pull
// request carried two `terraform.tfstate.backup` files to /review, the state Terraform
// keeps beside the live one with the same plaintext secrets in it.
var secretSuffixes = []string{".tfstate.backup", ".tfvars.json"}

// IsSecretPath reports whether a path holds secret/credential material that must NOT
// be egressed for review: private keys, .env files (and .env.<x>), and credential
// stores. The client drops these from the change set BEFORE the inert gate, so a
// secret is never sent to the cloud /review nor read for local selection. The trade
// is deliberate: a secret file is consequently NOT reviewed (we can't review what we
// refuse to read), but leaking a key off the machine is worse than missing a lint on
// a key file. Matched on base name / extension, separator-agnostic and in any case.
func IsSecretPath(p string) bool {
	base := BaseLower(p)
	// Three env-file shapes, all secret-bearing: the dotfile (.env), its suffixed
	// variants (.env.production), and the PREFIXED form (prod.env, staging.env,
	// 2.4.8.env) — a common convention that the first two rules miss. Measured in a
	// customer corpus: nine `<name>.env` files egressed for review because only the
	// dotfile shapes were matched. Their content there was benign version pinning, but
	// the name says "environment file", and that is what this function refuses to read.
	if secretBasenames[base] || IsEnvFile(base) || secretExts[filepath.Ext(base)] {
		return true
	}
	for _, s := range secretSuffixes {
		if strings.HasSuffix(base, s) {
			return true
		}
	}
	return false
}

// IsEnvFile reports whether a path's base name is an environment file: the dotfile (.env),
// its suffixed variants (.env.production) or the prefixed form (prod.env). IsSecretPath
// refuses these, and the secrets watch (LEO-912) reads them for values, so both use this
// one definition. Separator-agnostic, and any case, like the rest of this file.
func IsEnvFile(p string) bool {
	base := BaseLower(p)
	return base == ".env" || strings.HasPrefix(base, ".env.") || strings.HasSuffix(base, ".env")
}
