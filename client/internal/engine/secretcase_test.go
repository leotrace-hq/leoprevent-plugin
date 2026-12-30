package engine

import (
	"strings"
	"testing"
)

// A Stop in a real repository keeps a changed secret file on the machine whatever the case of its
// name (LEO-1379): src/.ENV, deploy/PROD.ENV, keys/ID_RSA and .NPMRC used to be sent whole. Each
// spelling has its own folder, since macOS and Windows hold .env and .ENV as one file.
func TestStopNeverSendsASecretFileWhateverItsCase(t *testing.T) {
	// Arrange
	edits := []supabaseStopEdit{{path: "src/tides.go", before: "package tides\n", after: "package tides\n\nvar Highs = 2\n"}}
	for _, path := range []string{
		"a/.env", "b/.ENV", "c/.Env.Production", "d/PROD.ENV", "e/id_rsa", "f/ID_RSA", "g/Id_Ed25519",
		"h/.npmrc", "i/.NPMRC", "j/.NETRC", "k/.HtPasswd", "l/.PGPASS", "m/SERVER.PEM", "n/Prod.TfVars",
		"o/.git-credentials", "p/.GIT-CREDENTIALS", "q/.PyPiRc", "r/.DOCKERCONFIGJSON",
		"s/credentials.json", "t/Credentials.JSON", "u/.aws/credentials", "CREDENTIALS",
	} {
		edits = append(edits, supabaseStopEdit{path: path, before: "token=none\n", after: "token=INVENTED_SECRET\n"})
	}

	// Act
	got := runSupabaseGitStop(t, "", edits)

	// Assert
	if !got.called || len(got.gotChanges) != 1 || got.gotChanges[0].FilePath != "src/tides.go" {
		t.Fatalf("only the source file is sent: called=%t changes=%+v", got.called, got.gotChanges)
	}
	if strings.Contains(got.gotChanges[0].FullContent, "INVENTED_SECRET") {
		t.Fatal("a secret file's content was sent")
	}
}
