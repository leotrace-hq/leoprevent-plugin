package wire

import "testing"

func TestCanonicalRepoDropsAnSSHHostAlias(t *testing.T) {
	cases := map[string]string{
		"github.com-seapoint/Seapoint-Finance/Seapoint": "github.com/Seapoint-Finance/Seapoint",
		"GitHub.com-Work/acme/api":                      "github.com/acme/api",
		"gitlab.com-personal/group/sub/app":             "gitlab.com/group/sub/app",
		"bitbucket.org-client_2/team/repo":              "bitbucket.org/team/repo",
		"github.com/acme/api":                           "github.com/acme/api",
		"github.com-/acme/api":                          "github.com-/acme/api",
		"github.com-evil.example.com/acme/api":          "github.com-evil.example.com/acme/api",
		"github.com-x:2222/acme/api":                    "github.com-x:2222/acme/api",
		"git.example.com-work/acme/api":                 "git.example.com-work/acme/api",
		"mygithub.com-work/acme/api":                    "mygithub.com-work/acme/api",
		"github.com-work":                               "github.com-work",
		"":                                              "",
	}
	for in, want := range cases {
		if got := CanonicalRepo(in); got != want {
			t.Errorf("CanonicalRepo(%q) = %q, want %q", in, got, want)
		}
	}
}
