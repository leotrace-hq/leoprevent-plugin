package wire

import "strings"

var aliasedHosts = []string{"github.com", "gitlab.com", "bitbucket.org"}

func CanonicalRepo(repo string) string {
	host, rest, ok := strings.Cut(repo, "/")
	if !ok {
		return repo
	}
	lower := strings.ToLower(host)
	for _, h := range aliasedHosts {
		alias, found := strings.CutPrefix(lower, h+"-")
		if found && alias != "" && !strings.ContainsAny(alias, ".:") {
			return h + "/" + rest
		}
	}
	return repo
}
