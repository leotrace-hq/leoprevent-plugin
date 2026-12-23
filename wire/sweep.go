package wire

const (
	MaxSweepFiles        = 40
	MaxSweepIssues       = 120
	MaxIssueFilter       = 100
	MaxSweepContextFiles = 16
	MaxSweepDisputeBytes = 4000
)

type SweepPlanRequest struct {
	Repo        string `json:"repo"`
	Masking     bool   `json:"masking,omitempty"`
	IssueLabel  string `json:"issue_label,omitempty"`
	IssueAuthor string `json:"issue_author,omitempty"`
}

type SweepPlanResponse struct {
	Connected    bool        `json:"connected"`
	Unreadable   bool        `json:"unreadable,omitempty"`
	Complete     bool        `json:"complete"`
	Files        []SweepFile `json:"files"`
	Settled      int         `json:"settled,omitempty"`
	Withheld     int         `json:"withheld,omitempty"`
	Unplaced     int         `json:"unplaced,omitempty"`
	Dependencies []SweepFile `json:"dependencies,omitempty"`
}

const (
	MaxSweepDependencyFiles    = 40
	MaxSweepDependencyPackages = 20000
	MaxSweepDependencyResolve  = 500
)

type SweepDependenciesRequest struct {
	Files []SweepDependencyFile `json:"files"`
	Meta  TurnMeta              `json:"meta"`
}

type SweepDependencyFile struct {
	Path      string              `json:"path"`
	Ecosystem string              `json:"ecosystem,omitempty"`
	Packages  []DependencyVersion `json:"packages,omitempty"`
	Unread    bool                `json:"unread,omitempty"`
}

type SweepFile struct {
	Path    string      `json:"path"`
	Issues  int         `json:"issues"`
	Secrets []SweepSpan `json:"secrets,omitempty"`
}

type SweepSpan struct {
	Start int `json:"start"`
	End   int `json:"end"`
}

type SweepRequest struct {
	ReviewID    string        `json:"review_id,omitempty"`
	Files       []ChangedFile `json:"files"`
	Masked      []string      `json:"masked,omitempty"`
	Context     []ContextFile `json:"context,omitempty"`
	ContextSent bool          `json:"context_sent,omitempty"`
	IssueLabel  string        `json:"issue_label,omitempty"`
	IssueAuthor string        `json:"issue_author,omitempty"`
	Dispute     *SweepDispute `json:"dispute,omitempty"`
	Meta        TurnMeta      `json:"meta"`
}

type SweepDispute struct {
	Issue    string `json:"issue"`
	Reason   string `json:"reason"`
	Rule     string `json:"rule,omitempty"`
	Location string `json:"location,omitempty"`
}

type SweepResponse struct {
	ReviewID     string       `json:"review_id"`
	Checked      int          `json:"checked"`
	Disputed     int          `json:"disputed"`
	Real         int          `json:"real"`
	Absent       int          `json:"absent"`
	Unjudged     int          `json:"unjudged"`
	Findings     []Finding    `json:"findings"`
	RealFindings []Finding    `json:"real_findings"`
	NeedsContext []string     `json:"needs_context,omitempty"`
	NeedsGuards  []SweepGuard `json:"needs_guards,omitempty"`
	DisputeOf    string       `json:"dispute_of,omitempty"`
	// AbsentDependencies names the dependency findings counted in Absent: the lockfile they were
	// judged against and the package. The client keeps back private packages, so it moves any
	// whose package it withheld from that file to Unjudged: missing from what was sent is not
	// missing from the code (LEO-1271).
	AbsentDependencies []SweepAbsentDependency `json:"absent_dependencies,omitempty"`
	RealDependencies   []SweepDependencyRef    `json:"real_dependencies,omitempty"`
}

type SweepDependencyRef struct {
	Rule     string `json:"rule"`
	Location string `json:"location"`
	Package  string `json:"package,omitempty"`
}

type SweepDependencyResolveRequest struct {
	ReviewID string                `json:"review_id"`
	Findings []SweepDependencyRef  `json:"findings"`
	Files    []SweepDependencyFile `json:"files"`
	Meta     TurnMeta              `json:"meta"`
}

type SweepDependencyResolveResponse struct {
	Fixed      []SweepDependencyRef `json:"fixed"`
	StillOpen  []SweepDependencyRef `json:"still_open"`
	NotChecked []SweepDependencyRef `json:"not_checked"`
}

// SweepAbsentDependency is one dependency finding a sweep judged no longer in the code.
type SweepAbsentDependency struct {
	File    string `json:"file"`
	Package string `json:"package"`
}

const (
	SweepNoticeSweep   = "sweep"
	SweepNoticePlan    = "plan"
	SweepNoticeResolve = "resolve"
	SweepNoticeIntro   = "intro"
)

type SweepNoticeRequest struct {
	Kind       string `json:"kind"`
	Complete   bool   `json:"complete,omitempty"`
	Files      int    `json:"files,omitempty"`
	Issues     int    `json:"issues,omitempty"`
	Checked    int    `json:"checked,omitempty"`
	Disputed   int    `json:"disputed,omitempty"`
	Real       int    `json:"real,omitempty"`
	Absent     int    `json:"absent,omitempty"`
	Skipped    int    `json:"skipped,omitempty"`
	Unjudged   int    `json:"unjudged,omitempty"`
	Failed     int    `json:"failed_batches,omitempty"`
	Fixed      int    `json:"fixed,omitempty"`
	StillOpen  int    `json:"still_open,omitempty"`
	Unchanged  int    `json:"unchanged,omitempty"`
	NotChecked int    `json:"not_checked,omitempty"`
	Unreadable int    `json:"unreadable,omitempty"`
	Settled    int    `json:"settled,omitempty"`
	Withheld   int    `json:"withheld,omitempty"`
	Unplaced   int    `json:"unplaced,omitempty"`

	Continued         bool `json:"continued,omitempty"`
	RemainingFiles    int  `json:"remaining_files,omitempty"`
	RemainingFindings int  `json:"remaining_findings,omitempty"`
}

type SweepNoticeResponse struct {
	Notice string `json:"notice"`
}
