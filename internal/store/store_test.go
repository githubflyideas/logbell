package store

import (
	"context"
	"testing"
	"time"

	"github.com/githubflyideas/logbell/internal/syslog"
)

// seedRuleLogs stores logs with the given raw text and matched rule names.
func seedRuleLogs(t *testing.T, logs map[string][]syslog.RuleMatch) *Store {
	t.Helper()
	s, err := Open(t.TempDir(), 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	now := time.Now()
	for raw, ms := range logs {
		s.Add(syslog.Message{Received: now, Time: now, Source: "10.0.0.1", Host: "sw1", Severity: 4, Raw: raw, Message: raw, Matches: ms})
	}
	s.Flush()
	return s
}

func rule(name string, kw ...string) syslog.RuleMatch {
	return syslog.RuleMatch{Index: 1, Rule: name, Keywords: kw}
}

func queryRaws(t *testing.T, s *Store, q LogQuery) []string {
	t.Helper()
	q.MaxSev = -1
	rows, err := s.QueryLogs(context.Background(), q)
	if err != nil {
		t.Fatalf("QueryLogs(%+v): %v", q, err)
	}
	out := []string{}
	for _, r := range rows {
		out = append(out, r.Raw)
	}
	return out
}

func wantRaws(t *testing.T, got []string, want ...string) {
	t.Helper()
	set := map[string]int{}
	for _, g := range got {
		set[g]++
	}
	ok := len(got) == len(want)
	for _, w := range want {
		if set[w] != 1 {
			ok = false
		}
	}
	if !ok {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestRuleFilterIsExactMatch(t *testing.T) {
	s := seedRuleLogs(t, map[string][]syslog.RuleMatch{
		"link changed on Gi0/1":  {rule("Port down")},
		"link changed on Gi0/2":  {rule("Port")},
		"cpu high":               {rule("CPU high"), rule("Port down")},
		"unmatched line":         nil,
		"another unmatched line": nil,
	})
	if got := queryRaws(t, s, LogQuery{Rule: "%"}); len(got) != 0 {
		t.Errorf("rule=%% returned %q, want no logs", got)
	}
	if got := queryRaws(t, s, LogQuery{Rule: "_"}); len(got) != 0 {
		t.Errorf("rule=_ returned %q, want no logs", got)
	}
	wantRaws(t, queryRaws(t, s, LogQuery{Rule: "Port"}), "link changed on Gi0/2")
	wantRaws(t, queryRaws(t, s, LogQuery{Rule: "Port down"}), "link changed on Gi0/1", "cpu high")
	wantRaws(t, queryRaws(t, s, LogQuery{Rule: "port down"})) // exact, case-sensitive name
	if got := queryRaws(t, s, LogQuery{}); len(got) != 5 {
		t.Errorf("no filter returned %d logs, want 5", len(got))
	}
}

func TestRuleFilterSpecialCharacters(t *testing.T) {
	names := []string{
		"disk_full",
		"100% cpu",
		`say "hello"`,
		`back\slash`,
		`a,b}c{d`,
		"温度<高>&",
	}
	logs := map[string][]syslog.RuleMatch{
		"plain disk full":  {rule("diskXfull")},
		"plain 100 cpu":    {rule("100 cpu")},
		"plain cpu":        {rule("cpu")},
		"keyword decoy":    {rule("other", `"rule":"disk_full"`)},
		"multi rule plain": {rule("diskXfull"), rule("cpu")},
	}
	for _, n := range names {
		logs["hit "+n] = []syslog.RuleMatch{rule(n)}
	}
	s := seedRuleLogs(t, logs)
	for _, n := range names {
		wantRaws(t, queryRaws(t, s, LogQuery{Rule: n}), "hit "+n)
	}
	// LIKE wildcards are literal: "disk_full" must not match "diskXfull".
	wantRaws(t, queryRaws(t, s, LogQuery{Rule: "disk_full"}), "hit disk_full")
	wantRaws(t, queryRaws(t, s, LogQuery{Rule: "100% cpu"}), "hit 100% cpu")
}

func TestRuleFilterInMatchesFallback(t *testing.T) {
	s := seedRuleLogs(t, map[string][]syslog.RuleMatch{
		// "neighbor" only appears in the recorded rule name, so the raw-text
		// search finds nothing and the matches fallback runs.
		"%BGP-5-ADJCHANGE: peer 10.0.0.2 Down": {rule("BGP neighbor down")},
		"Gi0/3 state changed":                  {rule("Port down", "neighbor")},
		"Gi0/4 state changed":                  {rule("Port down")},
	})
	wantRaws(t, queryRaws(t, s, LogQuery{Text: "neighbor"}), "%BGP-5-ADJCHANGE: peer 10.0.0.2 Down", "Gi0/3 state changed")
	wantRaws(t, queryRaws(t, s, LogQuery{Rule: "Port down", Text: "neighbor"}), "Gi0/3 state changed")
	wantRaws(t, queryRaws(t, s, LogQuery{Rule: "BGP neighbor down", Text: "neighbor"}), "%BGP-5-ADJCHANGE: peer 10.0.0.2 Down")
	wantRaws(t, queryRaws(t, s, LogQuery{Rule: "Port", Text: "neighbor"}))
	wantRaws(t, queryRaws(t, s, LogQuery{Rule: "%", Text: "neighbor"}))
	// Multi-token fallback path with a rule filter.
	wantRaws(t, queryRaws(t, s, LogQuery{Rule: "Port down", Text: "neighbor port"}), "Gi0/3 state changed")
	wantRaws(t, queryRaws(t, s, LogQuery{Rule: "BGP neighbor down", Text: "neighbor port"}))
}
