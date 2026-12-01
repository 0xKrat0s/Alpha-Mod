package server

import (
	"context"
	"errors"
	"iter"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// ARTEX_STOPLOSS_TURNS: unset → default 12; 0/negative → disabled; valid →
// as-is; garbage → default (never a silent disable).
func TestStopLossTurnsFromEnv(t *testing.T) {
	cases := []struct {
		raw  string
		want int
	}{
		{"", defaultStopLossTurns},
		{"0", 0},
		{"-3", 0},
		{"5", 5},
		{"12", 12},
		{" 7 ", 7},
		{"abc", defaultStopLossTurns},
		{"1.5", defaultStopLossTurns},
	}
	for _, c := range cases {
		t.Setenv("ARTEX_STOPLOSS_TURNS", c.raw)
		if got := stopLossTurnsFromEnv(); got != c.want {
			t.Fatalf("ARTEX_STOPLOSS_TURNS=%q: got %d, want %d", c.raw, got, c.want)
		}
	}
}

// stoplossJudgeFake is a canned one-shot judge provider.
type stoplossJudgeFake struct {
	body string
	err  error
}

func (p *stoplossJudgeFake) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		yield(llm.StreamEvent{}, errors.New("not implemented"))
	}
}

func (p *stoplossJudgeFake) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	if p.err != nil {
		return llm.Message{}, "", llm.Usage{}, p.err
	}
	return llm.UserText(p.body), "stop", llm.Usage{}, nil
}

func concurringJudge(reason string) llm.Provider {
	return &stoplossJudgeFake{body: `{"stop_loss": true, "reason": "` + reason + `"}`}
}

func decliningJudge(reason string) llm.Provider {
	return &stoplossJudgeFake{body: `{"stop_loss": false, "reason": "` + reason + `"}`}
}

// observeStopLoss drives the window from real store counters: no-progress runs
// stack up to the threshold, a write-back resets the streak, and a threshold
// trip with no judge wired is fail-open (no settle, window reset).
func TestObserveStopLossWindow(t *testing.T) {
	t.Setenv("ARTEX_STOPLOSS_TURNS", "3")
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	expID, err := m.pg.CreateExploration("stoploss window", "prove the window counts")
	if err != nil {
		t.Fatal(err)
	}
	store := m.pg.Exploration(expID)
	task := &Task{ID: strconv.FormatInt(expID, 10), ExpID: expID, Store: store, Goal: "prove the window counts"}
	e := NewEngine(m)

	w := e.stopLossWindowFor(task.ID)
	if w == nil || w.Disabled() {
		t.Fatal("threshold 3 must arm a window")
	}
	e.observeStopLoss(task, agent.WriteCounts{}) // seeds the baseline
	e.observeStopLoss(task, agent.WriteCounts{}) // the first counting no-progress run
	if w.TurnsCount() != 1 {
		t.Fatalf("Turns=%d after seeding + one empty run, want 1", w.TurnsCount())
	}
	// a run that wrote back resets the streak (also bumps the facts counter)
	if _, err := store.AddNode(pgdb.KindFact, map[string]any{"summary": "found the foothold"}, 1, "confirmed", "worker", nil); err != nil {
		t.Fatal(err)
	}
	e.observeStopLoss(task, agent.WriteCounts{Facts: 1})
	if w.TurnsCount() != 0 {
		t.Fatalf("a write-back must reset the window, Turns=%d", w.TurnsCount())
	}
	// re-stack to the threshold. The first observe after the write-back only
	// re-seeds the new baseline (facts=1 now), so three MORE empty runs are
	// needed: the third one arms the evaluation; with no judge wired it must
	// fail open — window reset, task NOT settled.
	e.observeStopLoss(task, agent.WriteCounts{}) // re-seeds the baseline
	e.observeStopLoss(task, agent.WriteCounts{})
	if w.TurnsCount() != 1 {
		t.Fatalf("Turns=%d after re-stacking, want 1", w.TurnsCount())
	}
	e.observeStopLoss(task, agent.WriteCounts{})
	if w.TurnsCount() != 2 {
		t.Fatalf("Turns=%d, want 2", w.TurnsCount())
	}
	e.observeStopLoss(task, agent.WriteCounts{}) // third consecutive → trigger
	// the evaluation runs on its own goroutine; the task handle is not
	// registered with the Manager here, so the stale window is dropped —
	// wait for that instead of racing it.
	deadline := time.Now().Add(2 * time.Second)
	for w.TurnsCount() != 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if w.TurnsCount() != 0 {
		t.Fatalf("the failed evaluation must reset the window, Turns=%d", w.TurnsCount())
	}
	if e.isSettling(task.ID) {
		t.Fatal("a failed evaluation must not settle the task")
	}
}

// A judge refusal also fails open; a concurrence settles the task into
// status=timeout + end_reason=stoploss through the guarded settle path.
func TestStopLossEvaluateAndSettle(t *testing.T) {
	t.Setenv("ARTEX_STOPLOSS_TURNS", "2")
	s, _, _ := trafficEvidenceServer(t)
	m := s.m
	task, err := m.CreateTask("stoploss settle", "end a futile task cleanly", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	id, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteTask(id) })
	if _, err := m.pg.Exec(`UPDATE tasks SET status='running' WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	tt, ok := m.Task(task.ID)
	if !ok {
		t.Fatal("task handle missing")
	}

	// declining judge: no settle
	e := NewEngine(m)
	e.SetStoplossJudge(func(*Task) (llm.Provider, bool) { return decliningJudge("coverage grew last turn"), true })
	e.evaluateStopLossNow(tt)
	if e.isSettling(task.ID) {
		t.Fatal("a declined stop-loss must not settle")
	}

	// concurring judge: guarded settle to timeout + stoploss
	e2 := NewEngine(m)
	e2.SetStoplossJudge(func(*Task) (llm.Provider, bool) {
		return concurringJudge("every direction repeats; the goal is unreachable"), true
	})
	e2.evaluateStopLossNow(tt)
	if !e2.isSettling(task.ID) {
		t.Fatal("a concurrence must settle the task")
	}
	var status, endReason string
	if err := m.pg.QueryRow(`SELECT status, end_reason FROM tasks WHERE id=$1`, id).Scan(&status, &endReason); err != nil {
		t.Fatal(err)
	}
	if status != "timeout" || endReason != pgdb.EndReasonStopLoss {
		t.Fatalf("terminal state = %s / %q, want timeout / stoploss", status, endReason)
	}
	// the machine-generated summary landed as an activity record
	acts, _, err := m.pg.Exploration(tt.ExpID).ActivityList(nil, 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, a := range acts {
		if strings.Contains(a.Summary, "No-result stop-loss") {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("the stop-loss summary activity was not emitted")
	}
}

// The guard: a pending approval row freezes the evaluation (no judge call, no
// settle); once it resolves, the same evaluation path proceeds.
func TestStopLossGuardSkipsPendingApproval(t *testing.T) {
	t.Setenv("ARTEX_STOPLOSS_TURNS", "2")
	s, _, _ := trafficEvidenceServer(t)
	m := s.m
	task, err := m.CreateTask("stoploss guard", "never stop under an approval", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	id, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteTask(id) })
	if _, err := m.pg.Exec(`UPDATE tasks SET status='running' WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	asked := false
	e := NewEngine(m)
	e.stoplossGuardPoll, e.stoplossGuardMax = 20*time.Millisecond, 150*time.Millisecond
	e.SetStoplossJudge(func(*Task) (llm.Provider, bool) { asked = true; return concurringJudge("would finalize"), true })
	if _, err := m.pg.CreateInterceptPending(0, 0, task.ID, "worker", "Bash", []byte(`{}`), "unit test"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`UPDATE intercept_pending SET status='allowed' WHERE task_id=$1`, task.ID) })
	e.evaluateStopLoss(task.ID)
	if asked {
		t.Fatal("the judge must not be called while an approval is pending")
	}
	if e.isSettling(task.ID) {
		t.Fatal("the task must not settle while an approval is pending")
	}
	pending, err := m.pg.HasPendingInterceptsForTask(task.ID)
	if err != nil || !pending {
		t.Fatalf("pending row missing: %v %v", pending, err)
	}
	if _, err := m.pg.Exec(`UPDATE intercept_pending SET status='allowed' WHERE task_id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	e2 := NewEngine(m)
	e2.SetStoplossJudge(func(*Task) (llm.Provider, bool) { return concurringJudge("approval resolved"), true })
	e2.evaluateStopLoss(task.ID)
	if !e2.isSettling(task.ID) {
		t.Fatal("after the approval resolved, the evaluation must proceed")
	}
}
