package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// No-result stop-loss (tier3 3.2): a task that keeps burning tokens while
// producing nothing should terminate itself cleanly.
//
// Tracking: after every settled worker run the engine compares the task's
// findings/facts/coverage counters with the previous run (agent.StopLossWindow).
// ARTEX_STOPLOSS_TURNS (default 12, 0 = disable) consecutive no-progress runs
// arm the evaluation.
//
// Decision: the evidence summary goes to a one-shot judge call on the task's
// planner-role LLM (much cheaper than a full planner round, and the judge has
// no tools — it cannot emit intents or touch the graph). Only a judge
// concurrence finalizes the task; every failure is fail-open (the task keeps
// running and the window re-arms).
//
// Guards (never stop-loss when): paused, deleting, already settling, already
// terminal, the threshold is disabled, or the task has a queued user approval
// / running intercept (intercept_pending rows with status='pending' cover both
// — a pending row lives exactly while an intercepted call waits on a human).
//
// Finalization reuses the timeout settle path (markSettling → drain in-flight
// runs → SetTaskStatusGuarded → activity record), so status/reports stay
// consistent with what the UI already understands: status=timeout (honest —
// the goals were not met) + end_reason=stoploss, mirroring the end_reason=budget
// precedent. No new task status, no migration.

const defaultStopLossTurns = 12

const (
	stopLossGuardPoll     = 15 * time.Second // re-check interval while an approval blocks the evaluation
	stopLossGuardMax      = 5 * time.Minute  // give up waiting on the guard after this; the window re-arms
	stopLossJudgeBound    = 3 * time.Minute  // hard bound on the one-shot judge call
	stopLossSummaryIntent = 200              // intents scanned for the state breakdown / recent list
	stopLossRecentList    = 8                // recent finished directions named in the summary
)

// stopLossTurnsFromEnv parses ARTEX_STOPLOSS_TURNS: unset/invalid → the
// default (12); 0 or negative disables the stop-loss entirely.
func stopLossTurnsFromEnv() int {
	raw := strings.TrimSpace(os.Getenv("ARTEX_STOPLOSS_TURNS"))
	if raw == "" {
		return defaultStopLossTurns
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		log.Printf("[stoploss] invalid ARTEX_STOPLOSS_TURNS %q, using the default %d", raw, defaultStopLossTurns)
		return defaultStopLossTurns
	}
	if n < 0 {
		return 0
	}
	return n
}

// stopLossTurns resolves (once per engine) the configured consecutive
// no-progress threshold; 0 = the stop-loss is off. Per-engine so tests can
// t.Setenv before creating their own engine.
func (e *Engine) stopLossTurns() int {
	e.stoplossOnce.Do(func() { e.stoplossTurnsN = stopLossTurnsFromEnv() })
	return e.stoplossTurnsN
}

// stopLossWindowFor returns the task's window, creating it on first use.
// Returns nil when the stop-loss is disabled, making observe a no-op.
func (e *Engine) stopLossWindowFor(taskID string) *agent.StopLossWindow {
	threshold := e.stopLossTurns()
	if threshold <= 0 {
		return nil
	}
	if v, ok := e.stoploss.Load(taskID); ok {
		return v.(*agent.StopLossWindow)
	}
	w := agent.NewStopLossWindow(threshold)
	v, loaded := e.stoploss.LoadOrStore(taskID, w)
	if loaded {
		return v.(*agent.StopLossWindow)
	}
	return w
}

// observeStopLoss feeds one settled worker run into the task's window and
// starts the stop-loss evaluation when the threshold is reached. Called from
// runIntent's completion path; the cost is two COUNT(*) queries and one
// coverage aggregate per finished intent.
func (e *Engine) observeStopLoss(t *Task, wrote agent.WriteCounts) {
	w := e.stopLossWindowFor(t.ID)
	if w == nil || t.Store == nil {
		return
	}
	// What this run wrote back is itself progress (any new finding/fact/asset
	// row) even when the counters below cannot move (e.g. coverage off).
	if wrote.Total() > 0 {
		w.Reset()
		return
	}
	findings, err := t.Store.CountByKind(db.KindFinding)
	if err != nil {
		log.Printf("[stoploss] task %s: counting findings failed: %v", t.ID, err)
		return
	}
	facts, err := t.Store.CountByKind(db.KindFact)
	if err != nil {
		log.Printf("[stoploss] task %s: counting facts failed: %v", t.ID, err)
		return
	}
	// Coverage-graph growth (tested assets). Without an asset store the
	// dimension is inert: it stays a constant 0 and never resets the window.
	coverage := 0
	if e.m != nil && e.m.assets != nil {
		if cov, err := e.m.assets.TaskCoverage(t.ExpID, t.Store.ID()); err == nil {
			coverage = cov.Tested
		} else {
			log.Printf("[stoploss] task %s: reading coverage failed: %v", t.ID, err)
		}
	}
	if w.Observe(findings, facts, coverage) {
		log.Printf("[stoploss] task %s: %d consecutive no-progress worker runs, requesting the judge", t.ID, w.TurnsCount())
		go e.evaluateStopLoss(t.ID)
	}
}

// evaluateStopLoss runs off the worker path: re-resolves the task, waits out
// the guards (a queued approval may outlive several runs), then evaluates.
// The guard waits are engine fields (defaults stopLossGuardPoll/Max) so tests
// can shrink the wait instead of sleeping through five real minutes.
func (e *Engine) evaluateStopLoss(taskID string) {
	if e.m == nil || e.m.pg == nil {
		return
	}
	guardPoll, guardMax := e.stoplossGuardPoll, e.stoplossGuardMax
	deadline := time.Now().Add(guardMax)
	for {
		t, ok := e.m.Task(taskID)
		if !ok {
			// task gone (never registered / already removed): drop the stale window
			if w := e.stopLossWindowFor(taskID); w != nil {
				w.Reset()
			}
			e.stoploss.Delete(taskID)
			return
		}
		guarded, err := e.stopLossGuarded(t)
		if err != nil {
			log.Printf("[stoploss] task %s: guard check failed: %v", taskID, err)
		}
		if guarded {
			// Never stop-loss while paused/deleting/settling/terminal, or under
			// a queued user approval / running intercept.
			if e.IsPaused(taskID) || e.IsDeleting(taskID) || e.isSettling(taskID) ||
				isTerminalStatus(e.m.TaskStatus(taskID)) {
				return
			}
			if time.Now().After(deadline) {
				if w := e.stopLossWindowFor(taskID); w != nil {
					w.Reset()
				}
				log.Printf("[stoploss] task %s: approval still pending after %s, window re-armed", taskID, guardMax)
				return
			}
			if sleepCtx(context.Background(), guardPoll) {
				return
			}
			continue
		}
		e.evaluateStopLossNow(t)
		return
	}
}

// stopLossGuarded reports whether the task must NOT be stop-lossed right now.
// The intercept_pending check covers both a queued user approval and an
// in-flight intercept: the pending row lives exactly while the intercepted
// call waits on a human decision.
func (e *Engine) stopLossGuarded(t *Task) (bool, error) {
	if e.m == nil || e.m.pg == nil {
		return true, nil
	}
	if e.IsPaused(t.ID) || e.IsDeleting(t.ID) || e.isSettling(t.ID) ||
		isTerminalStatus(e.m.TaskStatus(t.ID)) {
		return true, nil
	}
	return e.m.pg.HasPendingInterceptsForTask(t.ID)
}

// resetStopLossWindow clears the task's consecutive count (after a declined
// evaluation, a judge failure, or a guard timeout) so the next evaluation only
// happens after another full streak of no-progress runs.
func (e *Engine) resetStopLossWindow(taskID string) {
	if w := e.stopLossWindowFor(taskID); w != nil {
		w.Reset()
	}
}

// evaluateStopLossNow asks the judge and, on concurrence, finalizes the task.
func (e *Engine) evaluateStopLossNow(t *Task) {
	w := e.stopLossWindowFor(t.ID)
	if w == nil {
		return
	}
	turns := w.TurnsCount()
	prov, ok := e.stopLossJudgeProvider(t)
	if !ok || prov == nil {
		log.Printf("[stoploss] task %s: no judge provider, continuing", t.ID)
		w.Reset()
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), stopLossJudgeBound)
	defer cancel()
	verdict, err := agent.JudgeStopLoss(ctx, prov, e.stopLossSummary(t, turns))
	if err != nil {
		log.Printf("[stoploss] task %s: judge failed, continuing: %v", t.ID, err)
		w.Reset()
		return
	}
	if !verdict.StopLoss {
		log.Printf("[stoploss] task %s: judge declined: %s", t.ID, preview(verdict.Reason, 200))
		w.Reset()
		return
	}
	e.stoplossSettle(t, turns, verdict.Reason)
}

// stopLossJudgeProvider resolves the judge's one-shot provider: the task's
// planner-role LLM runtime (same task-router precedence as the planner), wired
// by the server at startup. nil = no judge available → fail-open.
func (e *Engine) stopLossJudgeProvider(t *Task) (llm.Provider, bool) {
	if e.stoplossJudge == nil {
		return nil, false
	}
	return e.stoplossJudge(t)
}

// stopLossSummary assembles the evidence the judge sees: the no-progress
// streak, what the task produced in total, and what the recent directions
// attempted. Built from exploration nodes only — never from target-controlled
// bytes (the judge is a plain Complete call without the untrusted-data framing
// the interactive agents carry).
func (e *Engine) stopLossSummary(t *Task, turns int) string {
	var b strings.Builder
	findings, _ := t.Store.CountByKind(db.KindFinding)
	facts, _ := t.Store.CountByKind(db.KindFact)
	states := map[string]int{}
	var recent []string
	if nodes, err := t.Store.ListByKind(db.KindIntent, stopLossSummaryIntent); err == nil {
		for _, n := range nodes {
			states[n.State]++
			switch n.State {
			case "done", "blocked", "exhausted":
				if len(recent) >= stopLossRecentList {
					continue
				}
				var p map[string]any
				_ = json.Unmarshal(n.Payload, &p)
				if s, _ := p["summary"].(string); strings.TrimSpace(s) != "" {
					recent = append(recent, fmt.Sprintf("#%d (%s): %s", n.ID, n.State, preview(s, 160)))
				}
			}
		}
	}
	fmt.Fprintf(&b, "No-result stop-loss review for task %s.\n", t.ID)
	fmt.Fprintf(&b, "Goal: %s\n", preview(t.Goal, 300))
	fmt.Fprintf(&b, "The last %d worker runs produced no new findings, no new facts, and no coverage growth.\n", turns)
	fmt.Fprintf(&b, "Totals: %d findings, %d facts; intents scanned: done=%d blocked=%d exhausted=%d open=%d running=%d.\n",
		findings, facts, states["done"], states["blocked"], states["exhausted"], states["open"], states["running"])
	if e.m != nil && e.m.assets != nil {
		if cov, err := e.m.assets.TaskCoverage(t.ExpID, t.Store.ID()); err == nil {
			fmt.Fprintf(&b, "Coverage: %d of %d in-scope assets tested.\n", cov.Tested, cov.Denominator)
		}
	}
	if len(recent) > 0 {
		b.WriteString("Recent finished directions (newest first):\n  - " + strings.Join(recent, "\n  - ") + "\n")
	}
	b.WriteString("\nDecide: stop the task now (stop_loss=true) or let it continue (stop_loss=false)?")
	return b.String()
}

// stoplossSettle finalizes the task through the same settle path the
// timeout/budget wrap-up uses: settle (workers stop claiming, in-flight runs
// wrap up), then the guarded terminal write (status=timeout +
// end_reason=stoploss) and the machine-generated summary as an activity
// record. The guarded write loses to a concurrent pause/delete/settle, which
// is exactly the yield order we want.
func (e *Engine) stoplossSettle(t *Task, turns int, reason string) {
	if !e.markSettling(t.ID) {
		return // a timeout/budget settle got there first; it owns the ending
	}
	log.Printf("[stoploss] task %s: judge concurred (%s), entering the settle sequence", t.ID, preview(reason, 120))
	summary := fmt.Sprintf("No-result stop-loss: %d consecutive worker runs produced no new findings, facts, or coverage growth, and the stop-loss judge concurred. What was attempted and why nothing stuck: %s", turns, reason)
	e.drainForSettle(context.Background(), t)
	if !e.beginTaskOperation(t.ID) {
		return
	}
	defer e.decInflight(t.ID)
	e.emitActivity(t, db.Activity{Worker: "system", Kind: "text", Summary: preview(summary, 2000)})
	won, err := e.m.SetTaskStatusGuarded(t.ID, "timeout", db.EndReasonStopLoss)
	switch {
	case err != nil:
		log.Printf("[stoploss] task %s: failed to settle the terminal state: %v", t.ID, err)
	case won:
		log.Printf("[stoploss] task %s: stop-loss finalize complete (status=timeout, end_reason=stoploss)", t.ID)
		e.stoploss.Delete(t.ID) // a revive must start a fresh window
	default:
		log.Printf("[stoploss] task %s: already terminal when settling, keeping the original state", t.ID)
	}
}
