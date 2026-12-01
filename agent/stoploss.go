package agent

// No-result stop-loss (tier3 3.2): a task that keeps burning tokens while
// producing nothing should terminate itself cleanly. This file holds the two
// store-independent pieces so both stay unit-testable without a database or a
// real provider:
//
//   - StopLossWindow: the rolling per-task window of consecutive no-progress
//     worker turns (zero new findings, zero new facts/evidence rows, no
//     coverage-graph growth). The engine feeds it the task's counters after
//     every settled worker run; any movement resets the count.
//   - JudgeStopLoss / ParseStopLossVerdict: the one-shot LLM judge that reads
//     the evidence summary and decides whether the task should finalize.
//     Deliberately a plain provider Complete (same shape as the Compactor's
//     compress call), not a full planner round: the decision must be cheap,
//     and a judge concurrence is required before anything terminal happens.

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"

	"github.com/Autumn-27/norma/llm"
)

// StopLossWindow counts consecutive no-progress observations for one task.
// A progress observation (any counter moved — in either direction: a finding
// relabeled false_positive is also graph movement) resets the count; the very
// first Observe only seeds the baselines. Threshold <= 0 disables the window
// entirely. Safe for concurrent use: workers settle in parallel.
type StopLossWindow struct {
	mu        sync.Mutex
	Threshold int // consecutive no-progress turns required to trigger; <=0 = off
	Turns     int // current consecutive no-progress count
	seeded    bool
	findings  int
	facts     int
	coverage  int
}

// NewStopLossWindow builds a window; threshold <= 0 yields a disabled window.
func NewStopLossWindow(threshold int) *StopLossWindow {
	return &StopLossWindow{Threshold: threshold}
}

// Disabled reports whether this window can never trigger (nil or threshold<=0).
func (w *StopLossWindow) Disabled() bool { return w == nil || w.Threshold <= 0 }

// Reset clears the consecutive count (after an evaluation, or when a task
// revives so the next run starts a fresh window).
func (w *StopLossWindow) Reset() {
	if w == nil {
		return
	}
	w.mu.Lock()
	w.Turns = 0
	w.mu.Unlock()
}

// Observe records one worker-turn result from the task's current totals.
// Returns true exactly when the threshold is reached on this turn.
func (w *StopLossWindow) Observe(findings, facts, coverage int) bool {
	if w.Disabled() {
		return false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.seeded || findings != w.findings || facts != w.facts || coverage != w.coverage {
		w.seeded = true
		w.findings, w.facts, w.coverage = findings, facts, coverage
		w.Turns = 0
		return false
	}
	w.Turns++
	return w.Turns >= w.Threshold
}

// TurnsCount returns the current consecutive no-progress count under the
// window lock (safe for the evaluator goroutine racing the worker path).
func (w *StopLossWindow) TurnsCount() int {
	if w == nil {
		return 0
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.Turns
}

// StopLossVerdict is the judge's decision.
type StopLossVerdict struct {
	StopLoss bool   `json:"stop_loss"`
	Reason   string `json:"reason"`
}

// stopLossJudgeSystem is the stop-loss judge's system prompt. The judge sees
// only a server-assembled evidence summary (no tools, no graph access), so the
// untrusted-data framing of the interactive agents is not needed here; the
// summary is built from exploration nodes, never from target-controlled bytes.
const stopLossJudgeSystem = `You are the stop-loss judge of an authorized penetration-testing platform. The exploration engine hands you the evidence summary of a task whose recent worker runs have repeatedly produced nothing new. Decide whether the task should stop itself now ("stop-loss") or keep exploring.

Respond with ONE JSON object and nothing else:
{"stop_loss": <true|false>, "reason": "<one or two sentences>"}

Rules:
- stop_loss=true only when the summary shows sustained, recent futility: several consecutive no-progress turns, no direction implied by the facts that plausibly advances the goal, and the goal clearly not being approached. Doubt means false.
- stop_loss=false when anything suggests the next runs could plausibly produce progress (fresh surface discovered, intermittent growth, failures that look transient rather than futile).
- reason states concretely what was attempted and why it led nowhere (when true), or why continuing is justified (when false).`

// JudgeStopLoss runs the one-shot judge call on the given provider. The caller
// passes the task's planner-role LLM runtime; a judge failure is a no-op for
// the engine (fail-open: the task keeps running), never a terminal state.
func JudgeStopLoss(ctx context.Context, prov llm.Provider, summary string) (StopLossVerdict, error) {
	if prov == nil {
		return StopLossVerdict{}, fmt.Errorf("stop-loss judge: no provider")
	}
	req := llm.CompletionRequest{
		System:    []string{stopLossJudgeSystem},
		Messages:  []llm.Message{llm.UserText(summary)},
		MaxTokens: 400,
	}
	msg, _, _, err := prov.Complete(ctx, req)
	if err != nil {
		return StopLossVerdict{}, fmt.Errorf("stop-loss judge call failed: %w", err)
	}
	body := strings.TrimSpace(msg.Text())
	if body == "" {
		return StopLossVerdict{}, fmt.Errorf("stop-loss judge returned an empty body")
	}
	return ParseStopLossVerdict(body), nil
}

// ParseStopLossVerdict extracts the JSON verdict from a model reply, tolerating
// code fences or prose around it. Anything unparseable is a "no" with a
// reason, so a malformed reply can never finalize a task.
func ParseStopLossVerdict(body string) StopLossVerdict {
	start := strings.Index(body, "{")
	end := strings.LastIndex(body, "}")
	if start < 0 || end <= start {
		return StopLossVerdict{Reason: "judge reply was not JSON; treated as no concurrence"}
	}
	var v StopLossVerdict
	if err := json.Unmarshal([]byte(body[start:end+1]), &v); err != nil {
		return StopLossVerdict{Reason: "judge reply was not valid JSON; treated as no concurrence"}
	}
	if strings.TrimSpace(v.Reason) == "" {
		v.Reason = "no reason given"
	}
	return v
}
