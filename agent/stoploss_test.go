package agent

import (
	"context"
	"errors"
	"iter"
	"sync"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

func TestStopLossWindowSeedsBaselineWithoutCounting(t *testing.T) {
	w := NewStopLossWindow(2)
	// first observe only seeds: existing findings must not count as a turn
	if w.Observe(5, 10, 3) {
		t.Fatal("seeding observe must not trigger")
	}
	if w.Turns != 0 {
		t.Fatalf("Turns=%d after seeding, want 0", w.Turns)
	}
}

func TestStopLossWindowTriggersAfterConsecutiveNoProgress(t *testing.T) {
	w := NewStopLossWindow(3)
	w.Observe(0, 0, 0)
	for i := 1; i <= 2; i++ {
		if w.Observe(0, 0, 0) {
			t.Fatalf("triggered early at turn %d", i)
		}
	}
	if !w.Observe(0, 0, 0) {
		t.Fatal("expected trigger on the 3rd consecutive no-progress turn")
	}
	if w.Turns != 3 {
		t.Fatalf("Turns=%d, want 3", w.Turns)
	}
}

func TestStopLossWindowAnyMovementResets(t *testing.T) {
	w := NewStopLossWindow(2)
	w.Observe(0, 0, 0) // seeds the baseline
	w.Observe(0, 0, 0)
	if !w.Observe(0, 0, 0) {
		t.Fatal("two no-progress turns after seeding must trigger at threshold 2")
	}
	// new findings = progress: resets, returns false
	if w.Observe(1, 0, 0) {
		t.Fatal("progress must not trigger and must reset the count")
	}
	if w.Turns != 0 {
		t.Fatalf("Turns=%d after progress, want 0", w.Turns)
	}
	// a following no-progress turn starts from 1 again, not 2
	if w.Observe(1, 0, 0) {
		t.Fatal("count must restart after progress")
	}
	// a counter moving DOWN is also movement (finding relabeled false_positive)
	if w.Observe(0, 0, 0) {
		t.Fatal("a decrease is movement and must reset the window")
	}
	if w.Turns != 0 {
		t.Fatalf("Turns=%d after a decrease, want 0", w.Turns)
	}
}

func TestStopLossWindowDisabled(t *testing.T) {
	w := NewStopLossWindow(0)
	for i := 0; i < 100; i++ {
		if w.Observe(0, 0, 0) {
			t.Fatal("a disabled window must never trigger")
		}
	}
	var nilw *StopLossWindow
	if !nilw.Disabled() {
		t.Fatal("nil window must report disabled")
	}
	nilw.Reset() // must not panic
}

func TestStopLossWindowConcurrent(t *testing.T) {
	w := NewStopLossWindow(1000)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				w.Observe(0, 0, 0)
			}
		}()
	}
	wg.Wait()
	// the very first observe only seeds the baseline, so 400 observes count 399
	if w.Turns != 399 {
		t.Fatalf("Turns=%d, want 399 (first observe only seeds)", w.Turns)
	}
}

// fakeProvider is a canned llm.Provider for judge tests.
type stoplossFakeProvider struct {
	body string
	err  error

	mu  sync.Mutex
	req llm.CompletionRequest
}

func (p *stoplossFakeProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		yield(llm.StreamEvent{}, errors.New("not implemented"))
	}
}

func (p *stoplossFakeProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.mu.Lock()
	p.req = req
	p.mu.Unlock()
	if p.err != nil {
		return llm.Message{}, "", llm.Usage{}, p.err
	}
	return llm.UserText(p.body), "stop", llm.Usage{}, nil
}

func TestJudgeStopLossConcurs(t *testing.T) {
	prov := &stoplossFakeProvider{body: "```json\n{\"stop_loss\": true, \"reason\": \"12 turns, no new facts; goal unreachable with current directions\"}\n```"}
	v, err := JudgeStopLoss(context.Background(), prov, "summary")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !v.StopLoss {
		t.Fatalf("expected concurrence, got %+v", v)
	}
	if v.Reason == "" {
		t.Fatal("reason must survive parsing")
	}
	if prov.req.Messages[0].Text() != "summary" {
		t.Fatalf("judge must send the summary verbatim, got %q", prov.req.Messages[0].Text())
	}
}

func TestJudgeStopLossRejects(t *testing.T) {
	prov := &stoplossFakeProvider{body: `{"stop_loss": false, "reason": "coverage grew last turn"}`}
	v, err := JudgeStopLoss(context.Background(), prov, "summary")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if v.StopLoss {
		t.Fatalf("expected refusal, got %+v", v)
	}
}

func TestJudgeStopLossErrors(t *testing.T) {
	if _, err := JudgeStopLoss(context.Background(), nil, "s"); err == nil {
		t.Fatal("nil provider must error")
	}
	prov := &stoplossFakeProvider{err: errors.New("boom")}
	if _, err := JudgeStopLoss(context.Background(), prov, "s"); err == nil {
		t.Fatal("provider error must propagate")
	}
	prov = &stoplossFakeProvider{body: "   "}
	if _, err := JudgeStopLoss(context.Background(), prov, "s"); err == nil {
		t.Fatal("empty body must error")
	}
}

func TestParseStopLossVerdictMalformedIsNo(t *testing.T) {
	for _, body := range []string{"no json here", `{broken`, ""} {
		v := ParseStopLossVerdict(body)
		if v.StopLoss {
			t.Fatalf("malformed reply %q must parse as no, got %+v", body, v)
		}
		if v.Reason == "" {
			t.Fatalf("malformed reply %q must carry a reason", body)
		}
	}
	// prose-wrapped JSON still parses
	v := ParseStopLossVerdict(`The verdict: {"stop_loss":true,"reason":"futile"} — done.`)
	if !v.StopLoss || v.Reason != "futile" {
		t.Fatalf("wrapped JSON mis-parsed: %+v", v)
	}
	// empty reason gets the placeholder, an explicit verdict is still honored
	v = ParseStopLossVerdict(`{"stop_loss": true, "reason": ""}`)
	if !v.StopLoss || v.Reason == "" {
		t.Fatalf("empty-reason handling broke: %+v", v)
	}
}
