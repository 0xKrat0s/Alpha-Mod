package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
	"github.com/google/uuid"
)

func TestConfigFromGeminiAndBaseURLNormalization(t *testing.T) {
	cases := []struct {
		in   string
		norm string
		ver  string
	}{
		{"", "", "https://generativelanguage.googleapis.com/v1beta"},
		{"https://generativelanguage.googleapis.com", "https://generativelanguage.googleapis.com", "https://generativelanguage.googleapis.com/v1beta"},
		{"https://generativelanguage.googleapis.com/v1beta/", "https://generativelanguage.googleapis.com/v1beta", "https://generativelanguage.googleapis.com/v1beta"},
		{"https://generativelanguage.googleapis.com/v1", "https://generativelanguage.googleapis.com/v1", "https://generativelanguage.googleapis.com/v1"},
		{"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-pro:generateContent", "https://generativelanguage.googleapis.com/v1beta", "https://generativelanguage.googleapis.com/v1beta"},
		{"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse", "https://generativelanguage.googleapis.com/v1beta", "https://generativelanguage.googleapis.com/v1beta"},
		{"https://proxy.example/gemini/models?pageSize=50", "https://proxy.example/gemini", "https://proxy.example/gemini/v1beta"},
		{"https://proxy.example/v1alpha", "https://proxy.example/v1alpha", "https://proxy.example/v1alpha"},
	}
	for _, tc := range cases {
		if got := NormalizeGeminiBaseURL(tc.in); got != tc.norm {
			t.Errorf("NormalizeGeminiBaseURL(%q) = %q, want %q", tc.in, got, tc.norm)
		}
		if got := GeminiBaseWithVersion(tc.in); got != tc.ver {
			t.Errorf("GeminiBaseWithVersion(%q) = %q, want %q", tc.in, got, tc.ver)
		}
	}

	c := ConfigFrom("gemini", "", "https://gw.example/v1beta/models/gemini-2.5-pro:generateContent", "AIza-test", "")
	if c.Format != FormatGemini {
		t.Fatalf("format=%v, want FormatGemini", c.Format)
	}
	if c.Model != defaultGeminiModel {
		t.Fatalf("model=%q, want %q", c.Model, defaultGeminiModel)
	}
	if c.BaseURL != "https://gw.example/v1beta" {
		t.Fatalf("base_url=%q", c.BaseURL)
	}
	if c.Provider() != "gemini" {
		t.Fatalf("Provider()=%q", c.Provider())
	}
	if !c.NeedsAPIKey() {
		t.Fatal("gemini must require an API key")
	}
	if _, err := c.NewProvider(); err != nil {
		t.Fatalf("NewProvider: %v", err)
	}
}

func TestFromEnvGemini(t *testing.T) {
	t.Setenv("ARTEX_LLM_PROVIDER", "")
	t.Setenv("ANTHROPIC_API_KEY", "")
	t.Setenv("OPENAI_API_KEY", "")
	t.Setenv("ARTEX_GEMINI_API_KEY", "AIza-artex-key")
	t.Setenv("GEMINI_API_KEY", "")
	t.Setenv("GOOGLE_API_KEY", "")
	t.Setenv("ARTEX_LLM_MODEL", "")
	t.Setenv("ARTEX_LLM_BASE_URL", "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-pro:generateContent")

	c, ok := FromEnv()
	if !ok {
		t.Fatal("FromEnv returned ok=false")
	}
	if c.Format != FormatGemini || c.Provider() != "gemini" || c.APIKey != "AIza-artex-key" {
		t.Fatalf("unexpected config: %+v", c)
	}
	if c.BaseURL != "https://generativelanguage.googleapis.com/v1beta" {
		t.Fatalf("BaseURL=%q", c.BaseURL)
	}

	// Fallback chain: ARTEX_GEMINI_API_KEY > GEMINI_API_KEY > GOOGLE_API_KEY.
	t.Setenv("ARTEX_GEMINI_API_KEY", "")
	t.Setenv("GEMINI_API_KEY", "AIza-fallback-key")
	if c, ok := FromEnv(); !ok || c.APIKey != "AIza-fallback-key" {
		t.Fatalf("GEMINI_API_KEY fallback: ok=%v key=%q", ok, c.APIKey)
	}
	t.Setenv("GEMINI_API_KEY", "")
	t.Setenv("GOOGLE_API_KEY", "AIza-google-key")
	if c, ok := FromEnv(); !ok || c.APIKey != "AIza-google-key" {
		t.Fatalf("GOOGLE_API_KEY fallback: ok=%v key=%q", ok, c.APIKey)
	}
}

func TestGeminiStreamThinkingToolCallsAndReplay(t *testing.T) {
	var requests []string
	var paths []string
	turn := 0

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-goog-api-key") != "AIza-secret" {
			t.Errorf("missing x-goog-api-key header: %q", r.Header.Get("x-goog-api-key"))
		}
		b, _ := io.ReadAll(r.Body)
		requests = append(requests, string(b))
		paths = append(paths, r.URL.RequestURI())
		turn++

		w.Header().Set("content-type", "text/event-stream")
		if turn == 1 {
			// Turn 1: thought delta + functionCall carrying thoughtSignature (no wire id)
			sse := strings.Join([]string{
				`data: {"candidates":[{"content":{"role":"model","parts":[{"text":"checking host","thought":true}]}}],"usageMetadata":{"promptTokenCount":100,"candidatesTokenCount":0,"thoughtsTokenCount":12,"cachedContentTokenCount":40}}`,
				``,
				`data: {"candidates":[{"content":{"role":"model","parts":[{"functionCall":{"name":"bash","args":{"command":"id"}},"thoughtSignature":"sig-turn-1"}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":100,"candidatesTokenCount":8,"thoughtsTokenCount":12,"cachedContentTokenCount":40}}`,
				``,
			}, "\n")
			_, _ = io.WriteString(w, sse)
			return
		}
		// Turn 2: final text reply
		sse := strings.Join([]string{
			`data: {"candidates":[{"content":{"role":"model","parts":[{"text":"uid=0(root)"}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":150,"candidatesTokenCount":5,"thoughtsTokenCount":0}}`,
			``,
		}, "\n")
		_, _ = io.WriteString(w, sse)
	}))
	defer srv.Close()

	cfg := ConfigFrom("gemini", "models/gemini-2.5-pro", srv.URL, "AIza-secret", "")
	cfg.ThinkingType = "enabled"
	cfg.ReasoningEffort = "medium"
	prov, err := cfg.NewProvider()
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}

	req1 := llm.CompletionRequest{
		System:   []string{"sys part 1", "sys part 2"},
		Messages: []llm.Message{llm.UserText("who am i?")},
		Tools: []llm.ToolSchema{{
			Name:        "bash",
			Description: "run shell",
			InputSchema: map[string]any{
				"$schema":              "https://json-schema.org/draft/2020-12/schema",
				"type":                 "object",
				"additionalProperties": false,
				"properties": map[string]any{
					"command": map[string]any{"type": "string", "description": "cmd", "format": "uri"},
				},
				"required": []string{"command", "nonexistent"},
			},
		}, {
			Name:        "noop",
			Description: "no params",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		}},
		MaxTokens: 2048,
	}

	ctx, capt := llmrec.NewCapture(context.Background())
	acc := llm.NewAccumulator()
	for ev, err := range prov.Stream(ctx, req1) {
		if err != nil {
			t.Fatalf("turn 1 stream: %v", err)
		}
		acc.Add(ev)
	}
	if paths[0] != "/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse" {
		t.Fatalf("turn 1 path=%q", paths[0])
	}
	if capt.RawRequest() != requests[0] {
		t.Fatalf("llmrec capture mismatch:\ngot:  %s\nwant: %s", capt.RawRequest(), requests[0])
	}
	if acc.StopReason != "tool_use" {
		t.Fatalf("turn 1 stop=%q, want tool_use", acc.StopReason)
	}
	if acc.Usage.InputTokens != 100 || acc.Usage.OutputTokens != 20 || acc.Usage.CacheReadTokens != 40 {
		t.Fatalf("turn 1 usage=%+v, want in=100 out=20 cache=40", acc.Usage)
	}

	msg1 := acc.Message()
	uses := msg1.ToolUses()
	if len(uses) != 1 || uses[0].Name != "bash" || string(uses[0].Input) != `{"command":"id"}` {
		t.Fatalf("unexpected tool uses: %+v", uses)
	}
	if !strings.HasPrefix(uses[0].ID, syntheticGeminiCallPrefix) {
		t.Fatalf("expected synthetic id, got %q", uses[0].ID)
	}
	// The fork adaptation: SEToolUseSignature lands the signature on the
	// tool_use block itself, so transcripts carry it verbatim across turns.
	if uses[0].ThoughtSignature != "sig-turn-1" {
		t.Fatalf("tool_use block ThoughtSignature=%q, want sig-turn-1", uses[0].ThoughtSignature)
	}

	// Verify turn 1 wire body: systemInstruction, sanitized tools, thinkingBudget for 2.5
	var wire1 map[string]any
	if err := json.Unmarshal([]byte(requests[0]), &wire1); err != nil {
		t.Fatal(err)
	}
	gc := wire1["generationConfig"].(map[string]any)
	if gc["maxOutputTokens"].(float64) != 2048 {
		t.Fatalf("maxOutputTokens=%v", gc["maxOutputTokens"])
	}
	tc := gc["thinkingConfig"].(map[string]any)
	if tc["includeThoughts"] != true || tc["thinkingBudget"].(float64) != 8192 {
		t.Fatalf("thinkingConfig=%v", tc)
	}
	tools := wire1["tools"].([]any)[0].(map[string]any)["functionDeclarations"].([]any)
	bashDecl := tools[0].(map[string]any)
	bashParams := bashDecl["parameters"].(map[string]any)
	if _, bad := bashParams["additionalProperties"]; bad {
		t.Fatal("additionalProperties was not stripped")
	}
	if _, bad := bashParams["$schema"]; bad {
		t.Fatal("$schema was not stripped")
	}
	cmdProp := bashParams["properties"].(map[string]any)["command"].(map[string]any)
	if _, bad := cmdProp["format"]; bad {
		t.Fatal("unsupported string format 'uri' was not stripped")
	}
	if reqFields := bashParams["required"].([]any); len(reqFields) != 1 || reqFields[0] != "command" {
		t.Fatalf("required=%v, want [command]", reqFields)
	}
	noopDecl := tools[1].(map[string]any)
	if _, hasParams := noopDecl["parameters"]; hasParams {
		t.Fatalf("zero-arg tool should omit parameters, got %v", noopDecl["parameters"])
	}

	// Turn 2: rebuild a fresh provider (simulating restart / transcript resume)
	// and verify thoughtSignature is still replayed via the tool_use block's
	// ThoughtSignature, and functionResponse carries the matched tool name "bash".
	prov2, err := cfg.NewProvider()
	if err != nil {
		t.Fatalf("NewProvider 2: %v", err)
	}
	req2 := llm.CompletionRequest{
		System: req1.System,
		Messages: []llm.Message{
			llm.UserText("who am i?"),
			msg1,
			{Role: llm.RoleUser, Content: []llm.ContentBlock{
				llm.ToolResultText(uses[0].ID, "uid=0(root)", false),
			}},
		},
	}
	acc2 := llm.NewAccumulator()
	for ev, err := range prov2.Stream(context.Background(), req2) {
		if err != nil {
			t.Fatalf("turn 2 stream: %v", err)
		}
		acc2.Add(ev)
	}
	if acc2.StopReason != "end_turn" || acc2.Message().Text() != "uid=0(root)" {
		t.Fatalf("turn 2 stop=%q text=%q", acc2.StopReason, acc2.Message().Text())
	}

	var wire2 geminiReq
	if err := json.Unmarshal([]byte(requests[1]), &wire2); err != nil {
		t.Fatal(err)
	}
	if len(wire2.Contents) != 3 {
		t.Fatalf("contents len=%d, want 3", len(wire2.Contents))
	}
	modelPart := wire2.Contents[1].Parts[0]
	if modelPart.FunctionCall == nil || modelPart.FunctionCall.Name != "bash" || modelPart.ThoughtSignature != "sig-turn-1" {
		t.Fatalf("model turn functionCall mismatch: %+v", modelPart)
	}
	if modelPart.FunctionCall.ID != "" {
		t.Fatalf("synthetic ID should not be sent on wire, got %q", modelPart.FunctionCall.ID)
	}
	userRespPart := wire2.Contents[2].Parts[0]
	if userRespPart.FunctionResponse == nil || userRespPart.FunctionResponse.Name != "bash" || userRespPart.FunctionResponse.Response["output"] != "uid=0(root)" {
		t.Fatalf("functionResponse mismatch: %+v", userRespPart)
	}
}

func TestGeminiCompleteAndThoughtSignatureCacheWithoutThoughtText(t *testing.T) {
	var seen []geminiReq
	turn := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body geminiReq
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode request: %v", err)
		}
		seen = append(seen, body)
		turn++
		w.Header().Set("content-type", "application/json")
		if turn == 1 {
			// Gemini 3 style: functionCall carries wire id + thoughtSignature, NO thought text part.
			_, _ = io.WriteString(w, `{"candidates":[{"content":{"role":"model","parts":[{"functionCall":{"id":"fc_99","name":"lookup","args":{"k":"v"}},"thoughtSignature":"enc-sig-99"}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":50,"candidatesTokenCount":10}}`)
			return
		}
		_, _ = io.WriteString(w, `{"candidates":[{"content":{"role":"model","parts":[{"text":"done"}]},"finishReason":"MAX_TOKENS"}],"usageMetadata":{"promptTokenCount":80,"candidatesTokenCount":15}}`)
	}))
	defer srv.Close()

	cfg := ConfigFrom("gemini", "gemini-3-pro", srv.URL, "AIza-test", "")
	cfg.ReasoningEffort = "high"
	prov, err := cfg.NewProvider()
	if err != nil {
		t.Fatal(err)
	}

	msg1, stop1, usage1, err := prov.Complete(context.Background(), llm.CompletionRequest{
		Messages: []llm.Message{llm.UserText("run")},
	})
	if err != nil {
		t.Fatalf("Complete 1: %v", err)
	}
	if stop1 != "tool_use" || usage1.InputTokens != 50 || usage1.OutputTokens != 10 {
		t.Fatalf("stop=%q usage=%+v", stop1, usage1)
	}
	if seen[0].GenerationConfig == nil || seen[0].GenerationConfig.ThinkingConfig == nil || seen[0].GenerationConfig.ThinkingConfig.ThinkingLevel != "high" {
		t.Fatalf("expected thinkingLevel=high for gemini-3, got %+v", seen[0].GenerationConfig)
	}
	uses := msg1.ToolUses()
	if len(uses) != 1 || uses[0].ThoughtSignature != "enc-sig-99" {
		t.Fatalf("expected block-level thoughtSignature, got %+v", uses)
	}

	msg2, stop2, _, err := prov.Complete(context.Background(), llm.CompletionRequest{
		Messages: []llm.Message{
			llm.UserText("run"),
			msg1,
			{Role: llm.RoleUser, Content: []llm.ContentBlock{llm.ToolResultText("fc_99", "err text", true)}},
		},
		Thinking: "disabled", // compaction / judge override must suppress thinkingConfig
	})
	if err != nil {
		t.Fatalf("Complete 2: %v", err)
	}
	if stop2 != "max_tokens" || msg2.Text() != "done" {
		t.Fatalf("stop=%q text=%q", stop2, msg2.Text())
	}
	if seen[1].GenerationConfig != nil && seen[1].GenerationConfig.ThinkingConfig != nil {
		t.Fatalf("Thinking=disabled override must suppress thinkingConfig, got %+v", seen[1].GenerationConfig.ThinkingConfig)
	}
	fcPart := seen[1].Contents[1].Parts[0]
	if fcPart.ThoughtSignature != "enc-sig-99" || fcPart.FunctionCall.ID != "fc_99" {
		t.Fatalf("expected thoughtSignature and wire ID replayed, got %+v", fcPart)
	}
	frPart := seen[1].Contents[2].Parts[0]
	if frPart.FunctionResponse.ID != "fc_99" || frPart.FunctionResponse.Response["error"] != "err text" {
		t.Fatalf("expected error functionResponse with matching ID, got %+v", frPart)
	}
}

func TestGeminiSignatureCacheEvictionAtCap(t *testing.T) {
	gp, err := newGeminiProvider(Config{Model: "gemini-2.5-pro"}, http.DefaultClient)
	if err != nil {
		t.Fatal(err)
	}
	if gp.sigCache == nil {
		t.Fatal("sig cache not initialized")
	}
	// Fill to exactly the cap: every entry present.
	for i := 0; i < geminiSigCacheMax; i++ {
		gp.rememberSignature(fmt.Sprintf("call-%d", i), fmt.Sprintf("sig-%d", i))
	}
	if len(gp.sigCache) != geminiSigCacheMax || len(gp.sigOrder) != geminiSigCacheMax {
		t.Fatalf("cache size=%d order=%d, want %d", len(gp.sigCache), len(gp.sigOrder), geminiSigCacheMax)
	}
	if got := gp.lookupSignature("call-0"); got != "sig-0" {
		t.Fatalf("call-0 = %q, want sig-0", got)
	}
	// One more entry evicts the oldest (call-0) and admits the newest.
	gp.rememberSignature("call-2048", "sig-2048")
	if len(gp.sigCache) != geminiSigCacheMax {
		t.Fatalf("cache grew past cap: %d", len(gp.sigCache))
	}
	if got := gp.lookupSignature("call-0"); got != "" {
		t.Fatalf("oldest entry survived eviction: %q", got)
	}
	if got := gp.lookupSignature("call-1"); got != "sig-1" {
		t.Fatalf("call-1 = %q, want sig-1", got)
	}
	if got := gp.lookupSignature("call-2048"); got != "sig-2048" {
		t.Fatalf("call-2048 = %q, want sig-2048", got)
	}
	// Empty inputs are ignored (no cache churn).
	gp.rememberSignature("", "sig-x")
	gp.rememberSignature("call-y", "")
	if _, exists := gp.sigCache["call-y"]; exists {
		t.Fatal("empty signature was cached")
	}
}

// TestGeminiRetry429PreservesSignatureState drives a stream through one plain
// 429 (transient rate limit — must be retried inside doRequest) before the
// real response. The retried round-trip must still deliver the thought
// signature, and the provider's signature cache must hold it so a follow-up
// turn whose block-level signature was stripped still replays it on the wire.
func TestGeminiRetry429PreservesSignatureState(t *testing.T) {
	var requests []string
	turn := 0
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		requests = append(requests, string(b))
		turn++
		n := turn
		mu.Unlock()
		if n == 1 {
			w.Header().Set("content-type", "application/json")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = io.WriteString(w, `{"error":{"code":429,"message":"Rate exceeded. Too many requests. retry in a moment","status":"RESOURCE_EXHAUSTED"}}`)
			return
		}
		w.Header().Set("content-type", "text/event-stream")
		sse := strings.Join([]string{
			`data: {"candidates":[{"content":{"role":"model","parts":[{"functionCall":{"name":"bash","args":{"command":"id"}},"thoughtSignature":"sig-after-429"}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":10,"candidatesTokenCount":4}}`,
			``,
		}, "\n")
		_, _ = io.WriteString(w, sse)
	}))
	defer srv.Close()

	cfg := ConfigFrom("gemini", "gemini-2.5-pro", srv.URL, "AIza-secret", "")
	cfg.Retry.ConnectInterval = time.Millisecond
	gp, err := newGeminiProvider(cfg, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	prov := llm.Provider(gp)

	acc := llm.NewAccumulator()
	for ev, err := range prov.Stream(context.Background(), llm.CompletionRequest{
		Messages: []llm.Message{llm.UserText("who am i?")},
	}) {
		if err != nil {
			t.Fatalf("stream: %v", err)
		}
		acc.Add(ev)
	}
	mu.Lock()
	nRequests := len(requests)
	mu.Unlock()
	if nRequests != 2 {
		t.Fatalf("requests=%d, want 2 (429 retried once)", nRequests)
	}
	msg1 := acc.Message()
	uses := msg1.ToolUses()
	if len(uses) != 1 || uses[0].ThoughtSignature != "sig-after-429" {
		t.Fatalf("post-retry signature lost: %+v", uses)
	}

	// Simulate a history that lost the block-level signature: the LRU cache is
	// the only remaining carrier for this provider instance.
	stripped := msg1
	stripped.Content = append([]llm.ContentBlock(nil), msg1.Content...)
	for i := range stripped.Content {
		if stripped.Content[i].Type == llm.BlockToolUse {
			stripped.Content[i].ThoughtSignature = ""
		}
	}
	turn = 0
	mu.Lock()
	requests = requests[:0]
	mu.Unlock()
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		requests = append(requests, string(b))
		mu.Unlock()
		w.Header().Set("content-type", "application/json")
		_, _ = io.WriteString(w, `{"candidates":[{"content":{"role":"model","parts":[{"text":"ok"}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":5,"candidatesTokenCount":1}}`)
	}))
	defer srv2.Close()
	// The SAME provider instance (same LRU cache), speaking to a new fake: the
	// cached signature must ride the replayed functionCall part even though the
	// block-level value was stripped from the history.
	provCached := &geminiProvider{
		cfg:      ConfigFrom("gemini", "gemini-2.5-pro", srv2.URL, "AIza-secret", ""),
		client:   srv2.Client(),
		baseURL:  GeminiBaseWithVersion(srv2.URL),
		model:    "gemini-2.5-pro",
		sigCache: gp.sigCache,
		sigOrder: gp.sigOrder,
	}
	if _, _, _, err := provCached.Complete(context.Background(), llm.CompletionRequest{
		Messages: []llm.Message{
			llm.UserText("who am i?"),
			stripped,
			{Role: llm.RoleUser, Content: []llm.ContentBlock{llm.ToolResultText(uses[0].ID, "uid=0", false)}},
		},
	}); err != nil {
		t.Fatalf("replay Complete: %v", err)
	}
	mu.Lock()
	wire := requests[0]
	mu.Unlock()
	var replay geminiReq
	if err := json.Unmarshal([]byte(wire), &replay); err != nil {
		t.Fatal(err)
	}
	var fc *geminiPart
	for _, c := range replay.Contents {
		for i := range c.Parts {
			if c.Parts[i].FunctionCall != nil {
				fc = &c.Parts[i]
			}
		}
	}
	if fc == nil || fc.ThoughtSignature != "sig-after-429" {
		t.Fatalf("cached signature not replayed after 429: %+v", fc)
	}
}

func TestGeminiTestConnectionAndQuota429(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1beta/models/gemini-2.5-flash:generateContent" {
			w.Header().Set("content-type", "application/json")
			_, _ = io.WriteString(w, `{"candidates":[{"content":{"role":"model","parts":[{"text":"OK"}]},"finishReason":"STOP"}]}`)
			return
		}
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, `{"error":{"code":429,"message":"You exceeded your current quota, please check your plan and billing details.","status":"RESOURCE_EXHAUSTED"}}`)
	}))
	defer srv.Close()

	// Non-streaming TestConnection
	cfg := ConfigFrom("gemini", "gemini-2.5-flash", srv.URL, "AIza-test", "")
	cfg.Stream = false
	lat, reply, err := TestConnection(context.Background(), cfg)
	if err != nil {
		t.Fatalf("TestConnection: %v", err)
	}
	if lat < 0 || strings.TrimSpace(reply) != "OK" {
		t.Fatalf("lat=%v reply=%q", lat, reply)
	}

	// Quota-exhausted 429 must be normalized to 402 and fail immediately without retries
	quotaCfg := ConfigFrom("gemini", "gemini-2.5-pro", srv.URL, "AIza-test", "")
	quotaCfg.Retry.ConnectInterval = time.Millisecond
	prov, err := quotaCfg.NewProvider()
	if err != nil {
		t.Fatal(err)
	}
	_, _, _, err = prov.Complete(context.Background(), llm.CompletionRequest{Messages: []llm.Message{llm.UserText("hi")}})
	if err == nil || !strings.Contains(err.Error(), "status 402") {
		t.Fatalf("expected 402 normalized quota error, got %v", err)
	}
}

// TestGeminiLLMRecMeteringRows verifies the llmrec Recorder meters the native
// Gemini provider exactly like the built-in ones: one llm_usage row per
// stream with the Gemini usageMetadata numbers. Requires ARTEX_PG_DSN.
func TestGeminiLLMRecMeteringRows(t *testing.T) {
	dsn := os.Getenv("ARTEX_PG_DSN")
	if dsn == "" {
		t.Skip("ARTEX_PG_DSN not set")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("content-type", "text/event-stream")
		sse := strings.Join([]string{
			`data: {"candidates":[{"content":{"role":"model","parts":[{"text":"metered"}]}}],"usageMetadata":{"promptTokenCount":111,"candidatesTokenCount":22,"thoughtsTokenCount":3,"cachedContentTokenCount":9}}`,
			``,
			`data: {"candidates":[{"content":{"role":"model","parts":[{"text":"!"}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":111,"candidatesTokenCount":25,"thoughtsTokenCount":3,"cachedContentTokenCount":9}}`,
			``,
		}, "\n")
		_, _ = io.WriteString(w, sse)
	}))
	defer srv.Close()

	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()

	cfg := ConfigFrom("gemini", "gemini-2.5-pro", srv.URL, "AIza-test", "")
	prov, err := cfg.NewProvider()
	if err != nil {
		t.Fatal(err)
	}
	profile := "gemini-metering-" + uuid.NewString()
	recorder := llmrec.Wrap(prov, pg, "gemini-2.5-pro", profile, "", "", func() bool { return false })
	ctx := transcript.WithSessionID(context.Background(), "exp0-worker-gemtest")
	for ev, err := range recorder.Stream(ctx, llm.CompletionRequest{Messages: []llm.Message{llm.UserText("hi")}}) {
		if err != nil {
			t.Fatalf("metered stream: %v", err)
		}
		_ = ev
	}
	var count, input, output int
	var status string
	if err := pg.QueryRow(`SELECT count(*),max(input_tokens),max(output_tokens),max(status) FROM llm_usage WHERE profile_name=$1`, profile).
		Scan(&count, &input, &output, &status); err != nil {
		t.Fatal(err)
	}
	_, _ = pg.Exec(`DELETE FROM llm_usage WHERE profile_name=$1`, profile)
	// Output = candidatesTokenCount + thoughtsTokenCount (25 + 3).
	if count != 1 || input != 111 || output != 28 || status != "ok" {
		t.Fatalf("metering row: count=%d in=%d out=%d status=%q, want 1/111/28/ok", count, input, output, status)
	}
}

func TestSanitizeGeminiSchemaEdgeCases(t *testing.T) {
	raw := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"nullable_arr": map[string]any{
				"type": []any{"string", "null"},
			},
			"nullable_anyof": map[string]any{
				"description": "opt int",
				"anyOf": []any{
					map[string]any{"type": "integer", "format": "int64"},
					map[string]any{"type": "null"},
				},
			},
			"bare_array": map[string]any{
				"type": "array",
			},
			"const_field": map[string]any{
				"const": "fixed",
			},
		},
	}
	got := sanitizeGeminiTopSchema(raw)
	props := got["properties"].(map[string]any)

	na := props["nullable_arr"].(map[string]any)
	if na["type"] != "string" || na["nullable"] != true {
		t.Fatalf("nullable_arr=%v", na)
	}
	ao := props["nullable_anyof"].(map[string]any)
	if ao["type"] != "integer" || ao["format"] != "int64" || ao["nullable"] != true || ao["description"] != "opt int" {
		t.Fatalf("nullable_anyof=%v", ao)
	}
	ba := props["bare_array"].(map[string]any)
	if items, ok := ba["items"].(map[string]any); !ok || items["type"] != "string" {
		t.Fatalf("bare_array=%v", ba)
	}
	cf := props["const_field"].(map[string]any)
	if cf["type"] != "string" || len(cf["enum"].([]string)) != 1 || cf["enum"].([]string)[0] != "fixed" {
		t.Fatalf("const_field=%v", cf)
	}
}
