package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// fakeMailTM is an httptest stand-in for the mail.tm API: enough of the
// surface the tools touch — domains, accounts, token, messages list, one
// message — to run the create → inbox → read flow end to end offline.
type fakeMailTM struct {
	srv       *httptest.Server
	passwords map[string]string // address → password it was created with
	msgCount  atomic.Int32      // /messages fetches (poll politeness)
	tokCount  atomic.Int32      // /token fetches
	hasMail   atomic.Bool       // flip to true to deliver the verification mail
	deliverAt atomic.Int32      // deliver the mail on the Nth /messages fetch (0 = immediately)
}

func newFakeMailTM(t *testing.T) *fakeMailTM {
	t.Helper()
	f := &fakeMailTM{passwords: map[string]string{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/domains", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"hydra:member":[{"domain":"inbox.test"}]}`)
	})
	mux.HandleFunc("/accounts", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ Address, Password string }
		_ = json.NewDecoder(r.Body).Decode(&in)
		if in.Address == "" || in.Password == "" {
			w.WriteHeader(http.StatusUnprocessableEntity)
			fmt.Fprint(w, `{"message":"bad input"}`)
			return
		}
		f.passwords[in.Address] = in.Password
		w.WriteHeader(http.StatusCreated)
		fmt.Fprintf(w, `{"id":"acc-%d","address":%q}`, len(f.passwords), in.Address)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ Address, Password string }
		_ = json.NewDecoder(r.Body).Decode(&in)
		f.tokCount.Add(1)
		if pw, ok := f.passwords[in.Address]; !ok || pw != in.Password {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		fmt.Fprint(w, `{"token":"jwt-test","id":"acc-1"}`)
	})
	mux.HandleFunc("/messages", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer jwt-test" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		f.msgCount.Add(1)
		n := int(f.msgCount.Load())
		if !f.hasMail.Load() || (f.deliverAt.Load() > 0 && n < int(f.deliverAt.Load())) {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"hydra:member":[]}`)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"hydra:member":[{`+
			`"id":"/messages/42","from":{"address":"no-reply@target.example","name":"Target"},`+
			`"subject":"Verify your email","intro":"Your verification code is 482913.",`+
			`"createdAt":"2026-12-03T10:00:00Z"}]}`)
	})
	mux.HandleFunc("/messages/", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer jwt-test" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		id := strings.TrimPrefix(r.URL.Path, "/messages/")
		if id != "42" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		fmt.Fprint(w, `{"id":"/messages/42","from":{"address":"no-reply@target.example"},`+
			`"subject":"Verify your email",`+
			`"text":"Welcome!\n\nYour verification code is 482913. It expires in 10 minutes.\nOrder 1234567 shipped; invoice 99.\n\nConfirm here: https://target.example/verify?token=abc123\nUnsubscribe: https://target.example/u",`+
			`"html":["<p>Your verification code is <b>482913</b>.</p><a href=\"https://target.example/verify?token=abc123\">Confirm</a>"]}`)
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

// pinBase points the client at the fake for the duration of the test.
func pinBase(t *testing.T, url string) {
	t.Helper()
	old, oldPoll := tempmailBaseURL, tempmailPollInterval
	tempmailBaseURL = url
	t.Cleanup(func() { tempmailBaseURL, tempmailPollInterval = old, oldPoll })
}

func newTempmailToolSet(t *testing.T) *ToolSet {
	t.Helper()
	tempmailBoxes = &tempmailStore{boxes: map[int64][]*tempMailbox{}} // fresh store per test
	ts := NewToolSet(nil, "worker-test")
	ts.SetTaskID(7)
	t.Cleanup(func() { tempmailBoxes = &tempmailStore{boxes: map[int64][]*tempMailbox{}} })
	return ts
}

func mustCreate(t *testing.T, ts *ToolSet, in string) map[string]any {
	t.Helper()
	res, err := ts.tempmailCreateTool().Call(context.Background(), json.RawMessage(in), nil)
	if err != nil {
		t.Fatalf("tempmail_create: unexpected harness error: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("tempmail_create: unreadable result %q: %v", res.Flatten(), err)
	}
	return out
}

func mustInbox(t *testing.T, ts *ToolSet, in string) map[string]any {
	t.Helper()
	res, err := ts.tempmailInboxTool().Call(context.Background(), json.RawMessage(in), nil)
	if err != nil {
		t.Fatalf("tempmail_inbox: unexpected harness error: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("tempmail_inbox: unreadable result %q: %v", res.Flatten(), err)
	}
	return out
}

// The happy path: create → inbox with the OTP mail → read; extraction rules
// hold, the password never leaves the store.
func TestTempmailCreateInboxRead(t *testing.T) {
	f := newFakeMailTM(t)
	pinBase(t, f.srv.URL)
	f.hasMail.Store(true)
	ts := newTempmailToolSet(t)

	out := mustCreate(t, ts, `{}`)
	addr, _ := out["address"].(string)
	if !strings.HasSuffix(addr, "@inbox.test") {
		t.Fatalf("create: address %q, want a @inbox.test address", addr)
	}
	if existed, _ := out["existed"].(bool); existed {
		t.Fatalf("create: existed=true on a fresh task")
	}
	// The password never appears in the output.
	for _, pw := range f.passwords {
		if res, _ := json.Marshal(out); strings.Contains(string(res), pw) {
			t.Fatalf("create: output leaks the mailbox password")
		}
	}

	in := mustInbox(t, ts, `{}`)
	if n, _ := in["count"].(float64); n != 1 {
		t.Fatalf("inbox: count %v, want 1", in["count"])
	}
	if codes := codesOf(t, in["otp_codes"]); len(codes) != 1 || codes[0] != "482913" {
		t.Fatalf("inbox: otp_codes %v, want [482913]", in["otp_codes"])
	}
	links := linksOf(t, in["verification_links"])
	if len(links) != 0 {
		t.Fatalf("inbox: intro-only message should have no verification_links, got %v", links)
	}

	res, err := ts.tempmailReadTool().Call(context.Background(), json.RawMessage(`{"id":"42"}`), nil)
	if err != nil {
		t.Fatalf("tempmail_read: unexpected harness error: %v", err)
	}
	var full map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &full); err != nil {
		t.Fatalf("tempmail_read: unreadable result %q: %v", res.Flatten(), err)
	}
	if got := codesOf(t, full["otp_codes"]); len(got) != 1 || got[0] != "482913" {
		t.Fatalf("read: otp_codes %v, want [482913]", full["otp_codes"])
	}
	wantLink := "https://target.example/verify?token=abc123"
	if got := linksOf(t, full["verification_links"]); len(got) != 1 || got[0] != wantLink {
		t.Fatalf("read: verification_links %v, want [%s]", full["verification_links"], wantLink)
	}
	if text, _ := full["text"].(string); !strings.Contains(text, "verification code is 482913") {
		t.Fatalf("read: body text %q misses the OTP sentence", text)
	}
}

// One mailbox per task: a second create returns the same address; force mints
// a new one; the inbox reads the newest.
func TestTempmailCreateOnePerTaskAndForce(t *testing.T) {
	f := newFakeMailTM(t)
	pinBase(t, f.srv.URL)
	f.hasMail.Store(true)
	ts := newTempmailToolSet(t)

	first := mustCreate(t, ts, `{}`)
	again := mustCreate(t, ts, `{}`)
	if first["address"] != again["address"] {
		t.Fatalf("second create: address %v, want the same mailbox %v", again["address"], first["address"])
	}
	if existed, _ := again["existed"].(bool); !existed {
		t.Fatalf("second create: existed=false, want true")
	}
	forced := mustCreate(t, ts, `{"force":true}`)
	if forced["address"] == first["address"] {
		t.Fatalf("force create: address %v, want a new mailbox", forced["address"])
	}
	// The inbox lists the NEW mailbox only (its welcome mail here is empty).
	f.hasMail.Store(false)
	in := mustInbox(t, ts, `{}`)
	if n, _ := in["count"].(float64); n != 0 {
		t.Fatalf("inbox after force: count %v, want 0 (new mailbox is empty)", in["count"])
	}
	if a, _ := in["address"].(string); a != forced["address"] {
		t.Fatalf("inbox after force: reads %s, want %s", a, forced["address"])
	}
}

// wait_seconds polls until the mail arrives instead of returning at once.
func TestTempmailInboxWaitDelivers(t *testing.T) {
	f := newFakeMailTM(t)
	pinBase(t, f.srv.URL)
	tempmailPollInterval = 20 * time.Millisecond
	ts := newTempmailToolSet(t)
	mustCreate(t, ts, `{}`)
	// The mail appears on the 3rd /messages fetch.
	f.deliverAt.Store(3)
	f.hasMail.Store(true)

	start := time.Now()
	in := mustInbox(t, ts, `{"wait_seconds":5}`)
	if elapsed := time.Since(start); elapsed > 4*time.Second {
		t.Fatalf("wait: took %v, the fake polls in 20ms — unbounded sleep?", elapsed)
	}
	if n, _ := in["count"].(float64); n != 1 {
		t.Fatalf("wait: count %v, want 1 after delivery", in["count"])
	}
	if got := f.msgCount.Load(); got < 3 {
		t.Fatalf("wait: %d /messages fetches, want at least the 3 until delivery", got)
	}
}

// The timeout path: no mail, the wait is bounded and the result stays empty.
func TestTempmailInboxWaitTimesOut(t *testing.T) {
	f := newFakeMailTM(t)
	pinBase(t, f.srv.URL)
	tempmailPollInterval = 50 * time.Millisecond
	ts := newTempmailToolSet(t)
	mustCreate(t, ts, `{}`)

	start := time.Now()
	in := mustInbox(t, ts, `{"wait_seconds":1}`)
	elapsed := time.Since(start)
	if elapsed < 900*time.Millisecond {
		t.Fatalf("timeout: returned after %v, want the full 1s wait", elapsed)
	}
	if elapsed > 5*time.Second {
		t.Fatalf("timeout: waited %v, want ~1s (bounded)", elapsed)
	}
	if n, _ := in["count"].(float64); n != 0 {
		t.Fatalf("timeout: count %v, want 0", in["count"])
	}
}

// Guardrails: no task context refuses; no mailbox refuses; the inbox never
// returns before its first fetch fails loudly on an API error.
func TestTempmailGuards(t *testing.T) {
	f := newFakeMailTM(t)
	pinBase(t, f.srv.URL)

	// No task context: create refuses (in-memory state is per task).
	ts := NewToolSet(nil, "worker-test")
	res, err := ts.tempmailCreateTool().Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatalf("create without task: unexpected harness error: %v", err)
	}
	if !strings.Contains(res.Flatten(), "requires a task context") {
		t.Fatalf("create without task: %q, want a task-context refusal", res.Flatten())
	}

	// Task set but no mailbox yet: inbox and read refuse.
	ts2 := newTempmailToolSet(t)
	for _, tc := range []struct {
		name string
		call func() (string, error)
	}{
		{"inbox", func() (string, error) {
			r, e := ts2.tempmailInboxTool().Call(context.Background(), json.RawMessage(`{}`), nil)
			return r.Flatten(), e
		}},
		{"read", func() (string, error) {
			r, e := ts2.tempmailReadTool().Call(context.Background(), json.RawMessage(`{"id":"42"}`), nil)
			return r.Flatten(), e
		}},
	} {
		res, err := tc.call()
		if err != nil {
			t.Fatalf("%s: unexpected harness error: %v", tc.name, err)
		}
		if !strings.Contains(res, "tempmail_create first") {
			t.Fatalf("%s without mailbox: %q, want a create-first refusal", tc.name, res)
		}
	}

	// A 500 from the provider surfaces as a tool error, not a panic or a
	// silently-empty result.
	ts3 := newTempmailToolSet(t)
	broken := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		fmt.Fprint(w, `{"message":"boom"}`)
	}))
	t.Cleanup(broken.Close)
	pinBase(t, broken.URL)
	res, err = ts3.tempmailCreateTool().Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatalf("create on broken provider: unexpected harness error: %v", err)
	}
	if !strings.Contains(res.Flatten(), "tempmail_create failed") {
		t.Fatalf("create on broken provider: %q, want a tool error", res.Flatten())
	}
}

// Extraction rules: standalone 4-8 digit runs near a keyword only.
func TestExtractOTPCodes(t *testing.T) {
	for _, tc := range []struct {
		text string
		want []string
	}{
		{"Your verification code is 482913.", []string{"482913"}},
		{"OTP: 0042", []string{"0042"}},
		{"please confirm 99112233 to finish", []string{"99112233"}},
		{"Your code is 4829130", []string{"4829130"}},                                            // 7 digits still a code
		{"Order 1234567 shipped; invoice 99.", nil},                                              // no keyword nearby
		{"Code 123456789 was sent", nil},                                                         // 9-digit run is not standalone 4-8
		{"totally unrelated mail with 42 apples and 1234567890123 ids", nil},                     // short/long runs
		{"code 1111 and code 1111", []string{"1111"}},                                            // deduplicated
		{"Your login code is 448822.\nThe order 987654 arrived separately.", []string{"448822"}}, // other lines untouched
		{"Your code:\n482913", []string{"482913"}},                                               // keyword line, code on the short next line
		{"Your code:\nYour order 987654 shipped today, invoice 441122", nil},                     // next line too long/unrelated
	} {
		got := extractOTPCodes(tc.text)
		if len(got) != len(tc.want) {
			t.Fatalf("extractOTPCodes(%q) = %v, want %v", tc.text, got, tc.want)
		}
		for i := range got {
			if got[i] != tc.want[i] {
				t.Fatalf("extractOTPCodes(%q) = %v, want %v", tc.text, got, tc.want)
			}
		}
	}
}

// Verification links: only URLs naming a verification action.
func TestExtractVerificationLinks(t *testing.T) {
	for _, tc := range []struct {
		text string
		want []string
	}{
		{"Confirm: https://t.example/verify?token=abc https://t.example/u", []string{"https://t.example/verify?token=abc"}},
		{"Activate: https://t.example/activate?id=9.", []string{"https://t.example/activate?id=9"}},
		{"Reset here https://t.example/reset/xyz", []string{"https://t.example/reset/xyz"}},
		{"Read the blog https://t.example/blog/post-1", nil},
		{"ftp://t.example/verify", nil},
		{"confirm https://t.example/v?verify=1 and https://t.example/w?verify=2", []string{"https://t.example/v?verify=1", "https://t.example/w?verify=2"}},
	} {
		got := extractVerificationLinks(tc.text)
		if len(got) != len(tc.want) {
			t.Fatalf("links(%q) = %v, want %v", tc.text, got, tc.want)
		}
		for i := range got {
			if got[i] != tc.want[i] {
				t.Fatalf("links(%q) = %v, want %v", tc.text, got, tc.want)
			}
		}
	}
}

func codesOf(t *testing.T, v any) []string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("otp_codes: %v", err)
	}
	var out []string
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("otp_codes: %v", err)
	}
	return out
}

func linksOf(t *testing.T, v any) []string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("verification_links: %v", err)
	}
	var out []string
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("verification_links: %v", err)
	}
	return out
}
