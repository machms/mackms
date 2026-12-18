package core

import (
	"context"
	"testing"
	"time"
)

func waitForApproval(t *testing.T, r *Runtime) uint32 {
	t.Helper()
	until := time.Now().Add(time.Second)
	for time.Now().Before(until) {
		if id := r.PendingApproval(); id != 0 {
			return id
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("missing approval")
	return 0
}

func TestLockInvalidatesApprovals(t *testing.T) {
	r := New(Profile{})
	defer r.Close()
	f := r.Flow(nil)
	ask := func(context.Context, any) (bool, error) { return false, ErrConfirm }
	allow := func(context.Context, any) (bool, error) { return true, nil }
	before := f.BeginOperation(t.Context())
	result := make(chan bool, 1)
	go func() { ok, _ := f.CheckPolicy(t.Context(), "exec", nil, ask); result <- ok }()
	id := waitForApproval(t, r)
	if !r.LockApprovals(true) || r.PendingApproval() != 0 {
		t.Fatal("pending request survived lock")
	}
	locked := f.BeginOperation(t.Context())
	if ok, e := f.CheckPolicy(t.Context(), "exec", nil, allow); !ok || e != nil {
		t.Fatal("interrupted automatic policy")
	}
	r.LockApprovals(false)
	if r.AnswerApproval(id, true) || <-result {
		t.Fatal("stale answer")
	}
	for _, op := range []*Operation{before, locked} {
		if ok, _ := op.CheckPolicy("exec", nil, ask); ok || op.Commit() {
			t.Fatal("prompt crossed lock generation")
		}
	}
	o := f.BeginOperation(t.Context())
	go func() { ok, _ := o.CheckPolicy("exec", nil, ask); result <- ok }()
	id = waitForApproval(t, r)
	if !r.AnswerApproval(id, true) || r.AnswerApproval(id, true) || !<-result {
		t.Fatal("one-use acknowledgement")
	}
	r.LockApprovals(true)
	r.LockApprovals(false)
	if o.Commit() {
		t.Fatal("late send after lock")
	}
}

func TestCancelDuringPolicyAudit(t *testing.T) {
	for _, reason := range []string{"cancel", "lock", "timeout"} {
		r := New(Profile{Capture: &CaptureConfig{Mode: "sync", MaxPayloadBytes: 256}})
		// Substitute a writer that holds the acknowledgement until cancellation.
		r.recorder = &recorder{config: *r.Config.Capture, queue: make(chan record)}
		ctx, cancel := context.WithCancel(t.Context())
		op := r.Flow(nil).BeginOperation(ctx)
		done := make(chan bool, 1)
		go func() {
			ok, _ := op.CheckPolicy("exec", nil, func(context.Context, any) (bool, error) { return false, ErrConfirm })
			done <- ok
		}()
		if !r.AnswerApproval(waitForApproval(t, r), true) {
			t.Fatal("answer rejected")
		}
		item := <-r.recorder.queue
		switch reason {
		case "cancel":
			cancel()
		case "lock":
			r.LockApprovals(true)
			r.LockApprovals(false)
		case "timeout":
			op.deadline = time.Now().Add(-time.Second)
		}
		item.ack <- nil
		if <-done || op.Commit() {
			t.Fatal("allowed after", reason)
		}
		cancel()
	}
}

func TestRevokeBetweenPolicyAndWrite(t *testing.T) {
	r, flow, _ := captureFixture(t, "mysql", "sync")
	op := flow.BeginOperation(t.Context())
	if ok, e := op.CheckPolicy("QUERY", nil, func(context.Context, any) (bool, error) { return true, nil }); !ok || e != nil {
		t.Fatal(e)
	}
	r.Revoke("grant")
	if !r.Grant(Grant{ID: "grant", Secret: "replacement"}) || op.Commit() {
		t.Fatal("reused grant revived a stale operation")
	}
}
