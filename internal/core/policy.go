package core

import (
	"context"
	"errors"
	"time"
)

// A pinned interceptor can request a one-operation confirmation. Only a
// sequence number and a fixed category cross the inherited control pipe.
var ErrConfirm = errors.New("confirmation required")

type confirmation struct {
	id     uint32
	answer chan bool
}

func (f *Flow) CheckPolicy(ctx context.Context, op string, input any, policy func(context.Context, any) (bool, error)) (bool, error) {
	allow, err := policy(ctx, input)
	if errors.Is(err, ErrConfirm) {
		allow, err = f.r.confirm(ctx, op)
	}
	if ctx.Err() != nil {
		allow, err = false, ctx.Err()
	}
	if e := f.OnPolicyDecision(op, allow && err == nil); e != nil {
		return false, e
	}
	return allow && err == nil, err
}

func (r *Runtime) confirm(ctx context.Context, op string) (bool, error) {
	r.mu.Lock()
	if r.closed || r.prompt != nil || r.promptSeq >= 0xffffff {
		r.mu.Unlock()
		return false, ErrConfirm
	}
	var category uint32 = 1
	switch op {
	case "exec":
		category = 2
	case "PREPARE":
		category = 3
	case "EXECUTE":
		category = 4
	case "delete", "update", "insert", "ddl", "merge":
		category = 5
	}
	r.promptSeq++
	pending := &confirmation{id: category<<24 | r.promptSeq, answer: make(chan bool, 1)}
	r.prompt = pending
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.prompt == pending {
			r.prompt = nil
		}
	}()
	select {
	case accepted := <-pending.answer:
		return accepted, nil
	case <-ctx.Done():
		return false, ctx.Err()
	case <-time.After(75 * time.Second):
		return false, ErrConfirm
	}
}

func (r *Runtime) PendingApproval() uint32 {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.prompt == nil {
		return 0
	}
	return r.prompt.id
}

func (r *Runtime) AnswerApproval(id uint32, allow bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.prompt != nil && id == r.prompt.id {
		r.prompt.answer <- allow && !r.closed
		r.prompt = nil
	}
}
