package core

import (
	"context"
	"errors"
	"time"
)

var ErrConfirm = errors.New("confirmation required")

// Operation is scoped to one protocol request, including its preflight audit.
// The final admission and worker revocation are serialized by Runtime.mu.
// Never hold that mutex across disk I/O or a potentially blocked network write.
type Operation struct {
	r                 *Runtime
	flow              *Flow
	ctx, session      context.Context
	epoch             uint64
	locked, consumed  bool
	expires, deadline time.Time
}

func (f *Flow) BeginOperation(ctx context.Context) *Operation {
	r := f.r
	r.mu.Lock()
	defer r.mu.Unlock()
	o := &Operation{r: r, flow: f, ctx: ctx, epoch: r.promptEpoch, locked: r.approvalsLocked}
	if f.c != nil {
		o.session = r.Sessions.Context(f.c)
		id, _, _ := r.Sessions.Bound(f.c)
		o.expires = r.validUntil[id]
	}
	return o
}

func (o *Operation) checkLocked() error {
	if err := o.ctx.Err(); err != nil {
		return err
	}
	if o.consumed || o.r.closed || o.session != nil && o.session.Err() != nil {
		return context.Canceled
	}
	now := time.Now()
	if !o.expires.IsZero() && !now.Before(o.expires) {
		return context.DeadlineExceeded
	}
	if !o.deadline.IsZero() && (o.locked || o.r.approvalsLocked || o.epoch != o.r.promptEpoch || !now.Before(o.deadline)) {
		return ErrConfirm
	}
	return nil
}

// Commit marks the operation in flight immediately before the protocol send.
func (o *Operation) Commit() bool {
	o.r.mu.Lock()
	defer o.r.mu.Unlock()
	if o.checkLocked() != nil {
		return false
	}
	o.consumed = true
	return true
}

func (f *Flow) CheckPolicy(ctx context.Context, op string, input any, policy func(context.Context, any) (bool, error)) (bool, error) {
	return f.BeginOperation(ctx).CheckPolicy(op, input, policy)
}

func (o *Operation) CheckPolicy(op string, input any, policy func(context.Context, any) (bool, error)) (bool, error) {
	allow, err := policy(o.ctx, input)
	if errors.Is(err, ErrConfirm) {
		allow, err = o.confirm(op)
	}
	if o.ctx.Err() != nil {
		allow, err = false, o.ctx.Err()
	}
	auditErr := o.flow.OnPolicyDecision(op, allow && err == nil)
	o.r.mu.Lock()
	defer o.r.mu.Unlock()
	if e := o.checkLocked(); e != nil {
		return false, e
	}
	if auditErr != nil {
		o.consumed = true
		return false, auditErr
	}
	o.consumed = !allow || err != nil
	return allow && err == nil, err
}

// Only a sequence number and a fixed category cross the inherited control pipe.
type confirmation struct {
	id     uint32
	op     *Operation
	answer chan bool
}

func (o *Operation) confirm(op string) (bool, error) {
	r := o.r
	r.mu.Lock()
	o.deadline = time.Now().Add(75 * time.Second)
	if o.checkLocked() != nil || r.prompt != nil || r.promptSeq >= 0xffffff {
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
	pending := &confirmation{id: category<<24 | r.promptSeq, op: o, answer: make(chan bool, 1)}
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
	case <-o.ctx.Done():
		return false, o.ctx.Err()
	case <-time.After(time.Until(o.deadline)):
		return false, ErrConfirm
	}
}

func (r *Runtime) PendingApproval() uint32 {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.prompt == nil || r.prompt.op.checkLocked() != nil {
		return 0
	}
	return r.prompt.id
}

// Acknowledges consumption of this exact decision, not execution upstream.
func (r *Runtime) AnswerApproval(id uint32, allow bool) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.prompt == nil || id != r.prompt.id {
		return false
	}
	valid := r.prompt.op.checkLocked() == nil
	r.prompt.answer <- allow && valid
	r.prompt = nil
	return valid
}

func (r *Runtime) setLocked(locked bool) bool {
	r.approvalsLocked = locked
	r.promptEpoch++
	if r.prompt == nil {
		return false
	}
	r.prompt.answer <- false
	r.prompt = nil
	return true
}

// Lock invalidates unpolled, queued and already answered confirmations alike.
// Operations that do not require user interaction remain available.
func (r *Runtime) LockApprovals(locked bool) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.setLocked(locked)
}
