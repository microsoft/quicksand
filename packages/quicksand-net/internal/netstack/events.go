package netstack

import (
	"sync"
	"time"
)

// NetworkEvent records an allow/deny decision for debugging and auditing.
type NetworkEvent struct {
	Seq       uint64 `json:"seq,omitempty"`
	Timestamp string `json:"timestamp"`
	Direction string `json:"direction"` // "egress", "dns", "ingress"
	Protocol  string `json:"protocol"`
	Target    string `json:"target"`
	Port      uint16 `json:"port,omitempty"`
	Source    string `json:"source,omitempty"`
	Allowed   bool   `json:"allowed"`
	Reason    string `json:"reason"`
}

type eventRing struct {
	buf   []NetworkEvent
	next  int
	count int
}

func newEventRing(capacity int) eventRing {
	return eventRing{buf: make([]NetworkEvent, capacity)}
}

func (r *eventRing) push(ev NetworkEvent) {
	if len(r.buf) == 0 {
		return
	}
	r.buf[r.next] = ev
	r.next = (r.next + 1) % len(r.buf)
	if r.count < len(r.buf) {
		r.count++
	}
}

func (r *eventRing) snapshot(since uint64) []NetworkEvent {
	out := make([]NetworkEvent, 0, r.count)
	start := (r.next - r.count + len(r.buf)) % len(r.buf)
	for i := 0; i < r.count; i++ {
		ev := r.buf[(start+i)%len(r.buf)]
		if ev.Seq > since {
			out = append(out, ev)
		}
	}
	return out
}

// EventLog maintains bounded, chronologically ordered allow/deny ring buffers
// so high-volume allowed traffic cannot evict deny audit events.
type EventLog struct {
	mu    sync.Mutex
	seq   uint64
	allow eventRing
	deny  eventRing
}

// NewEventLog creates an EventLog retaining up to perKind allow and deny events each.
func NewEventLog(perKind int) *EventLog {
	return &EventLog{
		allow: newEventRing(perKind),
		deny:  newEventRing(perKind),
	}
}

// Record appends ev with a monotonic sequence number and UTC timestamp.
func (l *EventLog) Record(ev NetworkEvent) {
	if ev.Timestamp == "" {
		ev.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	}
	l.mu.Lock()
	l.seq++
	ev.Seq = l.seq
	if ev.Allowed {
		l.allow.push(ev)
	} else {
		l.deny.push(ev)
	}
	l.mu.Unlock()
}

// Snapshot returns recorded events with Seq > since in chronological order.
func (l *EventLog) Snapshot(since uint64) []NetworkEvent {
	l.mu.Lock()
	allows := l.allow.snapshot(since)
	denies := l.deny.snapshot(since)
	l.mu.Unlock()

	out := make([]NetworkEvent, 0, len(allows)+len(denies))
	i, j := 0, 0
	for i < len(allows) && j < len(denies) {
		if allows[i].Seq < denies[j].Seq {
			out = append(out, allows[i])
			i++
		} else {
			out = append(out, denies[j])
			j++
		}
	}
	out = append(out, allows[i:]...)
	out = append(out, denies[j:]...)
	return out
}
