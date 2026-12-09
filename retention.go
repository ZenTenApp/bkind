package bkind

import (
	"context"
	"maps"
	"slices"
	"time"

	"github.com/nbd-wtf/go-nostr"
)

// SetRetention keeps events of kind for d after their created_at, and no longer:
// the background sweep deletes them once created_at + d has passed, and queries
// stop returning them at that moment even if the sweep has not run yet. A d of
// zero or less removes the kind's retention, so its events are kept forever
// (unless they carry a NIP-40 expiration of their own).
//
// Retention is a server-side policy and asks nothing of the client: an event with
// an "expiration" tag is still deleted at that expiration when it comes first.
//
// The sweep runs on the expiration interval (SetExpirationInterval). It queries
// {kinds: [kind], until: now - d} page by page, so it keeps no per-event state in
// memory and costs one indexed range scan per kind.
func (rl *Relay) SetRetention(kind int, d time.Duration) {
	rl.retentionMu.Lock()
	defer rl.retentionMu.Unlock()
	if d <= 0 {
		delete(rl.retention, kind)
		return
	}
	if rl.retention == nil {
		rl.retention = make(map[int]time.Duration)
	}
	rl.retention[kind] = d
}

// Retention returns the retention of kind, or zero when its events are kept
// forever.
func (rl *Relay) Retention(kind int) time.Duration {
	rl.retentionMu.RLock()
	defer rl.retentionMu.RUnlock()
	return rl.retention[kind]
}

// retentionSnapshot copies the retention table so a sweep never holds the lock
// while it talks to the store.
func (rl *Relay) retentionSnapshot() map[int]time.Duration {
	rl.retentionMu.RLock()
	defer rl.retentionMu.RUnlock()
	return maps.Clone(rl.retention)
}

// retentionCutoff is the newest created_at that is already past retention for a
// retention of d at now: an event is gone once created_at + d <= now.
func retentionCutoff(now nostr.Timestamp, d time.Duration) nostr.Timestamp {
	return now - nostr.Timestamp(d/time.Second)
}

// pastRetention reports whether evt has outlived its kind's retention at now.
func (rl *Relay) pastRetention(evt *nostr.Event, now nostr.Timestamp) bool {
	d := rl.Retention(evt.Kind)
	return d > 0 && evt.CreatedAt <= retentionCutoff(now, d)
}

// sweepRetention deletes every event that is past its kind's retention. It walks
// each kind with a retention separately, oldest-cutoff range only, and logs one
// line per kind that had something to delete.
func (rl *Relay) sweepRetention(ctx context.Context) {
	policies := rl.retentionSnapshot()
	if len(policies) == 0 || len(rl.QueryEvents) == 0 || len(rl.DeleteEvent) == 0 {
		return
	}

	ctx = WithInternalCall(ctx)
	now := nostr.Now()
	// the first query function is the store of record, the same one the NIP-40
	// sweep deletes through
	query := rl.QueryEvents[0]

	kinds := slices.Sorted(maps.Keys(policies))
	for _, kind := range kinds {
		if ctx.Err() != nil {
			return
		}

		started := time.Now()
		cutoff := retentionCutoff(now, policies[kind])
		deleted, failed := 0, 0

		err := forEachEventPage(ctx, query, nostr.Filter{Kinds: []int{kind}, Until: &cutoff},
			func(batch []*nostr.Event) error {
				for _, evt := range batch {
					// a store may answer a broader filter than it was asked: never
					// delete on its word alone
					if evt.Kind != kind || evt.CreatedAt > cutoff {
						continue
					}
					ok := true
					for _, del := range rl.DeleteEvent {
						if err := del(ctx, evt); err != nil {
							ok = false
						}
					}
					if ok {
						deleted++
					} else {
						failed++
					}
				}
				return nil
			})

		if err != nil {
			rl.log().Warn("retention sweep failed", "kind", kind, "deleted", deleted, "err", err)
			continue
		}
		if failed > 0 {
			rl.log().Warn("retention sweep could not delete some events",
				"kind", kind, "deleted", deleted, "failed", failed)
		}
		if deleted > 0 {
			rl.log().Info("retention sweep",
				"kind", kind,
				"retention", policies[kind].String(),
				"deleted", deleted,
				"took", time.Since(started).Round(time.Millisecond).String(),
			)
		}
	}
}
