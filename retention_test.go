package bkind

import (
	"context"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/fiatjaf/eventstore/slicestore"
	"github.com/nbd-wtf/go-nostr"
)

// retentionRelay is a relay over an in-memory store, with the store returned so a
// test can plant events at any created_at without going through a client.
func retentionRelay(t *testing.T) (*Relay, *slicestore.SliceStore) {
	t.Helper()
	relay := NewRelay()
	store := &slicestore.SliceStore{}
	if err := store.Init(); err != nil {
		t.Fatal(err)
	}
	relay.StoreEvent = append(relay.StoreEvent, store.SaveEvent)
	relay.QueryEvents = append(relay.QueryEvents, store.QueryEvents)
	relay.DeleteEvent = append(relay.DeleteEvent, store.DeleteEvent)
	return relay, store
}

func plant(t *testing.T, store *slicestore.SliceStore, kind int, age time.Duration, tags nostr.Tags) *nostr.Event {
	t.Helper()
	evt := &nostr.Event{
		Kind:      kind,
		CreatedAt: nostr.Now() - nostr.Timestamp(age/time.Second),
		Tags:      tags,
		Content:   "planted",
	}
	if err := evt.Sign(nostr.GeneratePrivateKey()); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveEvent(context.Background(), evt); err != nil {
		t.Fatal(err)
	}
	return evt
}

func stored(t *testing.T, store *slicestore.SliceStore, id string) bool {
	t.Helper()
	ch, err := store.QueryEvents(context.Background(), nostr.Filter{IDs: []string{id}})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for range ch {
		found = true
	}
	return found
}

func TestSetRetention(t *testing.T) {
	relay := &Relay{} // a hand-built relay must not panic on a nil table
	if got := relay.Retention(4); got != 0 {
		t.Fatalf("an unset retention is %v, want 0", got)
	}
	relay.SetRetention(4, time.Hour)
	if got := relay.Retention(4); got != time.Hour {
		t.Fatalf("retention is %v, want 1h", got)
	}
	relay.SetRetention(4, 0)
	if got := relay.Retention(4); got != 0 {
		t.Fatalf("a zero retention must remove the kind's retention, got %v", got)
	}
}

func TestRetentionSweepDeletesOnlyExpiredEventsOfItsKind(t *testing.T) {
	relay, store := retentionRelay(t)
	relay.SetRetention(4, time.Hour)

	oldDM := plant(t, store, 4, 2*time.Hour, nil)
	edgeDM := plant(t, store, 4, time.Hour, nil) // exactly at the deadline: gone
	freshDM := plant(t, store, 4, 59*time.Minute, nil)
	oldOther := plant(t, store, 1, 2*time.Hour, nil) // kind 1 has no retention
	// a NIP-40 tag further out than the retention does not extend it
	longTagged := plant(t, store, 4, 2*time.Hour, nostr.Tags{{"expiration", strconv.FormatInt(int64(nostr.Now()+86400), 10)}})

	relay.sweepRetention(context.Background())

	for name, tc := range map[string]struct {
		evt  *nostr.Event
		kept bool
	}{
		"older than retention":         {oldDM, false},
		"exactly at the deadline":      {edgeDM, false},
		"inside retention":             {freshDM, true},
		"kind without retention":       {oldOther, true},
		"tagged past retention anyway": {longTagged, false},
	} {
		if got := stored(t, store, tc.evt.ID); got != tc.kept {
			t.Errorf("%s: stored=%v, want %v", name, got, tc.kept)
		}
	}
}

func TestRetentionSweepWalksEveryPage(t *testing.T) {
	relay, store := retentionRelay(t)
	relay.SetRetention(4, time.Hour)

	// more than one page, spread over distinct seconds
	const n = queryPageSize + 37
	for i := 0; i < n; i++ {
		plant(t, store, 4, 2*time.Hour+time.Duration(i)*time.Second, nil)
	}
	relay.sweepRetention(context.Background())

	ch, _ := store.QueryEvents(context.Background(), nostr.Filter{Kinds: []int{4}, Limit: n})
	left := 0
	for range ch {
		left++
	}
	if left != 0 {
		t.Fatalf("%d events past retention survived the sweep", left)
	}
}

func TestQueriesHideEventsPastRetentionBeforeTheSweep(t *testing.T) {
	relay, store := retentionRelay(t)
	// the sweep also runs once when the first client connects; with nothing to
	// delete through it cannot, so anything hidden here is hidden by the read path
	relay.DeleteEvent = nil
	relay.SetRetention(4, time.Hour)

	old := plant(t, store, 4, 2*time.Hour, nil)
	fresh := plant(t, store, 4, time.Minute, nil)

	server := httptest.NewServer(relay)
	defer server.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client, err := nostr.RelayConnect(ctx, "ws"+server.URL[4:])
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	events, err := client.QuerySync(ctx, nostr.Filter{IDs: []string{old.ID, fresh.ID}})
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].ID != fresh.ID {
		ids := make([]string, 0, len(events))
		for _, evt := range events {
			ids = append(ids, evt.ID)
		}
		t.Fatalf("got %v, want only the event inside retention", ids)
	}
}
