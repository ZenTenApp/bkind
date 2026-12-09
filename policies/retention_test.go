package policies_test

import (
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ZenTenApp/bkind"
	"github.com/ZenTenApp/bkind/policies"
	"github.com/nbd-wtf/go-nostr"
	"github.com/nbd-wtf/go-nostr/nip11"
)

func TestRetentionValidation(t *testing.T) {
	for name, tc := range map[string]struct {
		rule   string
		reason string
	}{
		"negative":            {`"retention": "-1h"`, "cannot be negative"},
		"not a duration":      {`"retention": "a month"`, "not a duration"},
		"under a second":      {`"retention": "500ms"`, "under a second"},
		"age window too long": {`"retention": "1d", "max_age_of_event": "2d"`, "longer than retention"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := policies.DefaultConfig().WithJSON([]byte(`{"4": {"description": "dm", ` + tc.rule + `}}`))
			if err == nil || !strings.Contains(err.Error(), tc.reason) {
				t.Fatalf("want an error containing %q, got %v", tc.reason, err)
			}
		})
	}

	for name, rule := range map[string]string{
		"forever, written":   `"retention": "0s"`,
		"forever, left out":  `"max_age_of_event": "90d"`,
		"age equal to keep":  `"retention": "30d", "max_age_of_event": "30d"`,
		"iso-8601 and days":  `"retention": "P30D"`,
		"seconds as numbers": `"retention": 2592000`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := policies.DefaultConfig().WithJSON([]byte(`{"4": {"description": "dm", ` + rule + `}}`)); err != nil {
				t.Fatalf("must be accepted: %v", err)
			}
		})
	}
}

func TestRetentionRejectsEventsAlreadyPastIt(t *testing.T) {
	cfg := policies.DefaultConfig()
	relay, _ := wire(t, cfg)
	write := writePolicy(relay)

	dm := func(age time.Duration) *nostr.Event {
		return &nostr.Event{Kind: 4, PubKey: aliceKey, CreatedAt: nostr.Now() - nostr.Timestamp(age/time.Second),
			Content: "ciphertext", Tags: nostr.Tags{{"p", bobKey}}}
	}

	if reject, msg := write(aliceCtx(), dm(30*24*time.Hour)); !reject || !strings.Contains(msg, "older than this relay's retention (30d)") {
		t.Fatalf("an event at its retention deadline must be refused: %v %q", reject, msg)
	}
	if reject, msg := write(aliceCtx(), dm(29*24*time.Hour)); reject {
		t.Fatalf("an event inside retention must pass: %q", msg)
	}

	// kind 62 is kept forever, so no age is too old for it
	vanish := &nostr.Event{Kind: 62, PubKey: aliceKey, CreatedAt: nostr.Now() - 365*24*3600, Tags: nostr.Tags{{"relay", "ALL_RELAYS"}}}
	if reject, msg := write(aliceCtx(), vanish); reject {
		t.Fatalf("a kind without retention has no age limit from it: %q", msg)
	}

	// the message is a template like any other
	templated := policies.DefaultConfig()
	templated.Rules["4"].Errors = map[string]string{"retention": "invalid: kept for {limit} only"}
	relay, _ = wire(t, templated)
	if _, msg := writePolicy(relay)(aliceCtx(), dm(40*24*time.Hour)); msg != "invalid: kept for 30d only" {
		t.Fatalf("the retention template was not rendered: %q", msg)
	}
}

// The default DM rule asks nothing of the client about lifetime: no expiration
// tag, no client tag, and an expiration tag of any distance is fine.
func TestDefaultsAcceptPlainClients(t *testing.T) {
	relay, _ := wire(t, policies.DefaultConfig())
	write := writePolicy(relay)

	for name, tags := range map[string]nostr.Tags{
		"bare":                 {{"p", bobKey}},
		"far expiration":       {{"p", bobKey}, {"expiration", "4102444800"}},
		"with a client anyway": {{"p", bobKey}, {"client", "x"}},
	} {
		if reject, msg := write(aliceCtx(), &nostr.Event{Kind: 4, PubKey: aliceKey, Content: "ciphertext", Tags: tags}); reject {
			t.Errorf("%s: a kind 4 from a plain client must pass: %q", name, msg)
		}
	}

	deletion := &nostr.Event{Kind: 5, PubKey: aliceKey, Tags: nostr.Tags{{"e", strings.Repeat("a", 64)}}}
	if reject, msg := write(aliceCtx(), deletion); reject {
		t.Errorf("a kind 5 without expiration or client must pass: %q", msg)
	}
}

func TestWireSetsRetentionAndNIP11(t *testing.T) {
	cfg := policies.DefaultConfig()
	relay := bkind.NewRelay()
	if err := cfg.Wire(relay); err != nil {
		t.Fatal(err)
	}

	for kind, want := range map[int]time.Duration{4: 30 * 24 * time.Hour, 5: 30 * 24 * time.Hour, 62: 0} {
		if got := relay.Retention(kind); got != want {
			t.Errorf("kind %d retention on the relay is %v, want %v", kind, got, want)
		}
	}

	// kinds sharing a retention share an entry; kind 62 is kept forever, which
	// NIP-11 says by leaving it out
	want := []*nip11.RelayRetentionDocument{{Time: 30 * 24 * 3600, Kinds: [][]int{{4, 4}, {5, 5}}}}
	if !reflect.DeepEqual(relay.Info.Retention, want) {
		t.Fatalf("NIP-11 retention is %+v, want %+v", relay.Info.Retention, want)
	}

	// no rule demands an expiration tag, but every tag is honoured
	found := false
	for _, nip := range relay.Info.SupportedNIPs {
		if nip == 40 {
			found = true
		}
	}
	if !found {
		t.Fatalf("NIP-40 must stay advertised: %v", relay.Info.SupportedNIPs)
	}
}

// An expiration tag is optional on the default kinds, but one that has already
// passed is refused: storing the event would only hand it to the sweep.
func TestOptionalExpirationMustNotBePast(t *testing.T) {
	relay, _ := wire(t, policies.DefaultConfig())
	write := writePolicy(relay)

	dm := func(tags ...nostr.Tag) *nostr.Event {
		return &nostr.Event{Kind: 4, PubKey: aliceKey, Content: "ciphertext", Tags: append(nostr.Tags{{"p", bobKey}}, tags...)}
	}
	at := func(offset int64) nostr.Tag {
		return nostr.Tag{"expiration", strconv.FormatInt(int64(nostr.Now())+offset, 10)}
	}

	if reject, msg := write(aliceCtx(), dm(at(-60))); !reject || msg != "invalid: event is already expired" {
		t.Fatalf("a past expiration must be refused: %v %q", reject, msg)
	}
	if reject, msg := write(aliceCtx(), dm(at(0))); !reject || !strings.Contains(msg, "already expired") {
		t.Fatalf("an expiration of now has already passed: %v %q", reject, msg)
	}
	if reject, msg := write(aliceCtx(), dm(at(60))); reject {
		t.Fatalf("a future expiration must pass: %q", msg)
	}
	// NIP-40 ignores a tag that is not a timestamp, and so does a lenient kind
	if reject, msg := write(aliceCtx(), dm(nostr.Tag{"expiration", "soon"})); reject {
		t.Fatalf("a malformed optional expiration is ignored, not refused: %q", msg)
	}

	// kind 62 has no retention, but the rule still applies to it
	vanish := &nostr.Event{Kind: 62, PubKey: aliceKey, Tags: nostr.Tags{{"relay", "ALL_RELAYS"}, at(-60)}}
	if reject, msg := write(aliceCtx(), vanish); !reject || !strings.Contains(msg, "already expired") {
		t.Fatalf("a past expiration must be refused on every kind: %v %q", reject, msg)
	}

	// the message is the "expiration" template like any other expiration rejection
	templated := policies.DefaultConfig()
	templated.Rules["4"].Errors = map[string]string{"expiration": "invalid: too late ({detail})"}
	relay, _ = wire(t, templated)
	if _, msg := writePolicy(relay)(aliceCtx(), dm(at(-60))); msg != "invalid: too late (invalid: event is already expired)" {
		t.Fatalf("the expiration template was not rendered: %q", msg)
	}
}
