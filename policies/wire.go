package policies

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/ZenTenApp/bkind"
	"github.com/nbd-wtf/go-nostr"
	"github.com/nbd-wtf/go-nostr/nip11"
)

// KindRules derives the gate set every read path answers from. A kind's own rule
// decides its visibility class, and the whole rule is the input: privileged and
// demanding a "p" tag is recipient-visible (author and the p tag), privileged
// without one is author-only, unprivileged is public within the reader list. The
// "p" tag is what addresses an event, so requiring it is what makes a recipient
// exist; there is no separate switch for that. A kind the document gave no rule
// reads as the empty rule: nobody in the reader list, so nobody may query it.
func (c Config) KindRules() KindRules {
	served := c.KindNumbers()
	access := make(map[uint16]kindAccess, len(served))
	for _, kind := range served {
		rule := c.Rule(kind)
		acc := kindAccess{visibility: visibilityPublic}
		switch {
		case rule.Read.Privileged && slices.Contains(rule.RequiredTags, "p"):
			acc.visibility = visibilityRecipient
		case rule.Read.Privileged:
			acc.visibility = visibilityAuthorOnly
		}
		// a privileged kind is only answerable to a known reader, so it always
		// needs NIP-42 — whatever the write side says about authentication
		acc.requireAuth = rule.RequireAuth || rule.Read.Privileged
		if !rule.Read.Allow.Anyone() {
			// non-nil even when empty: an empty reader list means nobody, which is
			// not the same value as "no list, anyone"
			acc.readers = append(AllowList{}, rule.Read.Allow...)
		}
		access[kind] = acc
	}
	return newKindRules(served, c.Settings.RejectUnservedFilters, access)
}

// writePolicy is the per-kind write gate: the checks of the event's own rule, in
// the order a client can act on.
func (c Config) writePolicy() func(context.Context, *nostr.Event) (bool, string) {
	served := c.KindNumbers()
	byKind := make(map[uint16][]eventCheck, len(served))
	for _, kind := range served {
		byKind[kind] = c.Rule(kind).checks()
	}

	return func(ctx context.Context, evt *nostr.Event) (bool, string) {
		// RestrictKind has already rejected unserved kinds, so a miss here is a kind
		// without a rule: nothing is checked and nothing is stored for it
		checks, ok := byKind[uint16(evt.Kind)]
		if !ok {
			return false, ""
		}
		for _, check := range checks {
			if reject, msg := check(ctx, evt); reject {
				return true, msg
			}
		}
		return false, ""
	}
}

// Wire installs the whole policy set on a relay. Every gate that decides which
// kinds are served is derived from the same Config, so the write policy, the
// filter overwrite, the read policy, COUNT, live delivery and NIP-11 cannot
// disagree.
//
// It sets each kind's retention on the relay (Relay.SetRetention), but it does not
// touch the store, the sweep interval or ServiceURL: those stay explicit in the
// wiring file.
func (c Config) Wire(relay *bkind.Relay) error {
	if err := c.Validate(); err != nil {
		return err
	}

	k := c.KindRules()

	relay.Negentropy = c.Settings.Negentropy

	// ------------------------------------------------------------- retention
	for _, kind := range c.KindNumbers() {
		relay.SetRetention(int(kind), c.Rule(kind).Retention.Duration)
	}

	// ---------------------------------------------------------------- writes
	relay.RejectEvent = append(relay.RejectEvent,
		k.RestrictKind(),
		c.writePolicy(),
	)

	// ----------------------------------------------------------------- reads
	relay.OverwriteFilter = append(relay.OverwriteFilter, k.OverwriteFilters())

	readPolicies := make([]func(context.Context, nostr.Filter) (bool, string), 0, 4)
	readPolicies = append(readPolicies, k.ReadFilter)
	if c.Settings.Filters.RejectEmpty {
		readPolicies = append(readPolicies, NoEmptyFilters)
	}
	if c.Settings.Filters.RejectSearch {
		readPolicies = append(readPolicies, NoSearchQueries)
	}
	for _, rl := range c.Settings.ReadLimits {
		switch rl.Scope {
		case "npub":
			readPolicies = append(readPolicies, FilterAuthedPubKeyRateLimiter(rl.Limit, rl.Window.Duration, rl.Limit))
		case "ip":
			readPolicies = append(readPolicies, FilterIPRateLimiter(rl.Limit, rl.Window.Duration, rl.Limit))
		}
	}
	relay.RejectFilter = append(relay.RejectFilter, readPolicies...)

	if c.Settings.Count.Reject {
		relay.RejectCountFilter = append(relay.RejectCountFilter, k.ReadFilter)
	}

	// live delivery does not re-run the filter policies
	relay.PreventBroadcast = append(relay.PreventBroadcast, k.PreventBroadcast)

	var rejectConnection []func(*http.Request) bool
	for _, rl := range c.Settings.ConnectionLimits {
		rejectConnection = append(rejectConnection, ConnectionRateLimiter(rl.Limit, rl.Window.Duration, rl.Limit))
	}
	relay.RejectConnection = append(relay.RejectConnection, rejectConnection...)

	// --------------------------------------------------------------- NIP-11
	return c.applyNIP11(relay, k)
}

// applyNIP11 derives the information document from the configuration.
func (c Config) applyNIP11(relay *bkind.Relay, k KindRules) error {
	relay.Info.Name = c.Settings.NIP11.Name
	relay.Info.Description = c.Settings.NIP11.Description
	if relay.Info.Description == "" {
		relay.Info.Description = c.defaultDescription(k)
	}

	anyAuth, maxTags, maxContent := false, 0, 0
	for _, rule := range c.RulesByKind() {
		if rule.RequireAuth {
			anyAuth = true
		}
		if rule.TagLimits.MaxTags > maxTags {
			maxTags = rule.TagLimits.MaxTags
		}
		if rule.MaxEventContentSize.Bytes > maxContent {
			maxContent = rule.MaxEventContentSize.Bytes
		}
	}

	nips := map[int]bool{11: true}
	for _, kind := range k.Sorted() {
		switch kind {
		case 4:
			nips[4] = true // encrypted direct messages
		case 5:
			nips[9] = true // event deletion
		case 62:
			nips[62] = true // request to vanish
		}
	}
	// the relay honours an "expiration" tag on every kind, whether or not a rule
	// demands one
	nips[40] = true
	if anyAuth {
		nips[42] = true
	}
	if !c.Settings.Count.Reject {
		nips[45] = true
	}
	if c.Settings.Negentropy {
		nips[77] = true
	}
	for _, nip := range c.Settings.NIP11.ExtraNIPs {
		nips[nip] = true
	}

	supported := make([]any, 0, len(nips))
	for nip := range nips {
		supported = append(supported, nip)
	}
	slices.SortFunc(supported, func(a, b any) int {
		return a.(int) - b.(int)
	})
	relay.Info.SupportedNIPs = supported

	// HandleNIP11 adds 9, 45 and 77 on its own when the store has DeleteEvent,
	// CountEvents or Negentropy wired. Those are facts about the wiring, not about
	// what this relay will actually answer — a COUNT is refused here — so the served
	// document keeps exactly the derived list.
	relay.OverwriteRelayInformation = append(relay.OverwriteRelayInformation,
		func(ctx context.Context, r *http.Request, info nip11.RelayInformationDocument) nip11.RelayInformationDocument {
			info.SupportedNIPs = supported
			return info
		})

	relay.Info.Limitation = &nip11.RelayLimitationDocument{
		MaxMessageLength: c.Settings.NIP11.MaxMessageLength,
		MaxEventTags:     maxTags,
		MaxContentLength: maxContent,
		MaxSubscriptions: c.Settings.NIP11.MaxSubscriptions,
		MaxFilters:       c.Settings.NIP11.MaxFilters,
		MaxLimit:         c.Settings.NIP11.MaxLimit,
		AuthRequired:     anyAuth,
		RestrictedWrites: anyAuth,
	}

	relay.Info.Retention = c.retentionDocument()

	return nil
}

// retentionDocument is the NIP-11 "retention" list: one entry per distinct
// retention, naming its kinds. A kind without a retention is kept forever, which
// is what NIP-11 means by a kind left out of the list, so it is not named. Each
// kind is written as the one-kind range [k, k]: the document type has no other
// way to mix single kinds and ranges.
func (c Config) retentionDocument() []*nip11.RelayRetentionDocument {
	var out []*nip11.RelayRetentionDocument
	byTime := map[int64]*nip11.RelayRetentionDocument{}
	for _, kind := range c.KindNumbers() {
		seconds := int64(c.Rule(kind).Retention.Seconds())
		if seconds <= 0 {
			continue
		}
		entry, ok := byTime[seconds]
		if !ok {
			entry = &nip11.RelayRetentionDocument{Time: seconds}
			byTime[seconds] = entry
			out = append(out, entry)
		}
		entry.Kinds = append(entry.Kinds, []int{int(kind), int(kind)})
	}
	return out
}

// defaultDescription is generated from the kind list, so the NIP-11 document
// cannot claim "Kind 4 only" after the whitelist changed.
func (c Config) defaultDescription(k KindRules) string {
	var parts []string
	for _, kind := range k.Sorted() {
		switch kind {
		case 4:
			parts = append(parts, "Kind 4 direct messages")
		case 5:
			parts = append(parts, "Kind 5 deletions")
		case 62:
			parts = append(parts, "Kind 62 vanish requests")
		default:
			parts = append(parts, fmt.Sprintf("Kind %d events", kind))
		}
	}
	return strings.Join(parts, ", ") + " only."
}
