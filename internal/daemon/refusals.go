package daemon

import (
	"errors"
	"net/http"
	"regexp/syntax"
	"strings"

	"sidegate/internal/domain"
	"sidegate/internal/fetch"
	"sidegate/internal/rulelist"
)

// Reason names why the daemon refused, one name per cause, beside the message the CLI and the log
// read. The page words each in web/src/lib/troubles.ts's REFUSAL_WORDS, and web/tests/wire/enums.json
// holds the two lists equal. Every error body carries one.
type Reason string

const (
	// The request itself.
	RefusedNoRoute      Reason = "noRoute"
	RefusedBadQuery     Reason = "badQuery"
	RefusedKeyMissing   Reason = "keyMissing"
	RefusedKeyReused    Reason = "keyReused"
	RefusedToken        Reason = "tokenExpired"
	RefusedTooLarge     Reason = "tooLarge"
	RefusedNotJSON      Reason = "notJSON"
	RefusedMalformed    Reason = "malformed"
	RefusedNoRevision   Reason = "preconditionMissing"
	RefusedStale        Reason = "stale"
	RefusedUnavailable  Reason = "unavailable"
	RefusedBusy         Reason = "busy"
	RefusedNotSaved     Reason = "notSaved"
	RefusedUnfinished   Reason = "probeUnfinished"
	RefusedBadID        Reason = "badId"
	RefusedBadUserAgent Reason = "badUserAgent"
	RefusedBadRefresh   Reason = "badRefresh"
	RefusedNotHTTPS     Reason = "notHttps"

	// What the write names.
	RefusedSlotGone    Reason = "slotGone"
	RefusedGroupGone   Reason = "groupGone"
	RefusedSourceGone  Reason = "sourceGone"
	RefusedServerGone  Reason = "serverGone"
	RefusedUntestable  Reason = "notTestable"
	RefusedGroupEmpty  Reason = "groupEmpty"
	RefusedEmpty       Reason = "sourceEmpty"
	RefusedInUse       Reason = "inUse"
	RefusedRouted      Reason = "routed"
	RefusedSourcesGone Reason = "sourcesGone"

	// A route and the lists its rules refer to.
	RefusedBuiltInEmpty       Reason = "builtInEmpty" // An Exit on All servers while no source has one.
	RefusedRouteGone          Reason = "routeGone"    // A slot or write names a route that isn't there.
	RefusedListGone           Reason = "listGone"     // A rule, or a write, names a list that isn't there.
	RefusedSliceEmpty         Reason = "sliceEmpty"   // A rule newly on a slice nothing is loaded of, or that matches nothing.
	RefusedRepeatedRef        Reason = "repeatedRef"  // One slice twice in one route.
	RefusedRuleEmpty          Reason = "ruleEmpty"    // A rule with no entry and no ref.
	RefusedTooManyRules       Reason = "tooManyRules"
	RefusedTooManyEntries     Reason = "tooManyEntries"
	RefusedNoEntries          Reason = "noUsableEntries"
	RefusedUnsupportedFormat  Reason = "unsupportedFormat"    // Binary rule-set (.mrs/.srs) or unreadable archive.
	RefusedFetchFailed        Reason = "fetchFailed"          // Synchronous remote rule-list fetch failed; Detail says why.
	RefusedBadSelection       Reason = "badSelection"         // A ref to a slice its list can't hold: no such tag, action or cell.
	RefusedFormatChanged      Reason = "formatChanged"        // The URL holds another kind than the write was made for.
	RefusedMissingTag         Reason = "missingTag"           // A tag isn't in the bundle; Detail names each.
	RefusedBudgetExceeded     Reason = "budgetExceeded"       // The routes together would pass the room the routing has.
	RefusedDeeplink           Reason = "deeplinkNotSupported" // A happ:// or incy:// link, whose lists are pinned, where a profile's URL belongs.
	RefusedDuplicateURL       Reason = "duplicateUrl"         // Another feed reads that URL; existingSourceId names it.
	RefusedBucketRemoved      Reason = "bucketRemoved"        // A new ref to a profile's cell its profile no longer holds.
	RefusedBadDestination     Reason = "badDestination"       // A match test of something that is no domain or IPv4 address.
	RefusedIPv6Destination    Reason = "ipv6Destination"      // A match test of an IPv6 address, which no list holds.
	RefusedPrivateDestination Reason = "privateDestination"   // A match test of a private IPv4 address, which no list holds.
	// A pasted line, or a rule's entry, that is no entry. A line's detail says which and why; a rule's
	// entry is named by ruleIndex, entryIndex, entry and fault.
	RefusedBadEntry Reason = "badRuleEntry"

	// Room.
	RefusedClientsFull Reason = "clientsFull"
	RefusedSlotsFull   Reason = "slotsFull"

	// The Gateway services exit.
	RefusedGatewayOff    Reason = "gatewayOff"    // An edit of the exit while it is off.
	RefusedGatewayBlock  Reason = "gatewayBlock"  // Block as the exit's own Exit.
	RefusedOSUnavailable Reason = "osUnavailable" // The gateway has unifi-core.service but no unifi-core group to take it by.
	RefusedOSTierOff     Reason = "osTierOff"     // A restart of UniFi OS while the exit doesn't take it.
	RefusedDropInMissing Reason = "dropInMissing" // A restart of UniFi OS with unifi-core's drop-in not in place.
	RefusedReservedID    Reason = "reservedId"    // A VPN Client's slot at the exit's own ID.

	// A VPN Client in the wrong state for its fix.
	RefusedNotDisabled  Reason = "clientNotDisabled"
	RefusedClientExists Reason = "clientPresent"

	// An update.
	RefusedNoReleases   Reason = "noReleases"   // A development build, which takes none.
	RefusedNothingNewer Reason = "nothingNewer" // The last check offers no release.
	RefusedOfferChanged Reason = "offerChanged" // What was confirmed isn't what is offered now.
	RefusedLifecycle    Reason = "lifecycleRunning"

	// A field.
	RefusedNoName         Reason = "nameMissing"
	RefusedNameTooLong    Reason = "nameTooLong" // A route or list name past domain.MaxNameLength characters.
	RefusedNameTaken      Reason = "nameTaken"   // Another slot, or another UniFi network, has the slot's name, another list the list's, or another route the route's.
	RefusedNoURL          Reason = "urlMissing"
	RefusedNoText         Reason = "textMissing"
	RefusedNoRule         Reason = "ruleMissing" // A new group whose rule can hold no server, or a new route with no rule.
	RefusedNotRemote      Reason = "notRemote"
	RefusedNotManual      Reason = "notManual"      // A server-at-a-time write, or a read of text, of a source with a URL.
	RefusedTooManyServers Reason = "tooManyServers" // An edit of one server whose text lists more.
	RefusedAlreadyListed  Reason = "alreadyListed"  // Pasted text with a server its source already has.
	RefusedMixedFormats   Reason = "mixedFormats"   // A pasted source's text, whose servers no one document can list.
	RefusedOriginFixed    Reason = "originFixed"
	RefusedRetentionRange Reason = "retentionRange"
	RefusedDNSSettings    Reason = "dnsSettings"
	RefusedMixedProxy     Reason = "mixedProxySettings"
	RefusedKeyRefused     Reason = "keyRefused"   // UniFi refused the API key the owner sent.
	RefusedNotAnswering   Reason = "notAnswering" // UniFi didn't answer a try of the key the owner sent.
	RefusedNoServers      Reason = "noUsableServers"
	RefusedUnreadable     Reason = "unreadableText"
	// A name pattern Go can't compile. Its detail is the parse error cut to its cause.
	RefusedPattern Reason = "badPattern"
)

// CommandKind names a refusal by the kinds web/API.md defines, so the handler can map
// it to its status without reading a message.
type CommandKind string

const (
	KindValidation  CommandKind = "validation"
	KindStale       CommandKind = "staleRevision"
	KindUnsupported CommandKind = "unsupported"
	KindCapacity    CommandKind = "capacity"
	KindReferenced  CommandKind = "referenced"
	KindUnavailable CommandKind = "unavailable"
	KindNotFound    CommandKind = "notFound"
	KindConflict    CommandKind = "conflict"
	// KindPrecondition is a write that needs a precondition it didn't send, as precondition says.
	KindPrecondition CommandKind = "precondition"
)

// CommandError is the daemon's own refusal. Message is for the CLI and the log, and the page words
// Reason. Revision is what is stored now, on a stale write.
type CommandError struct {
	Kind     CommandKind
	Reason   Reason
	Message  string
	Revision uint64
	Detail   string
	// ExistingSource is the feed that already reads a URL, on a duplicateUrl refusal.
	ExistingSource *ExistingSource
	// UsedBy is what holds the thing an inUse refusal wouldn't delete.
	UsedBy []UsageRef
	// Rule is the route's rule a refusal is of, with the entry of it or Ref the ref of it at fault.
	Rule *RuleFault
	Ref  *SliceRefDTO
}

// RuleFault names a route's rule a write was refused for, by its index from 0, and the entry of it that
// is none.
type RuleFault struct {
	Index int
	Entry *EntryFault
}

// EntryFault is a rule's entry, as typed and by its index from 0, and why it is none: "invalid",
// "private" or "ipv6".
type EntryFault struct {
	Index int
	Entry string
	Fault string
}

// ExistingSource names a feed a refusal points at.
type ExistingSource struct {
	ID   domain.MatchSourceID
	Name string
}

func refuse(kind CommandKind, reason Reason, message string) error {
	return &CommandError{Kind: kind, Reason: reason, Message: message}
}

// errorBody is every error's JSON, with revision only on a stale write, detail only on a pattern
// Go can't read and a pasted list's line, diagnostics only on pasted text with no usable servers,
// usedBy only on inUse, and ruleIndex, with entryIndex, entry and fault or with ref, only on a route's
// rule at fault.
type errorBody struct {
	Kind             string               `json:"kind"`
	Reason           Reason               `json:"reason"`
	Message          string               `json:"message"`
	Detail           string               `json:"detail,omitempty"`
	Revision         *uint64              `json:"revision,omitempty"`
	Diagnostics      []DiagnosticDTO      `json:"diagnostics,omitempty"`
	ExistingSourceID domain.MatchSourceID `json:"existingSourceId,omitempty"`
	ExistingName     string               `json:"existingName,omitempty"`
	UsedBy           []UsageRef           `json:"usedBy,omitempty"`
	RuleIndex        *int                 `json:"ruleIndex,omitempty"`
	EntryIndex       *int                 `json:"entryIndex,omitempty"`
	Entry            *string              `json:"entry,omitempty"`
	Fault            string               `json:"fault,omitempty"`
	Ref              *SliceRefDTO         `json:"ref,omitempty"`
}

// admission refuses what a domain constructor wouldn't admit from the page: a pattern Go can't read
// names its cause, a slot with no name or with rules it can't take says so, and anything else is a request the page never makes.
func admission(err error) *Answer {
	var parse *syntax.Error
	var refusal *CommandError
	switch {
	case errors.As(err, &refusal):
		return refusal.answer()
	case errors.As(err, &parse):
		return answerOf(http.StatusUnprocessableEntity, errorBody{Kind: string(KindValidation), Reason: RefusedPattern, Message: sentence(err), Detail: patternCause(parse)})
	case errors.Is(err, domain.ErrNoName):
		return invalid(RefusedNoName, sentence(err))
	case errors.Is(err, domain.ErrTooManyRules):
		return invalid(RefusedTooManyRules, sentence(err))
	}
	return invalid(RefusedMalformed, sentence(err))
}

// entriesRefused refuses pasted entries, naming the line that isn't one.
func entriesRefused(err error) *Answer {
	var line rulelist.LineError
	switch {
	case errors.As(err, &line):
		return answerOf(http.StatusUnprocessableEntity, errorBody{Kind: string(KindValidation), Reason: RefusedBadEntry, Message: sentence(err), Detail: line.Error()})
	case errors.Is(err, rulelist.ErrTooLarge):
		return invalid(RefusedTooLarge, sentence(err))
	case errors.Is(err, rulelist.ErrTooManyEntries):
		return invalid(RefusedTooManyEntries, sentence(err))
	case errors.Is(err, rulelist.ErrBinaryFormat), errors.Is(err, rulelist.ErrAmbiguousJSON):
		return invalid(RefusedUnsupportedFormat, sentence(err))
	case errors.Is(err, rulelist.ErrDeeplinkNotSupported):
		return deeplinkRefused()
	}
	return invalid(RefusedNoEntries, sentence(err))
}

// fetchRefused maps a synchronous feed read failure to a validation refusal without ever
// quoting the URL, headers, or body. missing names the picked tags a bundle lacked.
func fetchRefused(code fetch.FailureCode, missing []string) *Answer {
	return fetchRefusal(code, missing).answer()
}

func fetchRefusal(code fetch.FailureCode, missing []string) *CommandError {
	invalid := func(reason Reason, message string) *CommandError {
		return &CommandError{Kind: KindValidation, Reason: reason, Message: message}
	}
	switch code {
	case fetch.FailTooLarge:
		return invalid(RefusedTooLarge, "The rule list is too large.")
	case fetch.FailTooManyEntries:
		return invalid(RefusedTooManyEntries, "The rule list has too many entries.")
	case fetch.FailNoUsableEntries:
		return invalid(RefusedNoEntries, "No domains or IPv4 addresses were found.")
	case fetch.FailUnknownFormat:
		return invalid(RefusedUnsupportedFormat, "That file isn't a rule list the gateway can read.")
	case fetch.FailMalformed:
		return invalid(RefusedUnsupportedFormat, "That routing profile is written wrong.")
	case rulelist.FailFormatChanged:
		return invalid(RefusedFormatChanged, "That URL holds something else now. Inspect it again.")
	case rulelist.FailMissingTag:
		return &CommandError{Kind: KindValidation, Reason: RefusedMissingTag, Message: "Some tags aren't in the bundle.", Detail: strings.Join(missing, ", ")}
	case rulelist.FailBudgetExceeded:
		return invalid(RefusedBudgetExceeded, "The routes together would match more than the gateway has room for.")
	case rulelist.FailDeeplinkNotSupported:
		return invalid(RefusedDeeplink, sentence(rulelist.ErrDeeplinkNotSupported))
	}
	detail := fetchFailureDetail(code)
	return &CommandError{Kind: KindValidation, Reason: RefusedFetchFailed, Message: detail + ".", Detail: detail}
}

func deeplinkRefused() *Answer {
	return invalid(RefusedDeeplink, sentence(rulelist.ErrDeeplinkNotSupported))
}

func fetchFailureDetail(code fetch.FailureCode) string {
	if status, ok := strings.CutPrefix(string(code), "http_"); ok {
		return "HTTP " + status
	}
	switch code {
	case fetch.FailTimeout:
		return "Request timed out"
	case fetch.FailNetwork:
		return "Could not connect"
	case fetch.FailAddressBlocked:
		return "Private address blocked"
	case fetch.FailRedirectRefused:
		return "Redirect to plain HTTP refused"
	case fetch.FailTooManyRedirects:
		return "Too many redirects"
	case fetch.FailBadEncoding:
		return "Unsupported content encoding"
	case fetch.FailInvalidLocation:
		return "Must start with https://"
	default:
		return "Fetch failed"
	}
}

// patternCause is Go's parse error in the fewest words that say it. A code with no shorter words
// is Go's own.
func patternCause(e *syntax.Error) string {
	switch e.Code {
	case syntax.ErrInvalidPerlOp:
		switch e.Expr {
		case "(?=", "(?!":
			return "lookahead not supported"
		}
		return "unsupported syntax"
	case syntax.ErrInvalidNamedCapture:
		if strings.HasPrefix(e.Expr, "(?<=") || strings.HasPrefix(e.Expr, "(?<!") {
			return "lookbehind not supported"
		}
	case syntax.ErrInvalidRepeatOp:
		return "invalid repeat"
	case syntax.ErrMissingRepeatArgument:
		return "nothing to repeat"
	case syntax.ErrInvalidEscape:
		return "invalid escape"
	case syntax.ErrInvalidCharRange:
		return "invalid range"
	case syntax.ErrTrailingBackslash:
		return "trailing backslash"
	case syntax.ErrNestingDepth:
		return "nested too deeply"
	}
	return string(e.Code)
}
