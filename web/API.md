# The page's API contract

This is what the web page needs from the daemon. `internal/daemon/web.go` serves it. The page parses every answer against `src/lib/schema.ts`, which holds the JSON shapes. `tests/e2e/fake-daemon.mjs` enforces the rules below in the end-to-end checks, `tests/e2e/contract.test.mjs` holds the Go handler and the fake to the same answers, and `src/lib/write.ts` is what the page does with each answer.

All paths are under the page's base path, for example `/sidegate/`. A response means durable acceptance, not applied readiness: what follows arrives through `api/events`.

## Routes

| Method and path | Request | 2xx answer |
|---|---|---|
| `GET api/session` | | `Session`: the user, the CSRF token, the daemon's `version`, a tag such as `v0.1.0` or `dev-…` from a checkout, and `release`, the name of the release under `releases/` it runs from, `null` outside one |
| `GET api/state` | | `View`: slots, sources, groups, routes, lists and their revisions, the built-in Exits, and `gateway`, the Gateway services exit (see "Gateway services") |
| `GET api/servers?limit=&cursor=&source=&country=` | | `ServerPage`: `next` is empty on the last page |
| `GET api/analytics?from=&to=&bucket=&source=&lineage=` | `bucket` as `300s`; the last two repeat | `AnalyticsReport`, one bucket per server and step. `400 badQuery` for a read past 32768 of the daemon's buckets (a server's step holds one per probe purpose and target): name fewer servers, or ask a shorter range or a wider bucket |
| `GET api/analytics/sources?from=&to=&bucket=` | `bucket` as `300s` | `SourceReport`: per source and step, its servers' `forcedSwitchAways` and `servedSeconds` summed as `api/analytics` counts them, from no measurement, so its size is sources by steps. `400 badQuery` for a read past 32768 of them: ask a shorter range or a wider bucket. The source list and each source's heading draw their week from this one read |
| `GET api/switches` | | `SwitchEvent[]` |
| `GET api/replaced` | | `ReplacedEvent[]`, newest first: servers a refresh kept across a changed connection on a credential or name match. Moves no slot |
| `GET api/settings` | | `SettingsView` |
| `PUT api/settings` | `Settings`, with `If-Match`. It keeps the stored `checkForUpdates` | `SettingsView` |
| `PUT api/settings/check-for-updates` | `{ checkForUpdates }`, no precondition | `SettingsView` |
| `GET api/update` | | `UpdateView`, see "Updates" |
| `POST api/update/check` | `{ auto }`, CSRF only | `UpdateView`, once the check ended. `422 noReleases` to a check that isn't automatic on a development build |
| `POST api/update` | `{ version, restartsCore }`, CSRF only, sent once | `202` `UpdateView` |
| `PUT api/unifi/key` | `{ key }`, no precondition | `{}`. `422 keyRefused` or `422 notAnswering`, see "UniFi's key" |
| `PUT api/slots/{id}` | A create (`If-None-Match: *`) sends `SlotInput`, `{ name, exit }`. An Exit is required (any leaf Exit or a route). An edit (`If-Match`) sends one `SlotEdit`, see "Timed switches". See "Routes" | `SlotView` |
| `DELETE api/slots/{id}` | no body | any 2xx. `409 referenced` while UniFi routes point at it, as of the daemon's last read of its VPN Client, which a restart keeps |
| `POST api/slots/{id}/client/enable` | no body | `202`. `422` unless `unifi.client` is `disabled` |
| `POST api/slots/{id}/client/recreate` | no body | `202`. `422` unless `unifi.client` is `deleted` |
| `PUT api/gateway` | `GatewayInput`, `{ enabled, exit?, scope? }`: `If-None-Match: *` to turn it on, sending `exit`, and `scope` or none; `If-Match` with its `version` while it is on. See "Gateway services" | `GatewayView` |
| `PATCH api/gateway` | One `SlotEdit` with `If-Match`: `setExit`, `keep` or `revertNow`, never `rename` (`422 malformed`). See "Timed switches" | `GatewayView` |
| `POST api/gateway/restart-os` | no body, CSRF only | `202 {}` once `systemctl restart --no-block unifi-core.service` is started. `409 osTierOff` unless the exit is on and the gateway has `unifi-core.service`, `409 dropInMissing` unless unifi-core's drop-in is on disk and loaded by systemd |
| `PUT api/routes/{id}` | `RouteInput`, with a precondition. A default leaf Exit is required (never another route), and so is `rules`. A replace may send `[]`; a create (`If-None-Match: *`) needs at least one rule, else `422 ruleMissing`. Up to 1 MiB. See "Routes" | `RouteView` |
| `DELETE api/routes/{id}` | no body, `If-Match` optional, `If-None-Match` is `428 preconditionMissing` | any 2xx, and every slice no rule refers to any more with it. `409 referenced` naming the slots on it or returning to it |
| `PUT api/sources/{id}` | `SourceInput`, with a precondition | `SourceView` |
| `DELETE api/sources/{id}` | no body | any 2xx. `409 referenced` naming the routes, see below |
| `POST api/sources/{id}/refresh` | no body, or `{ userAgent }`, no precondition | `202`. `422` on a pasted source. See "Saving a source" |
| `PUT api/sources/{id}/announcement/seen` | `{ seen }`, no precondition | `SourceView`, storing the provider announcement text last marked read (`""` marks unread) without moving `source.revision`. `422 notRemote` on a pasted source |
| `GET api/sources/{id}/refreshes` | | `RefreshEvent[]`, newest first. `404` for a source that isn't there |
| `GET api/sources/{id}/url` | | `{ url }`, the source's URL with its token, for its editor. `404` for a pasted source |
| `GET api/sources/{id}/text` | | `{ text }`, a pasted source's servers as one document, for its editor. `404 sourceGone` for no source, `422 notManual` for one with a URL, `422 mixedFormats` for servers no one text can show. See "A pasted source's servers" |
| `GET api/sources/{id}/servers/{id}/text` | | `{ text }`, the text one server of a pasted source was read from. The second id is the server's lineage. `404 serverGone` for one it doesn't list, and refused as the source's text is for the source |
| `POST api/sources/{id}/servers` | `{ text }` with `If-Match`, up to 1 MiB | `SourceView`, with every server the text lists added, one the source lost to a paste back under its id. `422 alreadyListed` for one the source has |
| `PUT api/sources/{id}/servers/{id}` | `{ text }` with `If-Match`, up to 1 MiB | `SourceView`, with that server replaced by the text's one server, under its own id. `422 tooManyServers` for text of more, but for the proxies a Clash proxy dials through |
| `DELETE api/sources/{id}/servers/{id}` | no body, with `If-Match` | `SourceView`, with that server a tombstone. `409 referenced` naming the slots and rules whose Exit it is |
| `PUT api/groups/{id}` | `GroupCreate` with `If-None-Match: *`, `GroupInput` with `If-Match`. See "Filters" | `GroupView` |
| `DELETE api/groups/{id}` | no body | any 2xx. `409 referenced` naming the routes |
| `PUT api/groups/{id}/ticked/{id}` | `{ ticked }`, no precondition. The second id is the server's lineage | `GroupView` |
| `PUT api/lists` | `MatchSourceInput`, with `If-None-Match: *`: pasted text, or a feed's URL. The daemon makes the id. Up to 1 MiB | `MatchSourceView`. `409 duplicateUrl` naming the feed that reads the URL. See "Lists and feeds" |
| `PUT api/lists/{id}` | `MatchSourceInput`, with `If-Match` | `MatchSourceView` |
| `DELETE api/lists/{id}` | no body, `If-Match` optional, `If-None-Match` is `428 preconditionMissing` | any 2xx, its slices and a feed's URL with it. `409 referenced` naming every rule that refers to it |
| `POST api/lists/{id}/refresh` | no body | `202 {}`, paused or not. `404 listGone` for pasted text |
| `GET api/lists/{id}/text` | | `{ revision, text }`, a pasted list's text and the revision it is of. `404 listGone` for a feed |
| `GET api/lists/{id}/url` | | `{ revision, url }`, a feed's whole URL for its editor, never cached. `404 listGone` for pasted text |
| `GET api/lists/{id}/catalog` | | `CatalogView`, a bundle's tags. `404 listGone` for anything else |
| `POST api/lists/inspect` | `{ url }` or `{ sourceId }`, CSRF only | `ListInspection`. See "Lists and feeds" |
| `POST api/match` | `MatchInput`, CSRF only, up to 1 MiB | `MatchResponse`. `422 badDestination`, `ipv6Destination` or `privateDestination`. See "Match tests" |
| `POST api/groups/preview` | `{ members }`, CSRF only | `GroupPreview` |
| `POST api/servers/{id}/probe` | no body | `ProbeResult`. `404` for a server with no route |
| `GET api/events` | | server-sent events, see below |

The page reads slots, sources, routes and lists from `api/state`, so there is no `GET` of any of them. `bucket` must be a whole number of 5 minutes, or the read is refused with `400`. Each bucket starts at a multiple of `bucket` since 1970, whatever `from` is, and the first and last can hold less than a whole step. A probe of a server the core can't run, or that left its source, is a `404`. Any other server gets a probe route for the length of its test, and a test whose route doesn't come answers `unknown`, never `failed`.

`udp` in `api/servers` is what a server's DNS checks over UDP add up to. Only a server a slot is on is checked. It is `passed` after a check passed, and one or two failures since don't change it. It is `failed` after three failures in a row, until one passes. It is `unknown` before the first check, and when the newest check couldn't say anything, as when every server fails at once. A slot moved off a `failed` server to one that `passed` shows the reason `udpMove`, and its open connections close as for a Failover.

Ids are the client's, random, and never derived from a name: a PUT to an unused id is a create. A source's `url` is `https` only: an `http` address is `422`, and a redirect to one fails the fetch with `redirect_refused`. It comes back only on its own route, never in a view, and `null` in a replace leaves the stored one as it is. A fetched source's `origin.host` is its URL's host alone, in lower case and an IPv6 literal bracketed, which carries no token, so its editor can show `https://<host>/•••`. Each fetched source sends a device ID of its own, made when it is created, for panels that limit devices. A source's `addedAt` is when it was created, kept across renames and restarts, and `null` for a source stored before the daemon kept it. `userAgent` is what the provider sees: empty means `Happ/3.0.0`, since some providers answer `404` to a name they don't know. A source whose name follows its provider's title or URL host, and finds that name taken, is numbered: `Aurora 2`.

## Filters

A group's `members` are its rule: conditions, joined by AND. Each set condition is `{ not, values }`: is any of the values, or with `not` none of them. Is any of no values isn't set. Is none of no values is set and passes every server, which is what a group that excluded only a deleted source is left with. `include` and `exclude` are case-insensitive RE2 patterns over a server's label and every tag it was seen under. `box` is the condition on a server's tick: `"ticked"`, `"unticked"`, or `null`, unset. Any other value is `422`. A group's `ticked` lists the servers ticked in it by lineage. A tick is a fact about the server in that group and changes no member while `box` is `null`. `PUT api/groups/{id}/ticked/{id}` saves one at once, `{ "ticked": true }` or `false`, with no precondition and with the group's `revision` unchanged, so a rule edit open beside it still saves. Ticking a server the gateway doesn't know, or a tombstone, is `422`. Unticking any is allowed. A create is `GroupCreate`, the name, the rule and `ticked` in one write, so the group and its ticks are stored together or not at all. `ticked` is a list, `[]` for none: a create without it, or with `null`, is `400 malformed`. Its ticks follow a tick's rules, and one named twice, empty or `null` is `422 malformed`. A create that no server could ever pass is `422 ruleMissing` and stores nothing: one with no condition set, or with `"box": "ticked"` and nothing ticked, whatever else is set. A rule no server matches today is stored, and so is one whose conditions can't both hold, such as an include and an exclude that are the same pattern, or ticks the other conditions leave out. A replace is `GroupInput`: it keeps the stored ticks, and one that sends `ticked` is `400`. Only a create is held to the rule: a replace or a source's delete can still leave a group with no server. A source has no rule: every present server it lists is offered, and a `SourceInput` that sends `pick` is `400`. The step to state version 14 drops each source's stored rule, so a group's rule then matches a server that rule left out.

On a group, conditions that are all unset, `box` included, match nothing, so a hand-picked group is `"box": "ticked"` alone, and `resolved` is the present servers every set condition matches. A group preview returns `matched`, the present servers every set condition but `box` matches, and the page applies `box` from the ticks it shows. A group stored before ticks keeps its conditions and reads its hand lists as nothing: a group of picks alone matches nothing until its servers are ticked and its box condition set. Each place in a server's `seen` is a config's outbound: `position` counts the config's proxy roots from 1 in provider order, valid or not, and `configKey` names the config across refreshes. A position only shows where a server sits: no rule, name or country reads it.

### The feed

A source's `feed` is what its latest document listed, and is `null` until a document is read: a subscription's next refresh after the step to state version 13, and pasted text when it is pasted again. Its `configs` come in the document's order, each with its `place`, its item in the document's list from 1, its `name`, `servers`, the proxy roots that became a server, and `skipped`, its other outbounds by `index` in the config's outbound list from 1. A `key` names the config as `configKey` does in `seen`, and is `null` for a config with no server. A skipped outbound has a `reason`: `helper`, a utility such as freedom or blackhole with its `protocol`; `hop`, one another outbound dials through, so it is part of that server; `refused`, a proxy root the core can't run, with its `position` among the roots and the parser's `code` and `field`; or `placeholder`, a root at an unspecified address (`0.0.0.0` or `::`), which panels send to show a notice such as an expired subscription as a server's name, so it raises no diagnostic. So a config's roots are the indexes no helper or hop holds, in position order, and the page lays a config's outbounds out in feed order from `seen` and `skipped` alone. A config whose outbounds repeat a tag is refused whole: each of its roots is `refused` with `duplicate_tag` on `tag`. An item with no server the gateway can run, such as a config of only utility outbounds, still counts, so places can skip a number. A document that lists its configs in another order moves `place` and nothing else.

A server's `label` is its `name` and its `number`. `name` has the parts of its name the feed gives, each plain: `remarks`, its home config's remarks, and `tag`, its tag there. A part that is only flags is no part, so a server whose remarks and tag are each a flag has a null `name` and its flag only as its country. At least one of them is set, and a server with no home has only its most frequent `tag`. `name` is null when the feed names the server nowhere, and the label is "Server". `home` is the `configKey` of the config it is named from, which `seen` and the feed carry, or null. A server whose home has no remarks and calls it by no tag has a `home` and a null `name`. A share link, a Clash proxy, a sing-box outbound and a SIP008 server each give their one name as their config's remarks, and their place in `seen` has an empty `tag`. `number` is from 2, added to tell two servers of one name apart. `country.source` says where its country came from: `rule`, an owner's rule over its name, `tagFlag`, the one flag its tags carry, `configFlag`, the one flag its home's remarks carry, or `unknown`. The page draws a name from `name` and `number`, never by splitting `label`, and lists a source's servers under their `home` when one config is home to more than one of them.

The daemon answers only requests its nginx hook vouched for as an admin session. The hook sets `X-Sidegate-Auth` from UniFi's login subrequest, `X-Sidegate-Role` from UniFi's `X-UserRole`, and `X-Sidegate-Proof` to a random value only root can read, replacing whatever the browser sent in each. Without both the auth and proof headers the answer is a `401` with no `kind`; with a role other than `owner` or `admin` (including View-Only, member, custom roles, API keys, or peer tokens) the answer is a `403` with no `kind`. The page reads both as coming from in front of the daemon. So being allowed on the socket isn't enough, non-admin accounts are excluded, and a changed login contract closes the page.

UniFi's login runs a CSRF check of its own in front of the daemon. A `PUT`, `POST` or `DELETE` must carry the session's UniFi token in `X-Csrf-Token`, or nginx answers `403` from the auth subrequest and the daemon never sees the request. nginx hands the token out in `X-Csrf-Token` on a 200, 201, 204, 206, 301, 302, 303, 304, 307 or 308 answer to a request that carried none, the codes nginx's `add_header` covers without `always`, so the page keeps the latest it has seen and sends it on every mutation, previews included. It sends none until it has seen one. The hook clears `X-Csrf-Token` before the daemon, which keeps its own check below, since UniFi's doesn't run on a console with it turned off.

A `401` or `403` with no `kind` was refused in front of the daemon, so that attempt stored nothing. On the first such refusal the page reads `api/session` again, which brings both tokens anew, and sends the write at once under the same key; a failed read of `api/session` still sends it, so a signed-out session is answered by its own `401`. A second refusal ends the write: "session expired" or "UniFi refused" with Sign in, or, when an earlier attempt may have landed, no answer, settled by a fresh read.

## Every mutation

A mutation is anything but `GET`. Every answer to one that takes a key carries `Sidegate-Revision`, the view revision the write was committed at, and the first answer's for a replay. Every write the daemon takes moves the view's revision, one that changed nothing included, so a view at that revision shows the write. A `412`, a daemon refusal and each refusal in the list below carry it too. A `5xx` carries the current one, since it committed nothing. It is the number "Read your own write" compares.

```
HTTP/1.1 200 OK
Sidegate-Revision: 42
```

Checks run in this order, and none of the refusals in this list is remembered under the key:

1. `X-Sidegate-Csrf` must match the daemon's token, from `api/session`, or `403` with kind `csrf`. The page fetches `api/session` again and resends once under the same key.
2. `Idempotency-Key` must be present, or `400` with kind `validation`.
3. A request with a body must have `Content-Type: application/json`, or `415` with kind `validation`. A request with no body needs no `Content-Type`, and sends none: `DELETE`, probe and a refresh that carries no User-Agent are like this.

### Routes that take the CSRF check only

A preview stores nothing, so `POST api/groups/preview` takes `X-Sidegate-Csrf` and no `Idempotency-Key`. Its answer is never remembered. An inspection stores nothing either, so `POST api/lists/inspect` is the same, and so is a match test, `POST api/match`. So do `POST api/update/check` and `POST api/update`: an update's result is read from `GET api/update` and not answered, so a lost answer needs no replay. So does `POST api/gateway/restart-os`: a restart's outcome is read from `gateway.osStatus`. None of the six carries `Sidegate-Revision`.

`PUT api/sources/{id}`, `POST api/sources/{id}/servers`, `PUT api/sources/{id}/servers/{id}`, `PUT api/lists`, `PUT api/lists/{id}`, `PUT api/routes/{id}` and `POST api/match` accept up to 1 MiB, because pasted text and a route's rules are big, and the nginx hook passes a body that size. Every other mutation accepts 64 KiB.

## Revisions and preconditions

A revision is a non-negative integer. At one id it counts up by one, also across a delete and a create at that id, so an old `If-Match` can never pass on a new item. A slot names it `version`. Sources, groups, routes, lists and settings name it `revision`. The page reads it from the JSON of a 2xx, so a 2xx needs no `ETag`.

A versioned PUT carries exactly one of these:

| Header | Meaning | Refused with |
|---|---|---|
| `If-None-Match: *` | Create: nothing is stored at this id | `412` if something is |
| `If-Match: "<revision>"` | Replace: this revision is stored | `412` if another is, `404` if nothing is |
| neither, or both | | `428` with kind `validation` |

Settings always exist, so their PUT is always a replace. `checkForUpdates` says whether the page checks for a newer release, and is `true` until the owner turns it off; a settings body stored before it existed reads `true`. Only `PUT api/settings/check-for-updates` changes it, `{ "checkForUpdates": false }` or `true`, at once and with no precondition, as a tick is. A `Settings` that sends it, or a check that leaves it out or sends anything but `true` or `false`, is `400 malformed`. Either write moves the settings `revision`, so a Retention edit open beside the box saves over the revision it reads then.

`PUT api/settings/fake-dns` replaces only the FakeIP DNS settings under the shared settings revision. Its body has `enabled` (boolean), `listen` (gateway LAN IPv4), `clients` (client IPv4 CIDR), `upstream` (DNS IP or URL), `domains` (newline-delimited DNS suffixes) and an optional `route` (existing route ID). An omitted or empty `route` selects the manual suffix list. An enabled route selection follows the route's ordered domain matches, referenced lists and default exit. A route used by enabled FakeIP DNS is protected from deletion. The reply is `SettingsView`, with the saved values under the optional `fakeDNS` key. A missing key means the feature is off. Invalid settings return `422 dnsSettings`. A successful save records intent and the runtime applies it on its next pass.

`PUT api/settings/mixed-proxy` replaces the mixed proxy settings under the same revision. Its body has `enabled` (boolean), `listen` (gateway LAN IPv4), `port` (TCP port, 1024–65535 when enabled) and `server` (one catalogue server ID when enabled). It returns `SettingsView` with the optional `mixedProxy` settings. A missing key means the proxy is off. Invalid settings and a server removed from the catalogue return `422`.

A `412` names the revision stored at the moment of the refusal, because a later read may find a third writer's revision instead. It does so in the body and in `ETag`:

```
HTTP/1.1 412 Precondition Failed
ETag: "6"
Content-Type: application/json

{ "kind": "staleRevision", "message": "Changed by another editor.", "revision": 6 }
```

The page takes the body's `revision` first, then `ETag`, weak or strong. With neither, it reads the item to name the revision in the conflict it shows.

A `404` on a replace means the item is gone. A form that opened as a create goes back to creating at the same id with the draft kept, so the id must be free again after a delete. An editor of an existing item shows the failure and keeps the draft.

## Idempotency

The key belongs to one user action, and the page sends an action again unchanged when it can't tell whether it landed. These rules make that safe.

- **Fingerprint.** A key is tied to the method, path, `If-Match`, `If-None-Match` and body bytes of its first request.
- **Replay.** The same key with the same fingerprint gets the first answer's status, body and headers, with no second write and no fresh precondition check. A `412` and any other 4xx from the handler are replayed like a 2xx.
- **Reuse.** The same key with another fingerprint gets `422` with kind `validation`, and writes nothing.
- **5xx is not remembered.** The key stays free, so the resend is processed as a first request. A 5xx must therefore mean nothing was committed.
- **Durability.** The answer is stored in the same transaction as the write, so a crash can't commit one without the other.
- **Concurrency.** Two requests under one key are serialized: the second gets the first's answer.
- **Retention.** Keep a key for at least 24 hours, across restarts. The page sends a key again for at most 30 s by itself, and later only when the reader presses the same request again after it ended with no answer, a toast's Retry or an unchanged Add, while the page is open; nothing is kept across a reload. A resend after expiry is a first request again: its precondition still stops a second commit, a `412` on a create is read as that create, and on a replace the page shows a conflict naming what is stored, which is true whoever stored it.

A replay says only that that old write happened. It carries the first answer's `Sidegate-Revision`, so the page settles it on a view at or past that, which shows whatever came after.

## Read your own write

A read answered after a 2xx must show that write or a later one. `api/state` and `api/settings` can't come from a cache older than the last commit: the page settles a write only on a view at or past the answer's revision, and an older one would leave the write Pending until a newer read.

A write has settled on the page once `api/state`'s `revision` is at or past the answer's `Sidegate-Revision`, or for settings once `api/settings`' `revision` is at or past the answer's. Both numbers are the daemon's and only grow, so no ordering of tabs, replays or late answers can settle a write on a view older than it.

## The page's writes

A write goes again under its key at 1, 2, 4, 8 and 15 s after it was first sent, `api/session` read again first, until an answer ends it, and is ended at 30 s as "timed out". It ends at once on a `2xx`, a `412`, the daemon's own refusal, or a plain `4xx` from in front of the daemon (`413`, `429`), which stored nothing. It goes again on no connection, a `5xx` and a `2xx` it can't read, which may have landed. A `401` or `403` from in front, or the daemon's `csrf`, heals once with `api/session` read again, and then ends. A `412` on a create is read as that create landing earlier, since only this page knew the id. A read with no answer in 10 s is failed on the page. While a write waits on a read, the page keeps a read begun after the answer, or after the 30 s end, out or due: at once, and when one ends without settling it, the next 1, 2, 4 and 8 s later, then every 10 s, one at a time.

## Errors

Every error from the daemon has this body, with `revision` only on a `412`, `detail` only on a refused pattern, a refused line of a pasted list, a failed read and a missing tag, `existingSourceId` and `existingName` only on `duplicateUrl`, `usedBy` only on `inUse`, a `UsageRef` for each route the delete was refused for (see "What a slot uses"), and `ruleIndex` only on a route's save refused for one of its rules, from 0: with `entryIndex`, `entry` and `fault` (`invalid`, `private` or `ipv6`) for an entry of its own that is none, as typed and by its index from 0, or with `ref`, `{ source, slice }`, for a slice it refers to:

```json
{ "kind": "validation", "reason": "sourceEmpty", "message": "That source has no servers now.", "revision": 6 }
{ "kind": "validation", "reason": "badRuleEntry", "message": "\"10.0.0.1\" is no domain or public IPv4 range.", "ruleIndex": 1, "entryIndex": 0, "entry": "10.0.0.1", "fault": "private" }
{ "kind": "validation", "reason": "missingTag", "message": "Some tags aren't in the bundle.", "detail": "netflix", "ruleIndex": 0, "ref": { "source": "4f1c…", "slice": "netflix" } }
```

`reason` names the cause, one name per cause, and the page words it from its one table, `REFUSAL_WORDS` in `src/lib/troubles.ts`. `message` is a sentence for the CLI and the log; the page shows it only for a reason it has no words for. The reasons are `Reason` in `internal/daemon/refusals.go`, and `tests/wire/enums.json` holds that list and the page's table equal:

| Reason | Cause |
|---|---|
| `noRoute` | No route at that path |
| `badQuery` | A read's query: `limit`, `from`, `to`, `bucket` or the range they make |
| `keyMissing` | No `Idempotency-Key` |
| `keyReused` | The key was sent with another request |
| `tokenExpired` | `X-Sidegate-Csrf` isn't the daemon's token (kind `csrf`) |
| `tooLarge` | The body is over its limit |
| `notJSON` | A body that isn't `application/json` |
| `malformed` | A request not in the expected form, or a rule or Exit the page never sends |
| `preconditionMissing` | Neither or both of `If-Match` and `If-None-Match` |
| `stale` | Another revision is stored (`412`) |
| `unavailable`, `busy`, `notSaved`, `probeUnfinished` | The gateway couldn't answer, was busy, couldn't commit, or a Test didn't finish (`503`) |
| `badId` | An id that isn't 1 to 32 letters, digits, dashes and underscores |
| `badUserAgent` | A User-Agent that isn't one line of at most 200 characters |
| `badRefresh` | A negative refresh interval, or a feed's outside 15 minutes to 7 days |
| `notHttps` | A source or feed URL that isn't `https`, or one with user info, an empty or invalid port, a scoped IPv6 address or a host of non-ASCII bytes |
| `slotGone`, `groupGone`, `sourceGone`, `routeGone`, `serverGone` | What the write names isn't there, or is a tombstone |
| `notTestable` | A Test of a server the core can't run, or that left its source |
| `groupEmpty`, `sourceEmpty`, `builtInEmpty` | An Exit on a group or source no present server is in, or on All servers when no source has one the core runs |
| `listGone` | A rule, or a write, a refresh, or a text, URL or catalog read, names a list that isn't there, or a list of the other kind (`404`; `422` inside a route's save, with `ruleIndex` and `ref`) |
| `sliceEmpty` | A rule newly refers to a slice nothing is stored of, such as a profile's cell it doesn't hold, or matches nothing at all |
| `repeatedRef` | One slice referred to twice in one route |
| `ruleEmpty` | A rule with no entry of its own and no ref |
| `duplicateUrl` | Another feed reads that URL, however it is written (`409`, kind `conflict`). `existingSourceId` and `existingName` name it |
| `formatChanged` | The URL holds another kind than the feed did: inspect it again |
| `bucketRemoved` | A new ref to a profile's cell its profile no longer holds, or a new URL whose profile lacks a cell a rule stands for |
| `tooManyRules` | More than 32 rules on one route |
| `tooManyEntries`, `noUsableEntries` | Entries past 250,000, or none. Past 512 KiB of pasted text or 8 MiB fetched they are `tooLarge`. A rule's own entries past 64 or 4 KiB, or its refs past 64, are `tooManyEntries` too, with `ruleIndex` |
| `badRuleEntry` | A pasted line that is no entry: `detail` names the line and why, `Invalid entry on line 3`, `Private IP range on line 2`. Or a rule's own entry that is none: `ruleIndex`, `entryIndex`, `entry` and `fault` name it |
| `unsupportedFormat` | A file the gateway can't read as a list: an unknown binary, an archive, or a compiled rule-set it can't follow |
| `fetchFailed` | A read a write needed failed. `detail` names why (e.g. `HTTP 404`, `Request timed out`, `Connection failed`) |
| `badSelection` | A ref to a slice its list can't hold: anything but `""` of pasted text or a single feed, a tag that isn't letters, digits and `-_.!` of a bundle, or anything but an action or a cell of a profile |
| `missingTag` | A tag a rule refers to isn't in the bundle, or a profile names one its bundles lack. `detail` names each, `youtube` or `geosite:twitch-ads` |
| `deeplinkNotSupported` | A Happ or INCY deeplink (`happ://`, `incy://`) where a URL or pasted entries belong: it pins the lists it names, so it never refreshes. The page says so as it is typed, before anything is sent |
| `budgetExceeded` | What the saved routes match together, each union once, would pass 500,000 entries or 32 MiB |
| `inUse` | A delete of a group, source, route or list a slot or route uses |
| `routed` | A delete of a slot UniFi routes point at |
| `sourcesGone` | A rule whose every source is gone |
| `clientsFull` | UniFi's limit of VPN Clients is reached |
| `slotsFull` | Every slot is taken |
| `reservedId` | A slot write or delete at `gateway`, the Gateway services exit's own id (`422`) |
| `gatewayOff` | A `PATCH api/gateway`, or a `PUT` with `If-Match` turning it on, while the exit is off (`404`). A `PUT` turning it off while it is off answers `200` |
| `gatewayBlock` | Block as the Gateway services exit's own Exit, on a `PUT` or a `setExit` (`422`). A route's rule may still be Block |
| `osUnavailable` | A `PUT` that leaves the exit on, on a gateway with `unifi-core.service` whose `/etc/group` has no `unifi-core` group, or gives it gid 0 (`409`, kind `conflict`) |
| `osTierOff`, `dropInMissing` | A UniFi OS restart, see `POST api/gateway/restart-os` (`409`) |
| `clientNotDisabled`, `clientPresent` | Enable of a client that isn't disabled, Recreate of one still in UniFi |
| `noReleases` | A check or an update on a build that takes none: a development build, or one that doesn't run from `releases/` (kind `unsupported`) |
| `nothingNewer` | An update while no newer release is offered |
| `offerChanged` | An update whose `version` or `restartsCore` isn't what is offered now. The page reads `api/update` again |
| `lifecycleRunning` | An update while an install, upgrade or uninstall over SSH runs (`409`, kind `capacity`) |
| `nameMissing`, `urlMissing`, `textMissing` | A name, a new source's URL or a new paste's text is empty |
| `nameTooLong` | A route or list name is longer than 48 characters (`422`) |
| `nameTaken` | A new slot's name, or the one a slot is renamed to, is another slot's or, as of the daemon's last read of UniFi, another UniFi network's, or a list's is another list's, or a route's another route's, in any casing (`422`) |
| `ruleMissing` | A new group that could hold no server: no condition set, or box is ticked with nothing ticked. A new route with no rule |
| `notRemote` | A refresh or a URL read of a pasted source |
| `notManual` | A text read, or a write of one server, of a source with a URL (`422`) |
| `tooManyServers` | An edit of one pasted server whose text lists more than one, but for the proxies a Clash proxy's dials through (`422`) |
| `alreadyListed` | Pasted servers, or an edit of one, that the source already lists, by provider ID and connection (`422`) |
| `mixedFormats` | A pasted source's text whose servers no one text can show, read with `GET api/sources/{id}/text` (`422`) |
| `originFixed` | A source changed between a URL and pasted text, or a list between pasted text and a feed |
| `retentionRange` | Retention outside 1 to 365 days |
| `keyRefused`, `notAnswering` | UniFi refused the API key sent, or didn't answer its try (`422`) |
| `noUsableServers`, `unreadableText` | Pasted text with no server the gateway can use, or none it can read |
| `badPattern` | A name pattern Go can't compile. `detail` is Go's parse error cut to its cause in its fewest words: `missing closing ]`, `invalid repeat`, `lookahead not supported` |

| Kind | Status | The page treats it as |
|---|---|---|
| `validation` | `400`, `404`, `415`, `422`, `428` | The daemon's own refusal |
| `staleRevision` | `412` | A conflict |
| `unsupported` | `422` | The daemon's own refusal |
| `capacity` | `409` | The daemon's own refusal |
| `referenced` | `409` | The daemon's own refusal |
| `conflict` | `409` | The daemon's own refusal |
| `csrf` | `403` | Resent at once with a fresh token; a second ends the write |
| `unavailable` | `503` | Unknown: the write may have landed |
| `retryable` | `503` | Unknown: the write may have landed |

The JSON `kind` is how the page tells the daemon from a proxy. The daemon's own refusal ends that write, and the page says its reason in the page's words, under the field it names or as a toast. Any other 4xx, with no such body, came from something in front of the daemon and that attempt never reached it: the write ends at once with its status, a `429` with Retry, unless an earlier attempt may have landed, when it ends with no answer and settles on a fresh read. A 5xx, a lost connection and a 2xx whose body doesn't parse may have landed, so the write is sent again under its key at the next step of the schedule.

Never put a URL with a token, a credential, raw provider JSON, a private key, command output or an SQL error in `message`: the page shows it.

### Saving a source

A refresh moves no `revision`, so a source's `PUT` is refused only by another owner's write. A refresh that sends `userAgent` is one: the daemon stores the agent on the source and fetches with it in one command, under the refresh's key and with no precondition. The agent is checked as a save checks it, one line of at most 200 characters, or `422`, and empty is `Happ/3.0.0`. Another agent than the stored one moves the source's `revision`, so an editor opened before it is refused with `412`, and a fetch already running with the old agent is dropped. The stored agent moves nothing. Any other field is `400`. A `422` for pasted text with no usable servers carries `diagnostics`.

### A pasted source's servers

A pasted source keeps the text of each server it lists apart, as a credential, never in a view: a share link as it was pasted, or a document of the format it was pasted in that lists that server alone, with every outbound or proxy it dials through. `PUT api/sources/{id}` with text replaces every server, and a server the new text lists that the source had keeps its id, as a refresh's does. `POST api/sources/{id}/servers` adds every server its text lists and changes no other. `PUT api/sources/{id}/servers/{id}` gives that one server the text's one server in its place: it keeps its id whatever the two share, so every slot, route and group tick on it stays. A server a paste dropped is missing for a while, and still the source's: an add of it brings it back under its id, and an edit of another into it makes the missing one a tombstone, so no two of a source's servers are ever one. The owner wrote every part of a pasted server, so any change of one, a paste's or an edit's, is a new revision the core dials at once, even of a Reality server name or short ID alone, which a refresh's re-pick is not. `DELETE api/sources/{id}/servers/{id}` makes it a tombstone at once, as a deleted source's servers are, unticks it in every group, and is refused while a slot, a timed switch's return or a route has it as its Exit. A source left with no server stays, with none. Each write moves the source's `revision`, so each takes `If-Match`, and its text is read as a paste is: no usable server is `422` with `diagnostics`. One text is one format, so links and a JSON outbound are two adds. A text the write drops leaves state.db's free space as a delete's does.

`GET api/sources/{id}/text` is every server's text in the source's order as one document when they are of one format that holds them together: links one to a line, Xray outbounds in one config, or one config each when any has remarks or two outbounds share a tag, sing-box outbounds, Clash proxies and SIP008 servers each in one list. A server that another dials through stays a server of its own: Xray lists one config each, and sing-box and Clash text that would list it once, or a Clash proxy's hop the source doesn't have, is the Xray configs instead. Otherwise, as for links beside JSON, it is an Xray config of each server, its remarks the server's label, written as the server is, even one the core would fail to dial. A bare Xray outbound (`{ "protocol": … }`) or sing-box outbound (`{ "type": … }`) reads as a config of that one outbound.

### Exits and switches

An Exit is one server, one group, one source, `all`, `direct`, `block`, or (on a slot) a route (`{ kind: "route", route }`). A route as a route's default or rule's Exit is `422 malformed`. A source as an Exit is a group of every present server it lists, and `all`, All servers, a group of every present server any source lists. `builtIns` in `api/state` gives All servers as a group is given: `resolved`, `firstChoice`, `order` and `moves7d`. `direct` sends the slot's new connections to the WAN and `block` drops them, with the tunnel up, no change in UniFi and no restart of the core. Their status is `direct` and `block`, `downReason` is null, and `runtime.applied.kind` says so once the core has it. Moving a slot onto, off or between them is an Exit change: open connections close, and the switch reads `exitChanged`, to or from `direct` or `block`. A slot back from them with no server ready yet selects `down` with `noExit` until one is. An Exit naming a group that resolves to nothing, or a source with no present server, is `422`.

A slot's `status` is `serving`, `checking`, `failed`, `direct` or `block`. A slot on a server, group or source that no ready server serves yet, a new one or one back from Direct or Block, the write's own answer included, is `checking` while one of its servers has no check result yet, or one is ready and the election hasn't taken it. It is `failed` with `noUsableServer` once every one has a result and none is ready, and `failed` with the pool's own reason (`serverMissing`, `serverRefused`, `noUsableServer`) when it has no server it can use. A `checking` or `failed` slot names no `server`, and `checking` has a null `downReason`, so a slot's `downReason` is never `unselected` or `noExit`; those stay in a selection.

A `SwitchEvent` names its `owner`: a slot whose default route moved on its own, a rule (`{ kind: "rule", slot, rule }`) that did, or a group, a source or All servers (`{ kind: "builtin", builtin: "all" }`) with every slot that has a route on it in `slots`, once for the whole move. A slot joining a group that other slots use moves under that group with `slots` naming it alone.

`unifi.client` is the slot's VPN Client as UniFi last showed it: `present`, `disabled` by the owner in UniFi, `deleted` from UniFi after it was bound, or `none` yet. Nothing here writes to UniFi's routes.

`unifiTrouble` in `api/state` is what keeps UniFi from making or changing any VPN Client: `noKey` when the daemon has no API key, `keyRefused` when UniFi refused it on the last pass it answered, `notAnswering` when UniFi's Network Application didn't answer two passes in a row, and null once a pass worked. The first pass UniFi doesn't answer changes nothing here, so what was shown before stays through it. A refused key stays `keyRefused`, and after the daemon's start it stays null. The daemon runs that pass again 5 s later, or sooner when a slot changes what it needs of UniFi or a key is saved. Slots keep serving through each. `unifi.acceptedAt` is when UniFi last answered the key, kept in memory: null from the daemon's start until a pass UniFi answers, which runs a minute after the last.

### Routes

A route (`RouteView`) is a named, reusable routing policy, `{ id, revision, name, default, rules, usedBy }`, that holds ordered `rules` before a `default` leaf Exit, first match first: each rule sends what it matches to an Exit of its own. Any number of slots may point their Exit at the same route (`{ kind: "route", route }`), and `SlotView.rules` projects the live per-slot route state (`SlotRuleView`) for each rule, while the slot's top-level status reflects its `default` Exit. Each rule is a route with its own selection, failover, `pending` and flows, as the default is. A rule's `id` is the client's or, left out, the daemon's, and outlives its edits and moves. A rule whose servers are all down while another route of its slot is up has its traffic dropped, and the slot's gate stays open; with every route down the gate closes, as a slot with no rules does. `applied` is what the core's readback shows the rule on. `entriesPending` says the core still holds what the rule matched before its last change.

A rule (`RouteRuleView`) is `{ id, inline, refs, exit, domains, ips }`. It matches the union of its own entries, `inline`, 0 to 64 of them in 4 KiB, and the slices of lists it refers to, `refs`, 0 to 64 `SliceRef`s, `{ source, slice }`, at least one of either. `domains` and `ips` count that union. A `SliceRef`'s `slice` is `""` for the whole of pasted text or a single feed, a tag of a bundle (`netflix`), or one of a routing profile's cells (`proxy:domains`, `block:ips`, …). One route refers to each slice once (`repeatedRef`). The core matches each rule's domains and then its IPs, rule by rule in order, one pair of lists per distinct union.

`RouteInput` is `{ name, default, rules }`, each rule `{ id?, inline, refs, exit }`. An entry of `inline` is typed as a pasted line is: a domain, `domain:`/`full:`, a Clash or Surge rule, AdGuard's `||x^`, or a public IPv4 address or CIDR; the daemon stores it in the core's syntax (`example.com` as `domain:example.com`, `203.0.113.7` as `203.0.113.7/32`), each once in the order first typed, and the first that is none is `422 badRuleEntry` naming its rule, its index, the entry as typed and why. A save that newly refers to a tag of a bundle not loaded yet reads the bundle first, once for every such tag of it, under one 45 s deadline for the whole save, paused or failing or not, and stores the route and those tags in one commit; a tag the bundle lacks, or a read that fails, stores nothing and names the rule and the ref. A write of the bundle that lands while it reads makes the daemon read it again, once at most. A tag already loaded is never read for a save. A ref to a profile's cell its profile dropped is refused (`bucketRemoved`) unless the route had it. Every slice no saved rule stands for any more goes with the save: a bundle's tag, and a profile's dropped cell. What the saved routes match together, each union once, stays within 500,000 entries and 32 MiB (`budgetExceeded`), checked on a route's save and a list's edit or refresh, never on a slot's Exit.

A rule added, removed, reordered or made to match something else ends open connections on every slot using that route once the core reads back as saved, and so does an owner's edit that changes what a list matches: pasted text, or a feed's new URL. Renaming a route ends no connections. An Exit's change ends them as any does. A feed's refresh ends none. `usedBy` on a group, source or list carries `{ kind: "slot", slot }` for direct slot uses and `{ kind: "route", route, rule }` (`rule: null` for `default`) for route uses; `usedBy` on a route carries `{ kind: "slot", slot }` for each slot pointing at it and `{ kind: "slotRevert", slot }` for each whose timed switch returns to it; either carries `{ kind: "gateway" }` and `{ kind: "gatewayRevert" }` for the Gateway services exit.

### Lists and feeds

A list (`MatchSourceView`) is pasted text, `{ kind: "manual", id, revision, name, slices, usedBy }`, or a feed, `{ kind: "feed", id, revision, name, address, hasHidden, holds, refreshEverySeconds, paused, dueAt, fetch, slices, usedBy }`, and can't change between them (`originFixed`). Every list's name is its own among them all, in any casing. `slices` is every slice stored of it, `{ slice, domains, ips, skipped, updatedAt, failure }`: the whole (`""`) of pasted text or a single feed, each tag of a bundle a rule loaded, and each cell of a profile. `updatedAt` is when its entries last changed, `null` for one not loaded yet, which a rule's save reads before it newly refers to it, and `failure` why its last read kept what it held (`missing_tag`, `missing_upstream` for a profile's cell its profile dropped, kept while a rule stands for it). `usedBy` is every rule that refers to it.

A feed is one URL the gateway fetches on a schedule. `holds` is what it holds: `{ kind: "single" }` for one list, `{ kind: "geodat", format: "geosite" | "geoip", tags }` for Xray's `geosite.dat` or `geoip.dat` of tagged lists, up to 32 MiB, `tags` counting its catalog, or `{ kind: "profile", profileName, order, defaultExit }` for a routing profile, as it last said. `GET api/lists/{id}/catalog` answers a bundle's `CatalogView`, `{ revision, tags }`, each tag `{ name, domains, ips, skipped, loaded, failure }` as its last read counted it, with each tag a rule loaded that the bundle no longer holds. `fetch` is `{ outcome, checkedAt, updatedAt, failures, failureCode, retryAfter, missingTags }`, `outcome` one of `never`, `ok`, `unchanged`, `partial` (some tags of a bundle took the read and some didn't) and `failed`, and `missingTags` the qualified tags a profile's bundles lacked (`geosite:twitch-ads`), `[]` for none. `refreshEverySeconds` is 15 minutes to 7 days, and 0 or left out on a create is 6 hours.

A single feed's slice takes each read whole. A feed whose URL holds another kind than it did keeps what it held, `format_changed`, until the URL holds that kind again. A bundle's read is one download for its catalog and every tag stored of it: each takes its entries or keeps all it held, its slice's `failure` naming why, while the rest move on, and the feed then reads `partial`, or `failed` when none took. A feed keeps the validators of a read every slice took whole, and a partial read, a new URL, or a slice not loaded yet sends none, so its next read is of the body. A frame of a bundle cut short or written wrong fails the whole read.

Entries may be plain domains/IPv4 CIDRs, Xray `domain:`/`full:`, Clash/Mihomo YAML (`payload:`, `- '…'`, `+.x`) or its compiled `.mrs`, Surge/Shadowrocket (`DOMAIN-SUFFIX,`, `DOMAIN,`, `HOST-SUFFIX,`, `HOST,`, `IP-CIDR,`), AdGuard (`||domain^`), hosts (`0.0.0.0`/`127.0.0.1`), or sing-box JSON `rule-set` or its compiled `.srs`. A file the gateway can't read is refused (`unsupportedFormat`). Pasted text is refused at its first invalid entry, except an IPv6 one, which it skips and counts in `skipped` as a fetched list does; a fetched list skips every unsupported line and counts it there.

`MatchSourceInput` is `{ kind: "manual", name, text }`, a `text` left out keeping the stored one, or `{ kind: "feed", name, url, refreshEverySeconds, paused }`, a `url` left out keeping the stored one, and a schedule or pause left out keeping its own. A new feed's URL is read first, for the body, and holds whatever it holds: one list, which it stores whole; a bundle, whose catalog it stores and no tag; or a profile, whose cells it stores. A read that fails is refused (`fetchFailed`, `unsupportedFormat`, `noUsableEntries`, `tooLarge`, `tooManyEntries`, `missingTag`, …). A URL another feed reads is `409 duplicateUrl`, `existingSourceId` and `existingName` naming it, and two makes of one URL at once make one feed. A feed's new URL is read first for the body, for every slice it holds, holding the same kind (`formatChanged`), and refused unless each slice a rule stands for takes it (`missingTag`, `bucketRemoved`); a slice no rule stands for that it lacks goes. A paused feed is read only when pressed, by `POST api/lists/{id}/refresh`, and a read under way when it was paused is dropped. The page waits 60 s for a feed's write.

A URL is `https`, with no user info, and one URL is one feed however it is written: the scheme and host compare in lower case, an IP literal as it is canonically written, port 443 as none, an empty path as `/`, and a fragment not at all, while the path and query compare byte for byte. The URL can hold a token, so no view holds it. `address` is its host, port and path, with no scheme and no query, and `hasHidden` says it held more. A feed on a host a VPN subscription is fetched from shows its host alone, `hasHidden` `true`, whichever was saved first, since such a provider writes its token in the path. The answer to `PUT api/lists` and `PUT api/lists/{id}` is kept as its key's receipt, so a feed's `address` there is the host alone, `hasHidden` `true` when the URL has a path or a query: a subscription added later on that host can't hide what a replay gives back. The view in `GET api/state` shows the path. `GET api/lists/{id}/url` gives the whole URL back to its editor.

`POST api/lists/inspect` reads what a URL holds and stores nothing. `{ url }` of a URL a feed reads answers `{ kind: "existing", existingSourceId, name, holds }` without reading it. Otherwise it reads it, and so does `{ sourceId }` for a stored feed, whose URL never comes back this way, and answers `{ kind: "inspection", existingSourceId?, format, … }`: `{ format: "single", entries: { domains, ips, skipped } }` for one list, `{ format: "geosite" | "geoip", tags: [{ name, domains, ips, skipped }] }` for a bundle, its tags in order of name, or `{ format: "profile", profile }` for a routing profile. The page waits 60 s for it.

`DELETE api/lists/{id}` deletes a list no rule refers to, with its slices and a feed's URL.

### Match tests

`POST api/match` tests one destination against what the daemon last published, reads no URL and stores nothing. `MatchInput` is `{ query, draft? }`: `query` is a host name or an IPv4 address, surrounding spaces, upper case and a trailing dot dropped; `draft` is a route's rules as an editor holds them, `{ rules: [{ id?, inline, refs }] }`, at most 32, entries as typed. It answers `MatchResponse`, `{ kind: "domain" | "ipv4", normalized, matchedSlices, routes, draft? }`. `matchedSlices` is every stored slice that holds the destination, as `SliceRef`s. `routes` is each saved route's verdict, `{ route, winner, shadowed, earlierOtherKind, matchedRefs, matchedInline }`, read in the core's order: each rule's domains and then its IPs, the first to match winning. `winner` is the index of the rule that takes it, `null` for the default; `shadowed` the later rules that match it too; `matchedRefs` (`{ ruleIndex, source, slice }`) and `matchedInline` (`{ ruleIndex, entry }`) what of each rule holds it; `earlierOtherKind` the rules before the winner, or every rule with none, that hold entries of the other kind: IPs for a domain, whose address a connection may go to first, and domains for an address, by which a sniffed connection may be taken first. `draft` is the same of the draft's rules, with `unloadedRefs`, the refs that hold nothing stored to match (a tag not loaded yet, a list that isn't there), and `faults`, `{ ruleIndex, entryIndex, entry, fault }` for each entry that is none. A domain matches a `full:` entry of the same name, or a `domain:` entry of it or of one of its parents; an address matches a prefix that holds it. Anything else is `422`: `badDestination` for no host name or address, `ipv6Destination` for an IPv6 address, and `privateDestination` for a private or unroutable IPv4 address, which no list holds.

### Routing profiles

A URL can hold a Happ or INCY routing profile: a JSON object of up to six buckets, `BlockSites`, `BlockIp`, `ProxySites`, `ProxyIp`, `DirectSites` and `DirectIp`, each a list of Xray entries, beside the URLs of the `geosite.dat` and `geoip.dat` its `geosite:` and `geoip:` entries name tags of, and the order the buckets match in. A bucket's action is its field's (`block`, `proxy`, `direct`) and its kind is `domains` for `…Sites` and `ips` for `…Ip`. A bucket that is `null`, left out, or `[]` is none; one of any other type fails the profile (`malformed`). Only the buckets and that order are applied; every other field, such as `DnsHosts` or `FakeDNS`, is ignored and named. A `happ://` or `incy://` deeplink embeds a profile whose bundle URLs are pinned, so it is refused wherever a URL or pasted entries belong (`deeplinkNotSupported`).

An inspection of a profile's URL answers `profile: { name, defaultExit, order, routeOrder, domainStrategy, fingerprint, ignored, buckets }`. `defaultExit` is where what no bucket matches goes, `proxy` when the profile's `GlobalProxy` is on and `direct` otherwise. `buckets` holds each bucket it holds, in the order they match, every `Sites` bucket by the route order before every `Ip` one, each as `{ bucket, cell, action, kind, domains, ips, skipped, missing }`, `cell` the slice it is stored as (`block:domains`): `missing` names the tags of it its bundles lack (`geosite:twitch-ads`). The profile's bundle URLs never come back.

A profile is read whole each time, the profile and each bundle it names once, never on a validator, since a bundle's URL may hold other lists while the profile is unchanged. A read that fails, for a tag its bundles lack, a bucket whose entries give none, a bucket written wrong, or anything else, keeps every cell as it was and says why on the feed, `missingTags` naming each tag. Otherwise each bucket moves its cell, and a new bucket adds one, which an action a rule refers to stands for at once. A bucket gone takes its cell away, unless a rule stands for it, directly or by its action: then the cell keeps what it held, `failure` `missing_upstream`, and no rule newly refers to it (`bucketRemoved`), though a route's save that keeps the ref may, until the bucket is back or the last rule standing for it goes, and the cell with it. A profile with no cell left keeps its schedule, for buckets yet to come.

### Updates

`GET api/update` is all there is to know of them, and both POSTs answer with the same `UpdateView`:

```ts
{
  version: "v0.1.0",            // what runs, or "dev-…"
  releases: true,               // false on a development build: the rest is null, with no check and no update
  guide: "https://…",           // docs/operate.md of the release that runs, which says how to recover over SSH
  check: { at, failure },       // the last check that ended. failure is null, unreachable, clockWrong, filesUnavailable (404) or malformed
  offered: { version, restartsCore, notes } | null,   // a newer release, and its page
  running: { attempt, version } | null,               // the update that runs, or is being launched, is queued or is being stopped
  last: { attempt, version, at, outcome, reason, message } | null,   // the last that ended, pressed at `at`. null while one runs
}
```

**The check.** `{ "auto": true }` is the page's own, sent when its app shell loads, on whichever tab. The daemon fetches only if `checkForUpdates` is on and no check started in the last 24 hours, or none since an update that ended `offerChanged`, and else answers what it knows. `{ "auto": false }` is a press and always fetches. Overlapping checks are one fetch. Its start is stored before it, so a restart in the middle counts, and a failure keeps what was offered. A check answers in 15 s at most, and a check that finds nothing is `200` with its `failure`.

A check is one `GET <releases>/latest/download/sidegate.json` over HTTPS to the address the build was linked with, at most 5 redirects and 64 KiB, with `User-Agent: sidegated` and no other header of its own. It tells GitHub the gateway's WAN address, that sidegate runs behind it, and when the page was opened or the check pressed. It names neither the version that runs nor anything that identifies the gateway. An update also tells it which release is downloaded and when. A page that is never opened sends nothing, and with `checkForUpdates` off neither does one that is opened.

**The update.** `POST api/update` names what its confirm said, the offered `version` and `restartsCore`, or it is refused with `offerChanged`. The daemon makes the attempt's id and stores it before it starts the job. One update runs at a time: a press while one runs, of whatever version, is answered with it in `running`, and a press after it ended is a new attempt. The page sends a press once, never again by itself but where its token was refused, which reached nothing, and reads `api/update` for what became of it, through the daemon's restart, where reads fail for a few seconds. A `503` or a lost answer may have started it. A job systemd didn't start is a `202` whose `last` is `failed`, `noStart`.

| `outcome` | What it left |
|---|---|
| `landed` | The new release, which the session's `release` and `version` then name |
| `landedWithError` | The new release, and a later step, such as removing the old one, failed |
| `refused`, `failed` | The old release, untouched. Only `failed` has a `reason` |
| `rolledBack` | The old release, put back, and it answers |
| `putBackFailed` | Neither for sure: recovery needed over SSH, as `guide` says. A recovery over SSH isn't an attempt, so this stays the last one until the next |

| `reason` | Cause |
|---|---|
| `noStart`, `stopped` | The job never ran, or ended before it said how |
| `interrupted` | It was cut in its switch, and that is still to be put back, or the old release put back is still to say it answers |
| `moved` | Another release is current than the one the press updated from |
| `offerChanged` | Another release is the latest now. It isn't offered until the next check, which the next load makes, within the day too |
| `notNewer`, `planChanged` | The release isn't above the one that runs, or the core's restart isn't as confirmed |
| `noRoom` | `/data` has less than three times the bundle's size and 64 MiB free |
| `downloadFailed` | The manifest or the bundle couldn't be had |
| `checksum` | The bundle's size or SHA-256 isn't the manifest's |
| `wrongRelease` | The bundle's own `sidegated` says another version or releases address |

`message` is a sentence for the log, as an error's is.

The whole answer is one moment's: a read while an update is launched or ends, over SSH too, never joins one's `last` to another's state, and an update that was launched is in `running` until it ends. `interrupted` isn't an update's last word: the same attempt reads how it ended once the recovery, or the old release's daemon, has said.

### UniFi's key

`PUT api/unifi/key` replaces the Network API key with `{ "key": "..." }`, one line, spaces around it dropped. The daemon tries the key on UniFi with one read before storing it, so a key UniFi refuses is `422 keyRefused` and one whose try UniFi didn't answer is `422 notAnswering`, each at the current revision, and the stored key stays and keeps working. An accepted key is written root-only where `bootstrap.json` names it, or to `network-key` beside `state.db`, which `bootstrap.json` then names; it takes over at once, with no restart, and the answer's revision is a view with no `unifiTrouble`. No route returns the key or any part of it, and no log line, refusal or event carries it.

### Xray's version

`core.version` in `api/state` is the release's pinned Xray and `core.running` the one running, each as its binary says, such as `26.10.31`. Either is null while unknown, `running` while no core runs. They differ after an upgrade whose core restart didn't happen, until the next upgrade restarts it. The daemon reads each core run's version once, in the background, so a binary that doesn't answer holds nothing up and leaves its version null. No route restarts the core.

`unifi.trouble` on a slot is what the last pass that read UniFi couldn't do for its VPN Client: `nameTaken` when another network holds the slot's name, so its client keeps the old name or has none; `limitReached` when UniFi's limit left no room to create it; `refused` when UniFi refused the write; null otherwise. A client kept after its slot went is a row of `vpnClients.foreign` whose `trouble` is `routed` while Policy Table routes still point at it, or `refused` when UniFi refused its delete. A client UniFi deleted is `client: "deleted"`, never a trouble. Each problem's words and error go to the daemon's log.

### Health and the week

A server's `health` reads its record, which outlives restarts and refreshes: its last result and when (`current` while that is under 10 minutes old), the median and p95 of its pings and new connections to the ranking site whatever their age, and `pingAt` the newest of those samples (a heartbeat measures no ping, so this can be older than the last result). `score` is its ping plus jitter times `factor`, in ms, null with no ping to the ranking site. `factor` is one plus its expected incidents per day: 1.25 unknown, down toward about 1.02 as it is seen working, up with each incident, every part halving in a week. `incidents7d` counts its outages in the week. `seenDays` is its days seen working, by heartbeat while it serves or by passing a comparison, halving in a week like the rest: what pays `factor` down. `seenWorking7dMs` is how long its checks found it up in the last 7 days, not decayed: the time between two passes with no failure between them, at most 30 minutes a pass, so neither the time since it was added nor the time it was checked. It is null until the record has kept it for the whole week, or since the server was first seen, which a record written before the field was kept does from its next result. `lastOnlineAt` is the newest passing check (ping or heartbeat), null if never seen online. `lastFailureAt` is when its newest failure began, an outage's start or a slowness move off it, whatever its age, and `firstSeenAt` when the daemon first saw the server, by a refresh that listed it or its first result. A group's and a source's `moves7d` counts its forced moves (failure, slowness, UDP) once per move, and `firstChoice` is rank 1 of its `order`. A group's `order` is its members, and a source's its present servers, by class (passed or never probed, then recovering, then failed), each by score, and those it left in the last 5 minutes last. An analytics bucket's `servedSeconds` is how long slots used the server in it, each from its own readback of the move onto it, and `incidents` the failure and slowness moves off it. Its `probeAttempts` and `probeSuccesses` count the heartbeats of the server while a slot served it, one a minute and one every 10 s under suspicion, and `wanExcluded` and `unknown` those that could judge nothing. Its pings come from the full probes: checks, rounds and Tests.

### Timed switches

An edit of a slot sends exactly one of these, and anything else, a client's `at`, a return Exit, an unknown key or a field of another arm included, is `400 malformed`:

| Body | What it does |
|---|---|
| `{ "kind": "rename", "name": "…" }` | Renames the slot. Its Exit and any timed switch stay as they are |
| `{ "kind": "setExit", "exit": Exit, "duration": "always" }` | Puts the slot on `exit` for good, ending any timed switch |
| `{ "kind": "setExit", "exit": Exit, "duration": { "seconds": 3600 \| 14400 \| 86400 } }` | Puts the slot on `exit` for 1, 4 or 24 hours, then back. Another number of seconds is `422 malformed` |
| `{ "kind": "keep" }` | Makes the Exit a timed switch put the slot on its own for good |
| `{ "kind": "revertNow" }` | Ends a timed switch now, back on the Exit it would return to |

`revert` on a `SlotView` is `{ exit, at }` while a timed switch holds, `at` in RFC 3339 UTC, and null otherwise. The daemon sets `at` from its own clock when the edit lands. A timed switch returns to the Exit the slot is on for good: a second timed switch on top of one returns where the first would have, at the second's time. Picking that Exit, for any duration, goes back at once. Picking the Exit the slot is on, timed, starts the hold again toward the same return. No switch is timed to return where it already is. A rename, a keep, and a hold started again keep the slot's flows open and its owner's memory. Revert now, like the return at `at`, puts the slot back on its Exit for good, so the slot's route follows that Exit's owner, and a move to another server ends its open connections as any switch does. A return to the server the slot is on moves nothing. Keep and revert now of a slot with no timed switch change nothing and keep its `version`. A create (`If-None-Match: *`) makes a slot with no timed switch.

At `at` the daemon returns the slot as revert now would, in a commit of its own, also when it was down then: it returns before its first view. The slot's `version` moves, so an editor holding the one before gets `412`, and a `slot` event follows. A return needs no check of its Exit: one whose server left the feed, or whose group or source has no server now, closes the slot as that Exit would. A deleted slot never returns, and one made again at its ID has no timed switch. A resend under a key replays the first answer, its `at` included.

### Gateway services

`gateway` in `api/state` is the `GatewayView` of the Gateway services exit, the traffic the gateway itself sends, apart from `slots`: `{ enabled, scope, available, osStatus }`, and while it is on the fields of a `SlotView` but for `name` and `unifi`: `createdAt`, `id` (always `gateway`), `version`, `exit`, `revert`, `status`, `downReason`, `server`, `appliedServer`, `leavingBy`, `pending`, `runtime`, `backups` and `rules`. Off, it carries the first four alone, `scope` all `false`. It always takes UniFi OS and Network: their users in `/etc/passwd` (`_apt`, `unifi`, `ulp-go`, `ucs-update`, `unifi-innerspace`, `unifi-homekit`, `unifi-directory`, `unifi-base`, `unifi-credential-server`) and `unifi-core.service` by UniFi OS's own `unifi-core` group, at a gid other than 0. `scope` and `available` are `{ protect, drive, access, talk, connect }`: the optional apps it takes besides, by their users, and the ones this gateway has installed, each by its unit (`unifi-protect.service` and so on) loaded in systemd, read with `unifi-core.service` in one `systemctl show -p Id -p LoadState`. `/etc/passwd` can't say which are installed: UniFi OS keeps every app's user whether it is or not. An app in `scope` that isn't installed takes nothing until it is. It isn't a VPN Client: it takes none of UniFi's, none of the eight slots, and `PUT`, `PATCH` and `DELETE api/slots/gateway` are `422 reservedId`.

Its Exit is any but Block (`gatewayBlock`): Direct, a server, a group, a source, All servers or a route, whose rules may be Block. A route of it with no server up sends its traffic out the WAN, failing open, while `status` and `downReason` still say it is down; a Block rule still drops what it matches. Turning it on without `scope` takes no app. A `PUT` that only changes `scope` moves `version` and leaves the Exit, its selection and its timed switch as they are. A `PUT` that sends `exit` makes it the exit's for good, as `setExit` with `"always"` does: it ends a timed switch, even one on that same Exit. Turning it off removes it at once: the next on starts at the version after the last one, with a new Exit, scope and selection.

On a gateway with `unifi-core.service`, the exit puts unifi-core in UniFi OS's own `unifi-core` group through `/etc/systemd/system/unifi-core.service.d/90-sidegate.conf`, `Group=unifi-core` with `SupplementaryGroups=root`, and claims its connections by that group's gid, read from `/etc/group` on each pass. Nothing is added to `/etc/group`. The drop-in is written and loaded (`daemon-reload`) before a `PUT` that leaves the exit on is taken, so sending one again while on puts back a drop-in that went missing; a load that fails takes it away again and answers `503 unavailable`, committing nothing. Once the controller has answered a `PUT`, the drop-in goes (and systemd reloads) unless the exit as committed is on, a refused write included. A client that leaves mid-`PUT` changes none of this: the write runs to the controller's answer and settles the drop-in on it, so a resend under the key replays an answer the drop-in agrees with. Each 30 s read also takes away a drop-in while the exit is off, and reloads systemd while it still holds one whose file is gone. unifi-core is never restarted for it but by `POST api/gateway/restart-os`. `osStatus` is `inactive` while the exit is off or the gateway has no `unifi-core.service`, `missing` while the drop-in isn't in place as written or systemd hasn't loaded it, `restartRequired` while unifi-core still runs in another group, and `active` once its main process runs in the `unifi-core` gid. A `PUT`'s answer, and the view at its revision, show the read taken once the drop-in was in place, so turning the exit on shows `restartRequired` at once. The daemon reads it every 30 s and after each of these writes, so a restart shows as `active` within one read.

### What a slot uses

One rule covers groups, sources, routes and lists, and the Exit a timed switch returns to counts as one a route uses. A `DELETE` of a group a route uses is `409 referenced`, and so is a `DELETE` of a list a rule refers to, of a route a slot is on or returns to, and of a source when a route's Exit is the source, one of its servers, a group the delete would remove, or All servers when the delete would take the last server it would use. The message names the slots, and each rule by its route and place, and the refusal's `usedBy` lists them, `{ "kind": "slotRevert", "slot": "…" }` for a timed switch's return included. `usedBy` on each lists the routes before the delete is asked, as a `UsageRef`, `{ "kind": "slot", "slot": "…" }` for a slot's leaf Exit, `{ "kind": "slotRevert", "slot": "…" }` for the Exit a slot's timed switch returns to, or `{ "kind": "route", "route": "…", "rule": "…" }` for a route's rule, with a null `rule` for its default, and `{ "kind": "gateway" }` or `{ "kind": "gatewayRevert" }` for the Gateway services exit's own Exit or the one its timed switch returns to, which a refusal's message names as Gateway services: on a group, the routes whose Exit is the group; on a list, the rules that refer to it; on a source, every route its delete would be refused for, so the page draws each as a row to repoint. A source's `resolved` is its present servers the core hasn't refused. A source's `removes` names the groups its delete would remove with it. Deleting a source leaves its servers as tombstones that keep their `label`, `name`, `country`, `protocol` and `transport`, so history still names them, and nothing they were reached by. The 2xx says the delete landed. What it removed leaves state.db's free space then, or, when a page read in progress or a full disk holds that up, within a minute of it clearing. A tombstone leaves `api/servers` once it was deleted longer ago than `analyticsRetentionDays`, with no result since, no sample analytics can still show, and nothing else still names it. It rewrites the groups that name it and removes one whose sources condition named only it, because an unset condition means any source, and one that is `"box": "ticked"` alone and loses all its ticks. A `PUT` of a group naming a source that is gone drops that source, and a rule left with none is `422`, so the owner chooses. An Exit naming a missing group or a tombstoned server is `422`.

## Events

`api/events` is a stream of `id:` and `data:` frames, where the data is a `ChangeEvent`. A quiet gateway sends nothing. `kind` says which reads went stale: `slot`, `switch`, `source`, `group`, `list` (a list, a feed's fetch outcome too), `route`, `builtIn`, `catalogue`, `settings`, `analytics` or `gateway` (`gateway` in `api/state`, its `osStatus` and `available` too). An unknown kind, or `resync: true`, makes the page fetch everything again.

The page runs its own retry: every failure closes the stream, and a new one opens after a wait that doubles up to 30 s. After any failure it fetches everything again when the next connection opens, so it doesn't rely on `Last-Event-ID`.
