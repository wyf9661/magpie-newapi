# NewAPI plugin invariants

Verification method: deterministic property tests (`test/property.test.mjs`)
with seeded generators plus existing regression suites. Bounded/exhaustive
checks cover finite input domains; they are not a mechanized proof of the
plugin or external sites.

## Invariants

1. **Account identity is site+user, credential-independent.** `identity(site)`
   is `sha256(siteBase + "\n" + userId)`; changing the management token or a
   trailing slash does not change `uid`; different sites or users differ;
   `metadata`/`accountId` never contain the management AT or model key.
2. **URL normalization is idempotent and strict.** `siteBase` strips trailing
   slashes and `/v1`, rejects non-HTTPS, userinfo, query, hash; `endpointBase`
   allows HTTP only for loopback/single-label local services and requires
   explicit opt-in. Re-validating a normalized URL yields the same URL.
3. **Configuration validation is total and non-mutating.** Invalid provider
   ids, user ids, empty/control/space credentials, wrong check-in format,
   mismatched login credential pairs, unsafe check-in cookies, duplicate
   provider ids, bad schedule times/time zones and reserved direct-site ids all
   throw before any write; validating valid input does not mutate it.
4. **Model catalogs fail closed.** `catalog()` strips/rejects prototype keys
   (`__proto__`, `constructor`, `prototype`), whitespace/control/URL/query
   characters, `sk-`/`nap_`/`newapi/` ids and ids containing the account's key
   or access token; a non-empty upstream list that yields zero valid models
   throws rather than becoming an authoritative empty catalog.
5. **Response budgets are enforced.** Successful management/catalog reads
   reject beyond 2/4 MiB; error bodies keep at most 16 KiB and are never
   parsed as a complete reply; oversized success bodies are never parsed;
   pre-aborted signals reject before reading.
6. **Temporary-quota accounting is bounded.** Reported `available` never
   exceeds the aggregate or the sum of live grant records; `expiringAvailable
   <= available`; `expiresAt` is present iff `available > 0`.
7. **Scheduled rounds overlap sites but serialize the ledger.** Independent
   sites perform balance/check-in/key-sync network work concurrently (bounded
   by `schedule.concurrency`, default 4) while state, history, claim files and
   attempt counters are committed serially in config order. One check-in POST
   per account per round; a failed reservation blocks only that account
   without corrupting the round; `accountDay` respects per-account time zones
   at UTC boundaries.
8. **Turnstile solver work is deadline-bounded.** Solver fallbacks share one
   deadline; timeout/cancel/HTTP/network/empty-token rejections map to distinct
   localized outcomes; failure never re-submits a claim.

## Residual / unverified

* Cross-process schedulers rely on the host filesystem's atomic rename and
  exclusive lease directories; tests verify single-process behavior and lease
  contention, not arbitrary distributed filesystems.
* Upstream site behavior (Turnstile/WAF responses, timeouts) is modeled by
  fixtures; live site differences are not formally covered.
* Parallel check-ins contact different accounts/sites concurrently; the same
  site with several accounts is not throttled beyond the global concurrency
  bound.
