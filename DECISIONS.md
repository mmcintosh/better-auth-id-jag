# Decisions

Every entry is an implementation choice unless it says the maintainer decided it, and each implementation choice is raised with the maintainer.

## D-001: Phase 0 scaffold, name and licence used provisionally (2026-10-05) — implementation choice

Scaffolded from `better-auth-scim-provisioning`: pnpm, biome (its `biome.jsonc` unchanged), vitest, strict tsconfig
(`noUncheckedIndexedAccess`, `exactOptionalPropertyTypes`), `SECURITY.md`, `.gitleaks.toml`, `LICENSE`, `scripts/build.mjs`.
`package.json` is `"private": true`, version `0.0.0`, name `better-auth-id-jag` and licence MIT — the plan's
recommendations for Questions 1 and 2, used so the scaffold has a name; **not decided**, the maintainer's call. CI workflows,
CHANGELOG and README are not copied yet: they come with Phase 1, when there is code to gate.

`git init` locally (no remote, nothing pushed), as planned for Phase 0. No GitHub repository, no npm
name claimed.

## D-002: Better Auth pinned to 1.7.6 (2026-10-05) — implementation choice (superseded by D-044: 1.7.10)

The siblings' dev dependencies and the first issuer consumer are on 1.7.6, and the measured extension API (plan section
2.3) is 1.7.6's. 1.7.7 was published the same day; CI's matrix (1.7.5 and latest-1.7, as the siblings) will cover it
once CI exists. Peer range stays `>=1.7.5 <1.8.0`. Every `@better-auth/*` is pinned exactly to 1.7.6.

## D-003: Phase 0 result — extension grants work under both providers, on Node and workerd (2026-10-05)

Kill criteria not hit. Details, measurements and each guard broken once: `docs/phase-0.md`. Raised with the maintainer: Phase 1
does not start without the maintainer's go.

## D-004: After the Phase 0 review — the maintainer's decisions (2026-10-05)

Decided by the maintainer, after an independent review of Phase 0 (go for Phase 1, with conditions):

- **Name** `better-auth-id-jag`, **licence** MIT (D-001's provisional choices confirmed).
- **Policy depth:** code hook **and** registry with an admin API.
- **Working notes stay private:** they are git-ignored, and public docs never link to them.
- **GitHub repository private at first;** npm name reserved with a placeholder, as `better-auth-saml-idp` did.
- **Signing algorithm is a visible choice** (review condition 4, added to S4): the receiver accepts RS256, ES256 and
  EdDSA only and requires `kid`; the issuer's algorithm is an option (default: the jwt plugin's), the docs say EdDSA may
  not interoperate, and the issuer example signs ES256.
- **Client ids differ across the two servers** (review condition 2, plan Question 6): Okta's resource-app guides say the
  resource authorization server issues the requesting app its client id, and the ID-JAG's `client_id` is "the client's
  ID at your resource authorization server, which might differ from its ID at the IdP". The issuer stores a
  client-id-at-resource per (requesting client, resource server), defaulting to the client's own id.


## D-005: Vitest 4 with @cloudflare/vitest-plugin; CI scope; first consumer (2026-10-05) — the maintainer's decisions

- **Vitest 4.1.11 and `@cloudflare/vitest-plugin` 1.3.6**, as `better-auth-saml-idp` (its D-069): the plugin peers
  `vitest ^4.1`, and it runs the **whole** suite inside workerd, which the plan asks for (section 4). Two projects over
  the same files: `node` (node:sqlite) and `workerd` (D1, migrated by Better Auth's own `getMigrations`). The siblings
  on Vitest 5 (`better-auth-scim-provisioning`, `better-auth-digital-credentials`) drive workerd through Miniflare from
  Node for specific tests instead. Vitest 5 when the plugin supports it (cloudflare/workers-sdk#15500, #15618).
  - In workerd the hosts in one test file share a D1, so test users get unique emails.
  - workerd logs "Called .text() on an HTTP body which does not appear to be text" for every form POST Better Auth
    reads: noise, not a failure.
- **CI now:** `ci.yml` (typecheck, lint, both test projects, build; Better Auth 1.7.5 and latest-1.7, every
  `@better-auth/*` switched with it; Node 22 and 24; gitleaks), `dependencies.yml` (runtime audit, dependency review;
  dependency review and OSV skipped while the repository is private, since both need Advanced Security there), Dependabot.
  **Wired but dormant:** `release.yml` (tags and manual dry runs only) and `tag-release.yml` (does nothing while
  `package.json` is `"private": true`). **Later:** CodeQL and Scorecard when the repository is public; adapters,
  runtimes and the example jobs when there is code for them.
- **First receiver consumer:** the example in this repository. A real MCP server when there is one to name.
- **npm:** a 0.0.1 placeholder, published by the maintainer, only to hold the name.

## D-006: The shared core (2026-10-05) — implementation choices

`src/core/`: `urns.ts`, `errors.ts`, `jwt.ts`, `replay.ts`, `audit.ts`. Choices made here, both tracks follow:

- **Errors.** Every refusal is an `IdJagRefusal(reason, detail?)`; `toApiError()` turns it into Better Auth's
  `APIError` (a plain `Error` from a grant handler is an empty HTTP 500, measured). 401 for `invalid_client`, 400 for
  the rest. Each reason is `public` (the caller sent the defect: a missing parameter, a malformed token, an expired
  one) or not; a non-public reason shows only its error code's generic text (S8). Reason codes and details go to the
  audit event only.
- **`typ`** is compared as a media type: case-insensitive, `application/` optional (RFC 7515 section 4.1.9). Missing =
  refused.
- **Parse before verify.** `parseIdJag` checks shape, `typ`, `alg` (RS256, ES256, EdDSA only), `kid`, `crit` (refused:
  we understand no extensions), required claims, `aud` as a string or one-element array, `0 < exp - iat <= 900`.
  `verifyIdJag` then checks `iss` against the issuer the caller resolved **before** using any key, the signature
  (jose `compactVerify`, signature only), `aud` by exact string, then `exp`/`nbf`/`iat` with skew (default 60 s).
  `client_id` continuity and `jti` are the receiver's, after this. **Order differs from the plan's section 3.4:** time
  checks come before the `jti` insert, so the replay row never records a token refused for its age.
- **jti table** `idJagJti`: key = SHA-256 of `id-jag:<side>\0<iss>\0<jti>`, insert-first, unique at field level and as
  a named table-level index (MongoDB), `expiresAt` = token `exp` + skew, `sweepJtis` deletes expired rows. Shared:
  `side` is `issued` or `accepted`.
- **Audit** as better-auth-saml-idp's D-038: `onIssued`, `onAccepted`, `onRefused`, `onAdminChanged`, run through
  `runInBackground`; optional `idJagAudit` table with retention; refusals with no authenticated client aren't stored;
  caller-controlled text is made log-safe. `IssuedEvent` carries both the client's id at the IdP and its id at the
  resource (D-004).
- **Build:** `buildIdJag(claims, signer)` takes a signer function, so the core has no Better Auth signing dependency;
  the issuer passes one built on the jwt plugin's `signJWT`.

**Evidence:** 90 tests (45 per runtime: Node/SQLite and workerd/D1), including 1,500 fast-check runs per runtime on
the parser, and 10 concurrent jti records across two auth instances on one database. **Each guard broken once**
(`test/mutations/core.json`, `scripts/mutate.py`): 18 mutations, 16 caught at first; the parse-time `alg` check and
log-safe refusal details survived, a test was added for each, and both are now caught.

## D-007: Review of the core, and its fixes (2026-10-05)

An independent adversarial review (a separate reviewer, read-only, reproducing each finding against a bundle of
`src/core`) found 14 issues and weak tests. The committed tree also failed `pnpm typecheck` (a test typing under
`exactOptionalPropertyTypes`, so CI was red on 39fe6eb). Every finding is fixed except where noted:

- **High: `authorization_details` and `act` were passed through unchecked.** The draft says a receiver MUST process
  `authorization_details` (RFC 9396), and ignoring it or `act` could grant more than the IdP authorised. Both are now
  refused at parse (`unsupported_claim`, public), and `buildIdJag` won't mint them. `sub_id` is typed as an RFC 9493
  object and is informational only (draft section 8: never a source of trust).
- **NaN/Infinity options switched checks off.** `clockSkewSeconds` must be an integer in [0, 300], `maxLifetimeSeconds`
  in [1, 900], `now` a non-negative integer. Anything else is a configuration error.
- **Self-issued ID-JAGs (draft section 9.3)** are refused (`self_issued`).
- **S8 oracles.**
  - The time checks now run before trust, so `expired` can't confirm that an issuer is trusted. **This amends D-006's
    order:** parse, time, `iss`, signature, `aud`.
  - An algorithm the trusted issuer doesn't publish is now `bad_signature` (non-public), not the public
    `disallowed_alg`.
  - The set of public reasons is pinned by a test, so changing it is a deliberate edit.
  - **For Track A:** compute the scope intersection before subject resolution, so `no_scope` doesn't distinguish known
    users.
  - **Not fixed:** a JWKS fetch adds timing for trusted issuers. That's inherent; the cache narrows it.
- **Audit retention was never enforced.** Added `sweepAudit`. Both plugins must run it with `sweepJtis`.
- **A handler could delay or alter the audit row.** The row is now written before the handler runs.
- **Log safety.**
  - Every string field of an event is made log-safe, not only `detail` and the user agent.
  - `IdJagRefusal` caps and cleans its detail and message.
  - `logSafe` also strips U+2028, U+2029 and U+061C.
- **Storing refusals keyed on `clientId`** is replaced by an explicit `authenticated: true`, set only after
  `authenticateClient` succeeds.
- **Replay key.**
  - It's a hash of `JSON.stringify(["id-jag", side, iss, jti])`. The NUL-joined form could collide.
  - Control characters are refused in `iss`, `jti` and other identifiers.
  - `recordJti` now computes `expiresAt` itself as `exp + skew + 300 s margin`, so slightly fast clocks can't sweep a
    row early.
- **JWKS errors.** A fetch failure, a non-200 response or bad JSON is now `jwks_unavailable`, not `bad_signature`.
  Several keys with one `kid` (rotation) are tried in turn.
- **401 `invalid_client`** carries a `WWW-Authenticate: Basic` challenge. `Ed25519` (RFC 9864) is added to the allowed
  algorithms.
- **Found by the improved property test:** a header value whose `toString` throws (`{"typ":{"toString":"x"}}`) made
  `parseIdJag` throw a `TypeError` instead of refusing. Fixed, with a regression test.
- **Tests.**
  - The clock is injected, so time tests don't flake at a second boundary.
  - The property test now changes one field of a valid token, so its deep checks run in about 95 of every 1,000 runs
    (0.25 before).
  - The length cap is tested exactly at the limit and one character over.
  - Boundary tests cover `exp` + skew, `nbf`, `iat`, exactly 900 s and a zero lifetime.

**Open, for the maintainer:**
- **Re-presentation (finding 5).** Draft section 4.4.3 lets a client re-submit an unexpired ID-JAG once its access token
  expires. Our receiver enforces strict single use (S3). The implementation choice is to keep strict single use and document
  it: the client gets a new ID-JAG from the IdP, which keeps revocation at the IdP.
- **Adapters that don't enforce UNIQUE (finding 12):** Better Auth's memory adapter, or a MongoDB without the named
  index. On those, replays are accepted silently. To be documented in the guide (Phase 4). A startup self-test was
  considered but not added, because it would write at boot.

**Evidence.** 120 tests (60 per runtime). **Each guard broken once** (`test/mutations/core.json`): 42 mutations, all
caught. Of the 43 in the first run, two survived:
- `no_scope` made public: a test now pins the public reasons.
- The handler receiving the original object: harmless once the row is written first, so the defensive copy was
  removed, along with that mutation.

## D-008: Phase 1 merged (2026-10-06)

Track A (receiver, `docs/tracks/receiver.md`, D-A01–D-A17) and Track B (issuer, `docs/tracks/issuer.md`, D-B01–D-B13)
merged into main, each re-checked independently first (typecheck, lint, full suite, only its own files changed).
Merge-time changes: `src/index.ts` exports the core, issuer and receiver;
`better-auth-id-jag/client` exports the issuer's client plugin; the build script rewrites nested and directory
declaration imports for NodeNext consumers (it only handled top-level files); worktree directories are ignored;
`test/merge/both-plugins.test.ts` proves both plugins on one host share one jti table and one audit table. Evidence,
the decisions to review, the open questions and the core change requests: `docs/phase-1.md`. Phase 2 does not
start without the maintainer's go.

## D-009: Phase 2 begins — the maintainer's decisions on the Phase 1 questions (2026-10-06)

Decided by the maintainer, on the Phase 1 review's recommendations (`docs/phase-1.md` numbering):

1. Strict single use of an ID-JAG stays. The client gets a fresh one, which keeps revocation at the IdP.
2. Adapters that don't enforce UNIQUE are documented, plus a startup warning on the memory adapter (no write).
3. sso trust stays opt-in (D-A01).
4. The `resource` claim isn't required yet: a `requireResourceClaim` option, default off, revisited after Phase 2.
5. JIT provisioning adds the user to the trust entry's organization.
6. No access-token lifetime cap in 0.1: the provider's hour, documented. Per-issuance expiry is raised upstream later.
7. No admin API for `idJagTrustedIssuer` before 0.1.
8. Both policy sources must allow; the narrower grant wins (D-B04).
9. No pairwise subjects (D-B02).
10. The ambiguous host-versus-organization resource server stays refused.
11. No wildcard client ids.
12. "Revoke" becomes real: a block keyed on (user, client, audience) that the policy step checks.
13. `email` only when verified.

Also decided for Phase 2:
- **Refresh-token subject tokens** move from Phase 3 into Phase 2.
- **The mutation lists** are re-run on main, then weekly in CI.
- **Two Workers on the demo account** (an example IdP and an example MCP server) stay up through Phase 2. The receiver
  is publicly reachable for Okta and xaa.dev.
- **Keycloak and Authelia** run in Docker; node-oauth2-server runs in a Node test.
- **The track worktrees** are removed.

**Audit gap closed** (the review's finding 1, both tracks' core change request 1):
- **What's added:** the provider's own refusals (a wrong secret, a client not registered for the grant, any other
  provider `APIError`) are now emitted as `id-jag.refused` with `client_authentication_failed`,
  `client_not_allowed_grant` or `provider_refused`, `authenticated: false`, the client id the caller named, and the
  provider's error code. The response itself is unchanged.
- **Storage:** these reach handlers, which is the brute-force signal a SIEM wants, but not the table (D-007: only
  refusals after authentication are stored).
- **Found by the new tests:** `instanceof APIError` missed some of the provider's errors, because it throws APIErrors
  from more than one module copy. Detection now uses Better Auth's `isAPIError`.
- **Issuer:** an expired ID token now has its own public reason, `subject_token_expired`.
- **Each guard broken once:** three new mutations, all caught.

## D-010: `act` accepted — found live against Okta Cross App Access (2026-10-06)

Okta's ID-JAG for an AI agent always carries `act: { sub: <the agent's Okta client id>, sub_profile: "ai_agent web_app"
}`. D-007 refused `act` (with `authorization_details`), so the receiver refused every Okta ID-JAG. `act` records who
acts on the user's behalf (RFC 8693 section 4.1) and widens nothing, so the core now accepts it: an object with a string
`sub`, optional `sub_profile`, nested prior actors up to 4 deep, anything else `invalid_claim`. The receiver carries it
into the access token as `act`, so the resource server sees that an agent acts for the user. `authorization_details`
stays refused (the draft says it MUST be processed; nothing sends it yet). `buildIdJag` may now mint `act`; our issuer
doesn't yet (it has no agent identity to name). After the fix, the whole flow passed live: `docs/interop.md`.

## D-011: Phase 2 merged (2026-10-06)

- **Issuer** (`docs/tracks/issuer.md`, D-B14–D-B21):
  - **Refresh tokens this provider issued** are accepted as subject tokens. They must belong to the authenticated
    client, not be revoked or rotated, carry no sender constraint, include `openid`, and be unexpired. The exchange
    never touches the stored token.
  - **"Revoke" is replaced by blocks:** user, client and/or audience, with an optional expiry, checked first on
    every exchange, with their own admin endpoints. A block stops new ID-JAGs at once; ones already issued live out
    their 5–15 minutes.
  - **Core change requests 4–6 made:** `REFRESH_TOKEN_TOKEN_TYPE` in `urns.ts`, a non-public `blocked` reason, and
    `block` as an admin-event target (`revoke` and `jti` removed).
- **Receiver** (`docs/tracks/receiver.md`, D-A18–D-A22):
  - **JIT adds organization membership** with the sso row's `organizationProvisioning` role, or `jitRole`. It's
    only done at creation and is idempotent. A failed membership deletes the new user and refuses the grant.
  - **`requireResourceClaim`** (default off) refuses an ID-JAG without `resource`, as the public `missing_claim`,
    before trust.
- **Interop** (`docs/interop.md`):
  - **Verified:** our issuer → our receiver (in CI), → Keycloak 26.8.0, → node-oauth2-server PR #462; **Okta
    Cross App Access → our receiver live**.
  - **Not possible yet:** Authelia (no release ships ID-JAG).
  - **Weekly CI:** `.github/workflows/interop.yml`.
- **Examples:** `examples/workers/`: an enterprise IdP and an MCP server on Workers and D1, verified over HTTP on
  deployed Workers. They are up on the demo account through Phase 2.
- **Merge:** one conflict (both sides appended to `test/mutations/receiver.json`); kept both.

## D-012: `cnf` refused; the ID-JAG's `iss` from the provider's getIssuer (2026-10-06) — implementation choices, from a review note

Two gaps, found by reviewing an external reference note on ID-JAG for Better Auth.
- **`cnf` (draft section 9.8.1.2).** An ID-JAG bound to a key must be refused unless the client presents a matching DPoP
  proof, which is a MUST. We ignored `cnf`, so a key-bound ID-JAG got a plain bearer token, stripping the binding the
  IdP asked for. Until DPoP is supported, `cnf` is refused like `authorization_details` (public `unsupported_claim`),
  and `buildIdJag` won't mint it.
- **`iss`.** The issuer computed `iss` as `jwt.issuer ?? baseURL`, a copy of the provider's logic without its
  normalisation. It now uses the provider's own `getIssuer()`, the function that publishes `issuer` in the RFC 8414
  metadata. Authelia shipped this trap and fixed it (authelia/oauth2-provider#834).
  - **Found while fixing it:** `getIssuer()` normalises (https, no trailing slash) but the provider signs its ID
    tokens with the raw value. So our own ID tokens are verified against the raw issuer, while the ID-JAG carries the
    metadata's normal form. A test covers a trailing-slash `jwt.issuer`.
- **Evidence:** each guard broken once, three new mutations, all caught. 594 tests pass, plus two new ones per
  runtime.

**Also from that note, decided by the maintainer:**
- **Version 0.1.0** ships both plugins, with the issuer marked **experimental**.
- **Better Auth issue #8023** (token exchange in core, open, assigned) gets a comment, drafted for approval and
  **not posted**.

**Decided by the maintainer:**
- **Single use stays, with no reuse option** (oauth-wg issue #130). Every receiver tested (Keycloak, node-oauth2-server,
  Authelia's library) enforces single use too. The README must state this position and link #130.
- **The #8023 comment is on hold.** The draft needs work, and as written it would commit us to building things. It is
  not to be posted, or reworked into a commitment, without the maintainer.

## D-013: Better Auth's substantive lint rules adopted; its formatting not (2026-10-06) — the maintainer agreed

Checked against Better Auth's own `biome.json`.
- **Adopted** in `biome.jsonc`:
  - `noFloatingPromises` and `noMisusedPromises`: unawaited or misused promises hide bugs in the JWKS cache and the
    audit path.
  - `useNodejsImportProtocol`.
  - `Buffer` refused under `src/**` (`noRestrictedGlobals`): Workers don't have it without `nodejs_compat`. Node-only
    test helpers may use it, as Better Auth scopes the rule to package source.

  Our code already met them: there was one finding, `if (entry.inflight)` on a promise-or-null in
  `src/receiver/jwks.ts`, now `!== null`. Both rules were shown to fire on a probe file.
- **Not adopted:** tabs, `import * as z from "zod"`, separated `import type` lines. They would churn every file, and the
  siblings (whose conventions this repository follows) use 2-space indentation and `import { z }`.
  They only matter for code going upstream, which would be written in Better Auth's repository through its own
  formatter.
- **No Lefthook.** CI already enforces lint, typecheck, tests and the secret scan on every push.
- **If an upstream PR ever happens** (the maintainer's call; none planned):
  - Conventional Commits, with a lowercase subject and `!` for breaking changes;
  - a changeset for anything under `packages/**`;
  - `main` for non-breaking changes, `next` for features and breaking changes;
  - Better Auth's AI policy: whoever submits must understand the change well enough to discuss it.

## D-014: Phase 2 review — response (2026-10-06)

An independent review at `de31e58` gave a conditional go. It re-ran the suite, CI, the live demo and the Okta audit
rows, and reproduced five defects with probe tests.

**Defects**, all being fixed, receiver and issuer in parallel; D-A23… and D-B22… record the evidence:
1. **Email fallback could link an ID-JAG to an unverified local account (security).** It now requires the local
   user's `emailVerified`.
2. **Concurrent first use** could leave two account links and every later grant an empty, unaudited HTTP 500 (on D1).
   Resolution must converge on one link, and never escape as a 500.
3. **Stale JWKS keys were used indefinitely while the IdP's JWKS was unreachable.** New `jwks.maxStaleSeconds`,
   default 3600.
4. **An ID token kept minting ID-JAGs after sign-out (up to its 10-hour lifetime).** New `maxIdTokenAgeSeconds`,
   default 3600; older sign-ins use the refresh token. This is an implementation choice over
   documentation-only, raised with the maintainer.
5. **"Block from a jti" stopped working when the jti row was swept.** It now falls back to the audit row.

**Claims that didn't hold, corrected:**
- **The mutation and interop workflows had never run.** Both dispatched by hand on 2026-10-06; see their runs.
- **The npm name isn't reserved:** the placeholder was never published. The maintainer publishes it; the README no
  longer claims it.
- **README gaps:** the issuer wasn't marked experimental; the single-use position and oauth-wg #130 were missing; the
  receiver's check order was wrong; the CHANGELOG had nothing from Phase 2. All fixed.
- **Commits after the review pin:** `52bd35e` (README, SECURITY, CONTRIBUTING, threat model, templates) was separate
  docs work in the same checkout. `294efe1` is D-013.
- **The Okta agent secret:** the maintainer rotates it.

**The ten Phase 2 questions**, as the review recommended (the maintainer asked to proceed on its recommendations):
1. **Membership for existing users:** no (D-A19 stays).
2. **`jitRole`:** checked against the organization plugin's roles at startup; sso and table rows checked at
   provisioning.
3. **The membership write skips the organization plugin's hooks and `membershipLimit`:** accepted for 0.1, and
   documented as a limitation.
4. **No membership while an invitation is pending:** kept.
5. **Sender-constrained refresh tokens:** deferred until DPoP.
6. **`openid` required on refresh-token subjects:** kept; revisit in Phase 3.
7. **Blocks get their own option** before 0.1.
8. **A block doesn't revoke refresh tokens** in 0.1: a block can expire, a revocation can't.
9. **The Okta secret:** rotated now.
10. **The demo Workers:** kept through the next Okta session, then decided.

## D-015: the Phase 2 review's defects fixed (2026-10-06)

Each test was written first and seen to fail.
- **Receiver** (`docs/tracks/receiver.md` D-A23–D-A26):
  - **Email fallback:** requires the local user's `emailVerified`, and never falls through to JIT.
  - **Concurrent first use:** converges on one link (oldest row wins, losers delete their own rows), and never
    escapes as an HTTP 500. Shown under a barrier that forces the race on Node, and on D1.
    - **Remaining gap:** JIT for one `sub` with *different* emails, in an unlucky order, can leave two users. It
      stays deterministic and error-free.
  - **`jwks.maxStaleSeconds`** (default 3600).
  - **`jitRole`:** checked against the organization plugin's roles at startup, and at provisioning for sso and table
    rows.
- **Issuer** (`docs/tracks/issuer.md` D-B22–D-B25):
  - **`maxIdTokenAgeSeconds`** (default 3600; `subject_token_expired`). Its 3600 s default is an implementation
    choice, to be confirmed by the maintainer.
  - **`sid`:** an ID token that carries one is refused once its session has ended. Oauth-provider 1.7.6 sets `sid`
    only for clients with end-session or back-channel logout.
  - **Block from a jti:** falls back to the `id-jag.issued` audit row once the jti row is swept, with an explanatory
    404 otherwise.
  - **`blocks: { canManage }`** is separate from `registry.canManage`. **Breaking before 0.1:** blocks routes no
    longer mount from the registry option.
  - **Open:** the audit route accepts either `canManage`.
- **Evidence:** 668 tests pass (334 per runtime). The mutation lists exit 0: receiver 121 (117 caught, 4 expected),
  issuer 141 (133 caught, 8 expected), each reason recorded in the list. Typecheck and lint are clean. The demo Workers
  were redeployed, and the scripted flow passed afterwards.

## D-016: Phase 3 decisions (2026-10-06) — the maintainer's

On the Phase 3 design:
1. **Both SAML paths:**
   - **(a)** assertion → ID-JAG directly;
   - **(b)** assertion → refresh token (draft -04 section 4.5, RFC 8693, what Okta and the MCP extension use), then the
     existing refresh-token path.
   - They share one verifier.
2. **The SP-to-client mapping** lives on the SAML IdP's SP configuration (`tokenExchange: { clientId }`).
3. **A failed record at SAML sign-in** doesn't fail the sign-in; that assertion just isn't exchangeable.
4. **The SP's `authorize()` hook** isn't re-run at exchange.
5. **The sign-in session must still be alive at exchange,** where sessions are in the database.
6. **Minting `sub_id` at our issuer** is deferred until a receiver needs it.

Also confirmed:
- **`maxIdTokenAgeSeconds`** defaults to 3600.
- **The audit route** stays open to either `canManage`.
- **The `better-auth-saml-idp` side** (the SP opt-in, the record at issuance, `verifyIssuedAssertion` and its 1.2.0
  minor release) is built in that repository by its maintainer. This repository builds against the interface agreed between the
  two.

## D-017: SAML, verified end to end across the two repositories (2026-10-06)

`test/interop/saml-idp-e2e` (its own project, one Better Auth via pnpm overrides) ran a real SAML sign-in at
better-auth-saml-idp `feat/assertion-exchange` (`2d54cb4`, the D-071 assertion exchange, unreleased) with this
repository's main. **17/17 passed:**
- **Path (b):** the Assertion → a refresh token (`issued_token_type` refresh_token, `token_type` N_A, 30-day
  `expires_in`) → an ID-JAG (verified against the IdP's JWKS; `sub` = the SAML user; `client_id` = the agent's id at
  the MCP AS) → an access token audience-bound to the resource, with no refresh token.
- **Path (a):** the Assertion → an ID-JAG directly → an access token.
- **Replays:** refused on both paths.
- **Tampering:** a tampered Assertion is refused and doesn't burn the real one (consumed only after the signature).
- **Another client** presenting the agent's Assertion is refused and doesn't consume it.

**The refusals seen** were only the non-public `replay` and `invalid_subject_token`, one generic body.

**Remaining for Phase 3:** the live xaa.dev SAML run and the Okta SAML run (the maintainer), the 1.2.0 release of
better-auth-saml-idp (the maintainer), a Phase 3 review, and the Phase 3 note.

## D-018: package checks (Phase 4 groundwork) (2026-10-06) — implementation choice, as the siblings

- **TypeScript 7.0.2 is the compiler**, with **5.9.3 kept as `typescript-5`**. The whole repository typechecks
  clean under 7.
- **`pnpm pack:check`** runs in CI and in the release job: the dist build, then `test/types/strict-host.ts` (a host
  with `exactOptionalPropertyTypes`, compiled against `dist/` under TypeScript 7 **and** 5.9), then
  `publint --strict` and Are the Types Wrong (`--profile esm-only`).
- **The strict-host test found a real consumer defect on its first run.** The receiver's option types (`StaticTrustedIssuer`
  and the rest of `src/receiver/options.ts`) didn't accept `undefined` for optional fields, so a host passing its own
  optional value (for example `organizationId: maybeOrg`) failed to compile. Every optional option field now
  accepts `undefined`, as the issuer's already did.
- **The results:** publint "All good"; Are the Types Wrong green for ESM and bundlers on `.` and `./client`.
- Dependabot's TypeScript 7 PR is superseded by this. Closing it on GitHub is the maintainer's action.

## D-019: the adapter matrix (Phase 4 groundwork) (2026-10-06) — implementation choice, as the siblings

`test/adapters/matrix.adapters.test.ts`, in CI's `adapters` job (a new job; the siblings' images and setup):
- **Databases:** Postgres 17, MySQL 8.4, MongoDB 8.2 (a replica set), Drizzle on Postgres and on MySQL, and Prisma 7
  on Postgres.
- **What it tests:**
  - the jti unique key, with 10 concurrent records across two instances (exactly one wins), then a replay;
  - the jti and audit sweeps' date comparisons;
  - concurrent first use, JIT and email fallback, converging on one user and one link with no 500.
- **Not in the matrix:** D1 and SQLite, which run the whole suite in the test job.
- **Result:** run locally against each database in Docker, **4/4 on all six**.

**Fixed in the test harness:** the ORM schema builder (copied from better-auth-scim-provisioning) declared Better Auth's
`string[]` and `json` fields as `text`, where Better Auth's migrator creates `jsonb` on Postgres. That broke the
oauthClient table, which the sibling never had. They're now `jsonb` (Drizzle) and `Json` (Prisma).

**Upstream, not ours (for the maintainer; nothing reported):** on MongoDB, creating an OAuth client with
`@better-auth/oauth-provider` 1.7.6 inside the adapter's transaction fails at commit on an empty database. The
adapter's `abortTransaction` after a failed commit then masks the real error. Once the collections exist, it hangs. No
ID-JAG code is involved: it happens in the test's own client registration. The matrix runs MongoDB with
`transaction: false`; our code uses no transactions, and the unique keys under test are MongoDB's indexes. Worth an
upstream issue, drafted for approval, after a minimal reproduction.

## D-020: better-auth-saml-idp 1.2.0 (2026-10-06)

The maintainer released better-auth-saml-idp **1.2.0** (assertion exchange, unchanged from `2d54cb4`; npm, with SLSA
provenance).
- **Peers:** this package lists `better-auth-saml-idp >=1.2.0 <2` as an **optional** peer, with `@better-auth/mcp`
  and `@better-auth/sso` (`>=1.7.5 <1.8.0`), also optional. None is imported at runtime: the SAML IdP is detected
  through the plugin context, and mcp and sso by plugin id.
- **The cross-repository test** (`test/interop/saml-idp-e2e`) now installs 1.2.0 from npm. Every check passes
  against it.
- `pnpm pack:check` is still clean with the new peers.

## D-021: audit overrides (2026-10-06) (removed by D-082)

The Dependencies workflow's runtime audit failed on `96d138d`. Declaring `better-auth-saml-idp` as an (optional) peer
(D-020) let pnpm install it with Better Auth's own optional peers (Prisma, mysql2), which brought `deepmerge-ts` <8
(GHSA-ggr8-5vv4-36mx, high) and `mysql2` <3.23.1 (two advisories) into what `pnpm audit --prod` counts. None of them is
shipped by this package.

The fix is the same pnpm overrides as better-auth-scim-provisioning: `deepmerge-ts@<8.0.0 → ^8.0.0`,
`mysql2@<3.23.1 → ^3.24.5`, and, for development, `sharp@<0.35.5 → ^0.35.5` (librsvg advisory, through Miniflare).
`pnpm audit` is now clean at every level, and the tests pass on both runtimes. These overrides should be revisited
when Better Auth or Miniflare move to patched versions (the siblings' upstream-watch does this; ours has none yet).

## D-022: the Phase 3 review's findings (2026-10-06)

The review of `95d46f0` against `de31e58` found two defects, two test gaps and a hardening idea; all are fixed with a
test that fails first and a mutation entry each, all caught.

1. **One `events` object for both plugins failed at startup.** The receiver's options schema is strict and didn't list
   the core's `onRefreshIssued` (D-B31 left it out without weighing this). It is now accepted and never called;
   `test/merge/both-plugins.test.ts` passes one handlers object to both plugins.
2. **The issuer's audit route couldn't filter on `id-jag.refresh-issued`** (a 400). Added to the enum; the registry
   test requests every type.
3. **Nothing pinned "the SAML verifier gets the authenticated client, never the body's `client_id`".** The code was
   right, and the case is reachable: the provider authenticates Basic credentials and ignores a `client_id` in the
   body. New test on both paths (Basic as another client, the mapped client's id in the body: `WRONG_CLIENT`, not
   consumed), two mutations, and the cross-repository end-to-end test now forges the body id on both paths.
4. **Path (b)'s provider-scope bound was untested when the client lists scopes.** New test (a client registered with
   a scope the provider later withdrew).
5. **Hardening:** the ID token's `sid` session must also belong to the token's `sub`. The signature already binds
   them; this is defence in depth, as better-auth-saml-idp does it.

Docs: the README states the npm placeholder plainly, and says what a path (b) refresh token is: an ordinary provider
refresh token, usable at `grant_type=refresh_token` within its scopes, with no consent row, which a block doesn't stop
(revoke it). `docs/security.md` covers both SAML paths, `sub_id`, and the known gaps; the CHANGELOG has the Phase 3
entry.

## D-023: the live evidence session (2026-10-06)

Okta Cross App Access (the lifecycle checks A1–A7) and xaa.dev's resource-app tester (OIDC and SAML), against the
example Workers. Every check passed; the details are in [docs/interop.md](docs/interop.md). What it established
that tests couldn't:

- **The enterprise controls are the IdP's, and they work:** Okta refused the exchange when the connection was
  off, the scope wasn't granted, the audience wasn't connected, the user was unassigned or deactivated. Our
  receiver adds the checks that are its own: single use (`replay`) and the client (`client_mismatch`, met in
  the wild when Okta's connection carried the wrong client id).
- **The account-takeover protection holds against a real third-party IdP:** xaa.dev asserting an email already
  linked to an Okta user was refused (`unknown_subject`), not linked.
- **SAML `sub_id` resolution works with a real IdP's claim:** xaa.dev's `sub_id` matched a `samlSubjects`
  mapping, and the user resolved through it alone.
- **Interop requirements for browser testers** (CORS, `client_secret_post`, MCP's Streamable HTTP) are the
  example's to meet, not the package's; the example Worker now meets them (opt-in CORS, a minimal MCP endpoint).

Not changed: no package code. A demo-database client was switched to `client_secret_post`, and one NameID link
was made by hand, as an operator would. The xaa.dev tester's client secret is rotated afterwards.

## D-024: Socket Firewall, and a wait before taking new versions (2026-10-07)

The siblings' standard (better-auth-saml-idp D-073, better-auth-scim-provisioning), the reviewer's "where id-jag
falls short" list, and the maintainer's request.

- **Socket Firewall** (`sfw`, the free edition, `SocketDev/action` pinned by SHA, `mode: firewall-free`) wraps
  every dependency install: the `ci.yml` jobs, `scripts/use-better-auth.sh` (it installs fresh Better Auth
  versions in the latest-1.7 row), the interop and mutation workflows, both `pnpm install` steps of the release,
  and the `npm ci` of the npm CLI in the publish job, which holds the identity that can stage a version. It
  refuses packages Socket has confirmed as malware before they download; suspected ones get a warning.
- **A minimum release age:** pnpm 10.34.6 (was 10.10.0) with `minimumReleaseAge: 1440` in a settings-only
  `pnpm-workspace.yaml`, Better Auth exempt; Dependabot `cooldown: { default-days: 3 }` on every entry. Lockfile
  installs are unchanged. `test/interop/saml-idp-e2e` (its own lockfile) still installs and passes.
- **Risk accepted:** a Socket outage or a false positive blocks CI until resolved.

## D-025: the external pre-release review (2026-10-07)

A deep review of `21326cb`: "ship 0.1.0, after two one-line doc fixes". Nothing lets an attacker obtain a token as
the wrong user, for the wrong resource or scope, or replay one. Its run: 870 tests, the SAML end-to-end test (19/19)
and all three mutation lists (402 caught, 15 expected survivors, 0 problems). Its findings, all fixed:

1. **Low: one refused request per minute during a JWKS outage.** Past the cache TTL, the request that triggered the
   refetch was refused (`jwks_unavailable`) when the fetch failed, although the cached keys were within
   `maxStaleSeconds`; only the following requests got them. Now that request gets the cached keys too, and the
   failure goes to the host's logger as a warning (`JwksCache.keysFor`'s `onStaleRefetchError`). Past the stale
   window it is refused as before. Tests rewritten failing-first; three new mutations, three updated.
2. **Low: `trustEmailVerified` described as reading `email_verified`.** No such claim is read: the new user's
   email is marked verified on the trusted issuer's word. `docs/security.md` and the option's comment say so.
3. **Low: the issuer's audit filter couldn't select `id-jag.accepted`** (both plugins share one audit table). The
   allowed types now come from the core's event map (`AUDIT_EVENT_TYPES`), so they can't drift again.
4. **Info: the public API is wide** (105 exports, internals included). Fine for 0.x; trim before 1.0 (agenda).

Also from the review: the Mutations workflow runs its three lists in parallel (a matrix), and it is dispatched at
the release commit so a green run is on record.

## D-026: the repository public; its settings and the first scans (2026-10-07)

The maintainer made the repository public. Settings, matched to better-auth-saml-idp: private vulnerability
reporting, Dependabot alerts and security updates, **secret scanning with push protection**, merged branches
deleted, and an **`npm` environment** (the maintainer as required reviewer, deployments only from `v*` tags). The
private-repository gates came out of CodeQL, Scorecard, dependency review and OSV; they had also skipped the weekly
CodeQL and Scorecard runs (a scheduled event carries no repository).

The first scans:
- **CodeQL, two `js/polynomial-redos` in shipped code**, neither reachable: `decodeSaml2SubjectToken` strips padding
  only after a pattern that allows at most two `=`; `openIdConfigurationUrl` sees only configured or stored issuers.
  Both now strip trailing characters with a loop, and a test pins the URL helper's linear time.
- **CodeQL, dismissed with reasons:** the link checker's HTML stripping (a slug, never rendered), the demo CLIs
  saving the user's own tokens to a file they name, the interop job's commit-pinned `npm install`.
- **Scorecard, Vulnerabilities:** the 12 advisories in npm's bundled dependencies (`.github/npm-cli`, release job
  only), already dismissed in Dependabot. `.github/npm-cli/osv-scanner.toml` ignores them, each with a reason and an
  expiry (2027-01-06), as in better-auth-saml-idp.
- **Scorecard, left to resolve:** Maintained (the repository is new), SAST (CodeQL has just started), Branch
  protection and Code review (a ruleset, the maintainer's decision), CII Best Practices (the badge, registered by the
  maintainer at bestpractices.dev).

## D-027: SCIM-provisioned users at the receiver (2026-10-08) — the maintainer asked for it now

The shape agreed with the better-auth-scim-provisioning maintainer on 2026-10-06 (`docs/phase-2.md`, "After Phase 3"),
built straight after 0.1.0. It should have been flagged as unbuilt before the release; it wasn't.

- **The option.** A trusted issuer (static or table) gets `scim: { connectionId, required? }`. The ID-JAG's `sub` is
  the SCIM `externalId`: our issuer's `sub` is the IdP's user id, better-auth-scim-provisioning's default `externalId`.
- **The lookup is Better Auth's.** `@better-auth/scim`'s `acquireActiveSCIMUserLink({ connectionId, externalId: sub })`
  finds the user that connection provisioned while the SCIM user is active, the connection isn't decommissioned and
  no deletion tombstone exists; it never falls back to email or userName. It is **passed in**
  (`idJagGrant({ scim: { acquireActiveSCIMUserLink } })`), not imported: a dynamic import of an optional peer breaks
  bundling (Workers) for hosts without it. An entry with `scim` and no function, or no `scim` plugin, fails at startup;
  a table row with `scimConnectionId` and no function is refused at runtime (fail closed).
- **Where.** After the `resolveSubject` hook, before the account, email and JIT steps. A user found by SCIM is still
  refused when banned locally. **Required by default:** none found is `unknown_subject`, so a deprovisioned user can't
  return through an older account link, the email fallback or JIT. `required: false` falls through (a migration aid;
  documented that a deprovisioned user linked by `sub` is then found). SCIM-found users are not linked by `sub`.
- **Transactions.** The function bumps the SCIM subject's revision (optimistic), so it runs in
  `adapter.transaction`; a 409 SCIM conflict (a concurrent lifecycle change) is retried once, then `subject_rejected`.
  Any other error is the usual audited `subject_rejected`. **`@better-auth/scim` refuses adapters without native
  transactions**, so this works on Postgres, MySQL and SQLite (Drizzle and Prisma with `transaction: true`), not D1.
- **Audit:** `id-jag.accepted` gains `resolvedBy` (`hook`, `scim`, `account`, `email`, `jit`).
- **Evidence.** `test/receiver/scim.test.ts` against the real `@better-auth/scim` 1.7.6 server, users provisioned
  over its SCIM API: active, unprovisioned, deactivated and reactivated, deleted, another connection, banned locally,
  `required: false`, the conflict retry, other errors, table rows, startup checks (Node; skipped on workerd, which
  can't run the SCIM server). The adapter matrix: Postgres, MySQL, Drizzle (both) and Prisma. The cross-package test
  `test/interop/scim-provisioning.test.ts`: better-auth-scim-provisioning 1.0.0 at the IdP, our issuer, `@better-auth/scim`
  and our receiver: provisioned → resolved by SCIM; banned or deleted at the IdP → an ID-JAG issued before is refused;
  unbanned → the same user. Fourteen mutations: 13 caught, 1 expected survivor (a race guard; reason recorded).
- **Independent test** by the better-auth-scim-provisioning maintainer at `c9a38e9`, from the packed tarball with
  their 1.1.0 and only public entry points, through the real sign-in → code → ID token → exchange → jwt-bearer flow,
  three runs: 14 scenarios passed, no defects. Among them: another connection's or another IdP's user with the same
  externalId never matches; an organization-scoped target (member, added, removed); a `mapUser` overriding
  `externalId`; a same-email unprovisioned local user with the email fallback and JIT on (refused while required);
  20 users deprovisioned while redeeming concurrently (200s before delivery, 400s after, never a 500); an old
  account link not bringing a banned user back. Their mutations on our built `dist` (the SCIM step skipped,
  `required` ignored) were caught. Two notes became README lines: SCIM-created users have `emailVerified: false`
  (so the email fallback never matches them), and the fallbacks need the issuer to send `email`.

## D-028: the fresh-eyes review of the SCIM step (2026-10-08)

A review of PR #8 at `7dd6289`: "merge and release 0.2.0 after one low finding". A deprovisioned, wrong or
unprovisioned user can't get a token through the SCIM step, and hosts without `scim` are unchanged (the built bundle
doesn't import `@better-auth/scim`). Its run: 890 tests, the 14 D-027 mutations as recorded, PR CI green.

1. **Low: the SCIM step ran before the `sub_id` rules.** On an entry with both `scim` and `samlSubjects`, a
   provisioned user was accepted with no `sub_id` under `requireSubId`, a malformed one, or an unmapped SAML issuer's
   (three documented refusals). Not a wrong user (SCIM maps the trusted issuer's `sub`), but the refusals must hold.
   Fixed by computing the subject key, which applies those rules, before the SCIM step; combined entries keep
   working. A test (fails before the fix) and a mutation that restores the old order.
2. **Info:** the hook's `trustedIssuer` view now has `scimConnectionId`, so a hook can tell its `link` overrides SCIM.
3. **Info:** the README's sentence on the table's columns rewritten.

Also, after the review (from the better-auth-scim-provisioning maintainer): their 1.1.0 is published, but our
minimum release age (D-024, one day) holds the end-to-end test on 1.0.0 until it is a day old; and the README says how to run the SCIM step on Cloudflare (Postgres through Hyperdrive, verified locally
under wrangler dev only; harness `~/Infowall/backups/hyperdrive-scim-test-2026-10-07/`).

## D-029: SCIM lookups of one user conflicting with each other (2026-10-08)

Found after 0.2.0 was tagged and staged (not yet approved on npm), by the better-auth-scim-provisioning maintainer on
a deployed Worker with Neon Postgres through Hyperdrive, then reproduced on Neon from Node, and here on Postgres 17:
8 parallel redemptions for one active, untouched user got 2–3 tokens; every refusal was "SCIM: the provisioned
identity changed concurrently".

- **Cause.** `acquireActiveSCIMUserLink` takes the link with an optimistic `incrementOne` on `scimSubject.revision`
  on every lookup. Lifecycle changes bump the same revision, which is the point (D-027), but so does every other
  lookup: readers conflict with readers. D-027's single retry without delay assumed conflicts were rare lifecycle
  races. node:sqlite runs one transaction at a time, so the unit tests couldn't see it; Postgres and MySQL run them
  concurrently.
- **Fix.** Retry a 409 from fresh state with exponential backoff and full jitter (random within
  [0, min(250, 10·2ⁿ)] ms), for up to `SCIM_RETRY_BUDGET_MS` (5 s) or `MAX_SCIM_ATTEMPTS` (40), then refuse as
  before. A deprovisioning makes the next attempt return null, so only racing readers keep retrying; the budget is
  how many arrive at once. Ten attempts weren't enough for 32 at once on MySQL; the time budget is.
- **Evidence.** The adapter matrix's SCIM test redeems 16 at once for one user (`SCIM_PARALLEL`), asserting all
  succeed: before the fix 3 of 8 on Postgres; after it, Postgres, MySQL, Drizzle and Prisma pass, and 16 and 32 at
  once pass repeatedly on Postgres and MySQL. Unit tests: a few conflicts then accepted; endless conflicts refused
  within the budget. Mutations: no retry and no bound are caught; no backoff is an expected survivor (only real
  concurrency shows it; the matrix does).
- **Considered.** A row lock (`SELECT … FOR UPDATE` on the subject) would serialize lookups instead, but the adapter
  has no locking API, so it means raw SQL per dialect. Upstream, a non-mutating lookup (readers not conflicting with
  readers) would remove the hotspot: an issue draft for the maintainer's approval.
- **0.2.0** is not approved on npm; 0.2.1 replaces it. Also from that test: Hyperdrive's default query cache kept a
  revoked Better Auth session valid for about a minute; the README now says to disable caching for the auth database.

## D-030: one in-flight SCIM lookup per user (2026-10-08)

The better-auth-scim-provisioning maintainer ran D-029's fix against Neon Postgres 45 ms away (median): 8 at once
8/8, but 16 at once 12–14/16 and 32 at once 10–12/32, the slowest after 5–7 s, whatever the pool size. Lookups of
one user commit strictly one at a time (each bumps the same revision), about 8–10 round trips each, so about two a
second at that distance: a 5 s budget yields 10–12 whatever the fan-out. Locally (under 1 ms) 32 fit, which is why
the matrix passed. A row lock wouldn't raise that throughput either.

- **Single-flight.** Concurrent requests for the same (connection, externalId) on the same database adapter share
  one in-flight lookup; the entry is removed when it settles, so a later request always looks up again (a cached
  answer would miss a deprovisioning). The shared answer is no staler than if the request had arrived a moment
  earlier. On one Node server this removes same-user contention; on Workers, within each isolate.
- **The retries stay** (D-029) for lookups across processes.
- **The limit is documented:** lookups of one user commit one at a time across processes; keep the auth server
  near its database. The real fix is upstream (a lookup that doesn't conflict with other lookups): an issue drafted
  for the maintainer's approval.
- **Evidence.** A unit test with a 30 ms lookup (node:sqlite otherwise answers at once, so lookups never overlap):
  8 at once all succeed with fewer than 8 lookups, and a later one looks up again. Two mutations (no
  single-flight; a settled lookup kept) caught.
- **On Neon** (the better-auth-scim-provisioning maintainer, `bc85fd6`, 45 ms away, 3 runs each): one receiver,
  8/16/32 at once all succeeded, the slowest 0.9 / 1.4 / 1.9 s (a single redemption takes 0.84–0.95 s); two
  receivers on the same database, requests alternating, all succeeded too, the slowest 1.5 / 1.5 / 1.9 s. Before:
  3/8; with D-029 alone 8/8 at 5.2 s and 11/32.

## D-031: the public API as an explicit list (2026-10-08) — the maintainer's

Both pre-release reviews noted that the package re-exported everything (106 runtime names, 71 types) while
`docs/versioning.md` declared every export public, so 1.0 would have frozen the internals. The maintainer approved the
proposal: keep 52, remove 54 (`private/exports-proposal.md`).

- **Kept:** the plugins and the composition layer (the escape hatch and a future grant router depend on it), the
  tables, the protocol constants and documented defaults, `REASONS` and the events, and a small toolkit
  (`parseIdJag`, `verifyIdJag`, `buildIdJag`) in the main entry point, not a new `/core` one. `BlockConfig` stays
  public (the admin API's block input), and the SCIM option types, missing in 0.2, are added.
- **Removed:** audit, error and replay plumbing, JWT and SAML internals, issuer and receiver internals, including
  `IdJagRefusal` (it never leaves the package) and `publicDescription`.
- **Why now:** published two days ago; the README, the examples and the sibling packages use only kept names.
  Breaking, so 0.3.0, with every removed name in the CHANGELOG; adding one back is never breaking.
- **Evidence:** `src/index.ts` lists exactly the API; `test/api/public-api.test.ts` pins the 52 names (on both
  runtimes); the strict-host types and Are the Types Wrong pass, so every kept signature names only public or
  declared types; the full suite passes.

## D-032: layered permissions in the demo, and a draft watch (2026-10-08)

The layers README "What ID-JAG controls" describes, shown on the deployed example rather than only written down
(the solo part of the planned "session 2"; the Okta part needs the maintainer).

- **The IdP** (`enterprise-idp`): `read` for everyone, `write` only for `WRITERS`. **The MCP server**: a scope per
  tool (`add_note` needs `write`), a 403 `insufficient_scope` challenge naming the scope, agents (`act`) read-only
  unless `AGENTS_MAY_WRITE`, and `accessTokenExpiresIn: 300` with `scopeExpirations: { write: "2m" }`.
- **Measured on the deployed demo:** the writer's agent got `read write`, a 120 s token, `add_note` 200; the reader's
  asked for `read write` and got `read`, a 300 s token, `add_note` 403. With `--cutoff`, the tokens stopped working
  125 s and 305 s after issue (polled every 10 s). No package change was needed: these are host settings.
- **Still to do with the maintainer (Okta):** different scopes per Okta group on the resource connection, if Okta
  supports it; the `act` rule with Okta's agent tokens (our issuer doesn't mint `act`); a cutoff timed through Okta.
- **Draft watch:** `scripts/draft-watch.mjs`, weekly (`.github/workflows/draft-watch.yml`), fails when the
  datatracker lists a newer revision than `SUPPORTED_DRAFT`, and warns 30 days before the implemented one expires.
  2026-10-08: -04 is the latest, expiring 2026-11-22.

## D-033: how the person signed in: copied, never derived (2026-10-10)

From the Microsoft 365 findings of a sibling deployment (2026-10-08 to 2026-10-11), approved by the maintainer as
docs and tests only.

- **What we found in our own code:** the issuer copies `auth_time`/`acr`/`amr` from the subject token. oauth-provider
  1.7.5 and 1.7.6 write `acr: "0"` into every ID token, never `amr`, and strip both from `customIdTokenClaims`; a
  refresh token carries neither. So an ID-JAG from those paths never claims MFA. Only path (a), a SAML Assertion, can
  (its AuthnContextClassRef). The comment in `id-token.ts` said a host claim could override `acr`; corrected.
- **Docs:** `docs/security.md` "How the person signed in": copied, never derived; the SAML IdP states only what the
  session did, from its own second-factor marker (Microsoft 365 skips its own MFA on `multipleauthn`, verified live
  with per-user MFA and with Conditional Access); upstream Microsoft sign-in proves MFA only by a v1.0 token's `amr`;
  a rule requiring MFA treats a missing value as not proven, at the receiver in `resolveSubject` (the access token
  doesn't carry `acr`/`amr`). README points there from the issuer policy and the receiver's subject steps.
- **Evidence:** `test/issuer/exchange.test.ts` (a host's `acr`/`amr` are stripped; the ID-JAG says `acr: "0"`, no
  `amr`), `test/issuer/saml-subject.test.ts` (`multipleauthn` passes unchanged; no class, no `acr`),
  `test/receiver/grant.test.ts` (the documented `resolveSubject` rule: `mfa` passes; `["pwd"]`, none, `acr: "0"`
  refused). No runtime change.

## D-034: an Entra watch (2026-10-10)

The maintainer's request. Entra is expected to be the second production ID-JAG issuer after Okta, with no public
preview or date yet (its release notes, Microsoft's July 2026 MCP post and the MCP announcement were checked
2026-10-10).

- **`scripts/entra-watch.mjs`**, a second job in the weekly draft watch: fails when the MicrosoftDocs/entra-docs
  source of Entra's release notes names ID-JAG, the grant, Cross App Access or Enterprise-Managed Authorization.
  Exact names only, because "identity assertions" alone matches an unrelated External ID item. A match that has
  been looked at goes in `ACKNOWLEDGED`.
- **docs/interop.md:** a "not possible yet" row for Entra as issuer. Its on-behalf-of flow is jwt-bearer too but
  not ID-JAG; our receiver refuses those tokens by `typ`.

## D-035: MCPJam and identity-provider.net in the weekly interop (2026-10-14)

The maintainer's request: as much independent coverage of the receiver as early as possible. Until now its only
non-Okta evidence was our own issuer.

- **MCPJam** (`test/interop/mcpjam.test.ts`): its Cross App Access debugger is an independent client and IdP with a
  negative mode for each check a receiver must make. The test drives its engine, `@mcpjam/sdk`, pinned at 9.3.0 and
  installed outside the lockfile (as node-oauth2-server, Interop row 4), over real HTTP on 127.0.0.1, for OIDC and
  SAML: 24 tests. Each attack is asserted by our audit reason, not only by "refused". MCPJam's `expired` ID-JAG
  also lives 3600 s, so it exercises the lifetime cap, not `exp`; recorded rather than worked around. Its telemetry
  is off (`DO_NOT_TRACK`).
- **identity-provider.net** (`test/interop/zipidp.test.ts`): a free stub IdP for Cross App Access, independent of
  Okta and of us, and the first second issuer for #24 that needs no trial. Live: a fresh sandbox per run, every
  record deleted afterwards. It can fail because the service is down or changed its forms; it runs weekly, not on
  pushes, for that reason.
- **Probed but not added:** `@atlasauth/pca-idjag` 0.4.1 as a verifier of our issuer refuses every ID-JAG without
  `act`, which our issuer doesn't mint (D-036 changes that); with `act` it accepts ES256, RS256 and EdDSA.

## D-036: the issuer can send `act` (2026-10-14)

The maintainer's decision, after a probe on 2026-10-14: `@atlasauth/pca-idjag` 0.4.1's verifier refuses every
ID-JAG without `act`, and our issuer never minted one, while Okta always sends `act` for an AI agent
(`{ sub: <the agent's client id at Okta>, sub_profile: "ai_agent web_app" }`, docs/interop.md).

- **Opt-in, from the `authorize` hook only:** `claims.act`, `true` or `{ sub_profile }`. The issuer can't tell an
  agent from any other client; the host's policy can (client metadata, its registry of agents). The registry has
  no setting for it yet; with both sources, the hook's answer is used.
- **The actor is always the requesting client**, by its id at the IdP (as Okta's `act.sub`), while `client_id` stays
  its id at the resource (D-004). A policy can describe it (`sub_profile`, 1 to 256 characters, no control
  characters) but not name another actor: any other key, or a malformed value, is a malformed verdict
  (`policy_denied`). No nested `act` (a delegation chain): nothing asks for one yet.
- **Every subject path gets it** (ID token, refresh token, SAML), since all mint in one place (exchange.ts).
- **Evidence:** `test/issuer/exchange.test.ts` (none by default, `true`, `sub_profile`), `test/issuer/refusals.test.ts`
  (eight malformed values), `test/interop/self.test.ts` (our receiver carries it into the access token). Mutations:
  not minting it fails two tests; accepting extra keys fails one.
- **Not changed:** the example IdP doesn't send `act`. Its demo keeps agents read-only when `act` is present
  (D-032), so turning it on there changes the demo's documented results; a separate decision (D-037).

## D-037: the example IdP tells AI agents from apps (2026-10-14)

The maintainer chose this (option D of four) once the issuer could send `act` (D-036). Before, the example IdP never
sent `act`, so its demo agent could write, while Okta's agents, which always carry `act`, could only read (D-032).
Sending `act` for every client would have hidden the `WRITERS` layer (every write a 403). So:

- **The IdP's `/setup` takes `agent`**, stored in the client's metadata; the policy adds `claims.act` (`sub_profile`
  `"ai_agent"`) for those clients only.
- **`client.mjs --setup` registers two clients**, an AI agent and an app, each with its own client id at the MCP
  server. `--client=app` runs as the app; the default is the agent. Its pass check expects `add_note` 403 for an
  agent unless `AGENTS_MAY_WRITE=true` is mirrored in its environment.
- **Verified locally** under `wrangler dev` (both Workers, the service binding connected), 2026-10-14, all four runs
  passing their check: app + writer → `add_note` 200; agent + writer → 403 ("an agent (act) may only read here");
  agent or app + reader → 403 `insufficient_scope`. `act` = `{ sub: <the agent's client id at the IdP>, sub_profile:
  "ai_agent" }` in the ID-JAG and the access token. A fresh-eyes review found the first version of the script's
  check took "agent" from the token's `act`, so it passed even when the IdP named nobody; it now checks `act`
  against the role it plays and prints each failure (verified: an agent run without `act`, and a mismatched
  `AGENTS_MAY_WRITE`, both fail). Running the demo locally needed probe-only patches: the
  example's `/setup` registers an http redirect URI, which oauth-provider refuses for web clients on loopback, and
  the receiver takes only an https `jwksUri`. Making the example runnable locally is a separate decision.
- **Deployed** 2026-10-14 with the maintainer's go-ahead (a new `SETUP_KEY` on both Workers, then `--setup`): the
  four runs pass on the live demo, the writer's tokens 120 s, the reader's 300 s.

## D-038: no assumption about Better Auth's signing default (2026-10-14) (the #9935 parts closed by D-056)

Issue #19. Better Auth 1.7's jwt plugin defaults to EdDSA; better-auth/better-auth#9935 (open, base `next`, breaking)
makes it RS256 and exports it as `DEFAULT_JWT_ALGORITHM`. The issuer hard-coded EdDSA in two places, which would break on
that release.

- **Startup:** an unset `keyPairConfig.alg` means Better Auth's own default, read from Better Auth: its
  `DEFAULT_JWT_ALGORITHM` where it exports one, else EdDSA, the default of every release without it
  (`betterAuthJwtDefault()`). So a `signingAlgorithm` Better Auth can't mint a key for is still refused at boot on 1.7
  (a fresh-eyes review caught that the first version of this fix had dropped that check), and works on a release
  whose default matches. If #9935 lands under another name, the upstream watch (D-039) flags it.
- **Every ID-JAG:** after `signJWT`, the header's `alg` must be RS256, ES256 or EdDSA (S4)
  (`assertIssuableAlgorithm`), or nothing is issued: a 500 with the algorithm in the server log, no `jti` recorded, no
  `id-jag.issued` event. It also closes an older gap: Better Auth 1.7 signs with the latest key of any algorithm when
  none has the configured one.
- **The host's own ID tokens (subject tokens):** a stored key without `alg` takes the configured `keyPairConfig.alg`
  when it fits the key type, else the key type's own (RSA → RS256, P-256/384/521 → ES256/384/512, Ed25519 → EdDSA),
  else it's refused (`key alg unknown`); a `publicKey` that isn't JSON is a refusal, not a server error.
- **Evidence:** `test/issuer/startup.test.ts` (Better Auth's default read, not assumed; another algorithm refused),
  `test/issuer/signing-default.test.ts` (a host with no `keyPairConfig` signs ID-JAGs with its own key's algorithm,
  compared with its ID tokens, so it holds when the default changes), `test/issuer/signing-unaccepted.test.ts`
  (`assertIssuableAlgorithm` directly; a PS256-only host: no ID-JAG on 1.7, an accepted algorithm on a Better Auth that
  mints its default instead), `test/issuer/id-token.test.ts` (`keyAlgorithm` table; keys without `alg`; a corrupt key).
  Mutations: a wrong default, no post-sign check and the parse outside `try` each fail at least one test.
- **Still to do for 1.8:** run the suite against the release that contains #9935 before widening the peer range.
  (Closed by D-056: #9935 was closed unmerged; its replacement, #11787, keeps the EdDSA default.)

## D-039: a weekly watch for upstream changes (2026-10-14)

Issue #20. Three Better Auth items change what this package does, and the peer range (`<1.8.0`) needs a deliberate
test-and-widen step, so a third job in the weekly draft watch (`scripts/upstream-watch.mjs`) fails when:

- better-auth/better-auth#9935 (the jwt default → RS256, ID-token authentication context; D-038) is merged or closed;
- #8023 (RFC 8693 token exchange as an official plugin) or #11267 (authentication context in access tokens) is closed,
  or a pull request in better-auth/better-auth linked to either is merged;
- npm has a `better-auth` or `@better-auth/oauth-provider` version at or above 1.8.0, pre-releases included: one
  finding per minor line, pre-releases apart from releases, so 1.8 betas fail once and 1.8.0 fails again.

Each finding prints its next step and a key; acknowledging the key (`ACKNOWLEDGED`, as the Entra watch) makes it green.
Public GitHub and npm APIs only; the workflow's token only raises the rate limit. Verified: green on 2026-10-14; a probe
copy pointed at a merged PR, a closed issue with a merged linked PR, and the 1.6/1.7 lines fails with one finding each.

## D-040: `act` in the audit, and a stricter `sub_profile` (2026-10-14)

Follow-ups from the D-036 review.

- **The audit records `act`.** `id-jag.issued` carries the `act` the issuer signed; `id-jag.accepted` carries the
  ID-JAG's `act`. Both are `{ sub, sub_profile? }` (`ActSummary`): the current actor only, never the rest of the
  claim or the earlier actors of a chain (a receiver's `act` comes from another IdP and may carry anything), each
  string made log-safe like every other event string. It is in the event and the row's `details`; no new column.
- **`sub_profile` is space-separated names**, as Okta's `"ai_agent web_app"`: at most 256 code points, no blank, no
  leading, trailing or doubled space, and names made of letters, digits, punctuation and symbols only (`\p{L}\p{N}\p{P}\p{S}`),
  minus the ones that render blank (Hangul fillers U+115F/1160/3164/FFA0, the blank braille cell U+2800). That leaves
  out control, format (zero-width, bidi override, BOM, word joiner), separator (NBSP, U+2028/9), combining (variation
  selectors), private-use, unassigned and lone surrogate characters, which could disguise a profile in a log or an
  admin UI. Anything else is a malformed verdict (`policy_denied`), as before. (An allow-list after the review: the
  first version refused only `\p{Cc}\p{Cf}\p{Z}` and let fillers, marks and unassigned U+2065 through.)
- **`logSafe` counts and cuts in code points**, as zod's `max()` does, so it never splits a surrogate pair, and turns
  a lone surrogate (a JSON `"\ud800"` escape from another IdP) into U+FFFD. The audit then records a `sub_profile` at
  the cap exactly as signed (before, 128+ astral characters were cut mid-pair). The receiver doesn't apply this to other IdPs' `act`: it stays
  liberal in what it accepts and the audit makes the value log-safe.
- **Evidence:** `test/issuer/exchange.test.ts` (the issued events' `act`), `test/issuer/refusals.test.ts` (twelve
  refused `sub_profile` values, four accepted), `test/receiver/grant.test.ts` (the accepted event's `act`, a chained
  claim with extra keys, invisible characters and a lone surrogate reduced to `{ sub, sub_profile }` log-safe),
  `test/core/errors.test.ts` (code points, lone surrogates). Mutations: seventeen added (eleven to `issuer.json`, one
  to `receiver.json`, five to `core.json`), all caught.
- **Not changed (open):** whether the receiver should add the IdP's `iss` to the `act` it carries into its own access
  token, since `act.sub` is a client id at the IdP, not at the receiver.

## D-041: a JWKS key's `key_ops`, and no 500 on a key WebCrypto refuses (2026-10-14)

Found running the receiver against Oracle OCI IAM's ID-JAG (#24, docs/interop.md). Oracle publishes its RS256 key with
`key_ops` `["wrapKey", "encrypt", "verify"]`. jose passes `key_ops` to WebCrypto as the key's usages, and WebCrypto
refuses an RSASSA (or ECDSA) key with any usage but `verify`, so every ID-JAG signed with it failed.

- **The receiver keeps a key only if it may verify:** no `key_ops`, or `key_ops` including `"verify"` (RFC 7517 section
  4.3), besides `use` absent or `"sig"` as before. It hands jose the key with `key_ops: ["verify"]`, the only use made
  of it.
- **A key WebCrypto refuses is `jwks_unavailable`, not a 500.** The signature check's fallback read `error.code` as
  a string; a `DOMException`'s legacy `code` is a number (12), which crashed the log sanitiser. Only string codes
  are used now; anything else is named by the error's `name`.
- **Not changed:** `aud` stays required. Oracle's ID-JAG has none, so it is still refused (`missing_claim`).
- **Evidence:** `test/receiver/jwks.test.ts` (RS256 and ES256 keys with Oracle's `key_ops` accepted through the grant;
  a key without `verify` leaves no signing keys), `test/core/jwt.test.ts` (a `DOMException` is a refusal naming it).
  Both fail without their fix (a 500; a `TypeError`). Mutations: three, all caught.

## D-042: a key named by certificate thumbprint, without `kid` (2026-10-14)

The maintainer's decision, after running PingFederate 13.1.3 live (#24, docs/interop.md): its ID-JAGs never carry
`kid`, only `x5t`, the SHA-1 thumbprint of the signing key's certificate. The receiver required `kid` (D-006's parse
order), so it refused every one (`missing_kid`); with the check off in a scratch copy, the same ID-JAG was accepted.
The draft doesn't require `kid`; RFC 7515 makes every key reference optional.

- **The header must still name the key:** `kid`, or else `x5t` or `x5t#S256` (RFC 7515 sections 4.1.7 and 4.1.8). None
  of the three is `missing_kid`, as before; an empty or non-string `kid` is too. A thumbprint that is present must be
  base64url of the right length (27 or 43 characters), with a `kid` or without; otherwise `invalid_claim`.
- **A `kid`, when there is one, is used alone,** exactly as before.
- **Without `kid`, only the keys with that thumbprint are offered** to the signature check: the JWKS's own `x5t` /
  `x5t#S256`, or the thumbprint of its `x5c[0]` worked out when the JWKS publishes the certificate only. Published
  thumbprints are never overwritten. No key with it is `bad_signature`; an unknown thumbprint refetches like an
  unknown `kid` (at most once per interval). Several keys with one thumbprint are tried in turn, as for one `kid`.
- **Why it is safe:** the reference only chooses which of the trusted issuer's keys to try; the signature, `iss`,
  `aud` and every claim check are unchanged, and a key outside the issuer's JWKS is never used.
- **Type change:** `IdJagHeader.kid` is optional now, with `x5t` and `x5t#S256`. `JwksCache.keysFor` takes a `kid` or a
  `KeyRef`.
- **Evidence:** `test/core/jwt.test.ts` (parsing: either thumbprint alone, formats, empty `kid`), `test/receiver/jwks.test.ts`
  (through the grant: `x5t` and `x5t#S256` worked out from `x5c`, the right key among two, another key's thumbprint
  and an unknown one refused, published thumbprints kept), and a live PingFederate ID-JAG redeemed with this code.
  Mutations: ten added, all caught; four older ones updated to the code (two of them stale since D-041).

## D-043: step-up from the issuer's `authorize` hook (2026-10-18)

The maintainer approved this on 2026-10-18 on condition that it follows draft -04. It was asked for by a host whose
policy refuses an ID-JAG when the person's second factor is older than the resource allows, and which wants the agent
to tell the person how to fix that. In 0.4.0 every deny was the generic `invalid_grant` (S8), and the hook's `reason`
went to the audit only.

- **Draft -04 defines it:** section 9.2 says the IdP may answer the token exchange with an
  `insufficient_user_authentication` error, RFC 9470 style (its example carries `max_age`), and the client sends the
  person back to the IdP and retries. Section 4.3.4.3 makes errors RFC 6749 section 5.2 responses, which allow
  `error_description` and `error_uri`.
- **Shape:** `AuthorizeDeny.stepUp?: { maxAge?, acrValues?, description?, uri? }`, sent as `max_age`, `acr_values`
  (space-separated), `error_description` (default "The subject does not meet the authentication requirements.") and
  `error_uri`. HTTP 400, `Cache-Control: no-store` as for every token endpoint answer. A deny without `stepUp` is
  unchanged.
- **Checked, or the verdict is malformed (`policy_denied`, fail closed):** `stepUp` is a strict object; `maxAge` an
  integer 0 to one year; `acrValues` 1 to 20 values of RFC 6749 NQCHAR without space; `description` RFC 6749's
  error_description characters (printable ASCII without `"` and `\`), at most 300; `uri` RFC 6749's error_uri
  characters, an absolute https URL without credentials or fragment, at most 2048. Nothing is cleaned up silently.
- **S8:** a step-up tells the caller the user got past identity and policy lookup. That is the host's decision per
  deny, so the default stays generic. Only the hook can produce it, and it runs after the blocks and the registry,
  whose refusals stay generic. `step_up_required` is a public reason (the test that pins the public list says why).
- **Audit:** the new reason `step_up_required`, with the hook's reason and the challenge (`max_age`, `acr_values`,
  `error_uri`) in the detail.
- **Not done:** `acr_values` / `max_age` aren't checked against what the IdP can actually do; and nothing is changed
  at the receiver, which already refuses an ID-JAG too old for its own limit.
- **Evidence:** `test/issuer/refusals.test.ts` (the body, header and audit through the token endpoint; 25 malformed
  `stepUp`s refused, the edges accepted), `test/core/errors.test.ts` (the body; a challenge on any other reason never
  sent), `test/issuer/registry.test.ts` (a registry refusal stays generic). Mutations: 18 added, all caught.

## D-044: the Better Auth floor raised to 1.7.10 (2026-10-19) (superseded by D-064: 1.7.16)

The maintainer's decision (2026-10-18: move the floor "to 1.7.10 or 1.7.8 some point past the security issues").

- **Why:** Better Auth 1.7.7 (2026-09-30) fixed GHSA-965c-763c-88jm (critical: an OAuth state value accepted as a
  Magic Link token, so a sign-in as anyone whose email is known; needs the Magic Link plugin with social or Generic
  OAuth sign-in), GHSA-r4xp-prcw-77qf (high: the OAuth Proxy plugin) and GHSA-44jh-23m7-hpcf (low: drizzle-adapter
  rate limits on PostgreSQL). Our floor was 1.7.5 and our development pin 1.7.6 (D-002), both affected. This
  package uses none of those plugins, and neither does the example, but the peer range let a host install an
  affected Better Auth beside it.
- **Change:** peer range `>=1.7.10 <1.8.0` for `better-auth` and every `@better-auth/*` peer; every `@better-auth/*`
  development pin 1.7.10 (supersedes D-002's 1.7.6); CI's floor rows 1.7.5 → 1.7.10 (Node 22 and 24); the SAML
  end-to-end project on 1.7.10. 1.7.10, not 1.7.7 or 1.7.8: the newest release a day old, already run locally
  (D-024's wait) and in CI's latest-1.7 row since 2026-10-15.
- **Release:** raising a floor can break a host on an older 1.7.x, so a minor release (0.5.0), with the reason at
  the top of its notes. docs/versioning.md now says the floor rises past a Better Auth security fix.
- **Evidence:** the full suite on 1.7.10 (Node and workerd), typecheck, lint, `pack:check`; the lockfile has one
  `better-auth` and one `@better-auth/core` (1.7.10; `pnpm dedupe` dropped better-auth-saml-idp's old 1.7.6
  resolution); the SAML end-to-end (better-auth-saml-idp 1.2.0 from npm) passes on 1.7.10.
- **Also needed:** the ruleset's required checks named after the old matrix (`test (1.7.5, 22)`,
  `test (1.7.5, 24)`) are renamed to `test (1.7.10, 22)` and `test (1.7.10, 24)`. The demo Workers, built from
  the development dependencies, run 1.7.10 from their next deploy.

## D-045: the issuer checks `resource` itself (2026-10-19)

Found by the new Better Auth 1.8 CI row (#47): the fuzz test's `resource=""` got an HTTP 500 on 1.8.0-beta.1. Probing
1.7.10 found the same 500 for a `resource` over 2048 characters or with a control character.

- **Cause:** the issuer never validated the client's `resource`; it relied on oauth-provider's body schema, which
  checks only that it parses as a URL and has no fragment (unchanged in 1.7.11 and 1.8.0-beta.1), and on 1.8 lets an
  empty one through. Our handler reads the raw form, so these reached `buildIdJag`, whose claim check (`isResourceUri`)
  threw a plain Error: a 500. No ID-JAG was ever issued with such a `resource`.
- **Fix:** right after reading the parameters, `isResourceUri` (absolute URI, no fragment, at most 2048, no control
  characters) or refuse `invalid_resource` (`invalid_target`, public: the caller sent it). On 1.7 the provider still
  answers first for what its schema catches (`invalid_request`).
- **Evidence:** `test/issuer/refusals.test.ts` (long, control characters, newline → `invalid_resource` on 1.7.10 and
  1.8.0-beta.1; empty, blank, relative and fragment → a 400 from the provider or from us, never a 500); the fuzz test
  passes repeatedly on 1.8.0-beta.1; one mutation (check removed) caught.

## D-046: another token exchange beside ours (2026-10-19)

The maintainer's go-ahead on 2026-10-19, after the 1.8.0-beta.1 read showed the clash unchanged (designed
2026-10-15; "we will have to adjust", not an upstream request).

- **The clash:** Better Auth 1.8's `oauthTokenExchange()` (#11763; access token → access token, same server) registers
  `urn:ietf:params:oauth:grant-type:token-exchange` through `extendOAuthProvider`, as `idJagIssuer()` does, and
  `validateOAuthProviderExtensions` refuses two extensions with one grant type at startup. Its handler isn't
  exported; the plugin is `{ id: "oauth-token-exchange", init(ctx) { extendOAuthProvider(ctx, { grants }) } }`.
- **Ours keeps the grant and forwards:** `idJagIssuer({ otherTokenExchange })`. Ours: `requested_token_type` =
  id-jag, or refresh_token with `saml.refreshTokens`, or repeated (refused here, so the two never disagree about the
  type). Everything else, absent included, goes to the handler with the same input, before any check or audit here.
  An ID-JAG request can't reach it. Without the option, unchanged.
- **`tokenExchangeFrom(plugin)`:** runs `init` once, at configuration, against a stand-in whose
  `getPlugin("oauth-provider")` records the extensions `extendOAuthProvider` (public API) writes; returns the one
  token-exchange handler. It throws for anything that would be lost: plugin keys besides `id`/`init`, an async `init`
  or one returning options/context, an `init` needing more of the context, not exactly one extension, extension keys
  besides `grants`, grants besides token exchange. A future version of their plugin that grows such parts fails
  loudly instead of losing them.
- **Both listed:** our `init` refuses when `oauth-token-exchange` is in `plugins`, whatever the order, with the fix in
  the message (oauth-provider's own duplicate-grant error doesn't say it).
- **Not done:** the peer range stays 1.7 until 1.8.0 is stable (with the rest of the 1.8 work); `tokenExchangeFrom`
  works with any plugin of that shape, but only Better Auth's is tested.
- **Evidence:** `test/issuer/other-token-exchange.test.ts`: routing with a stand-in handler (served types, absent,
  repeated, SAML path (b), unchanged without the option, nothing audited for forwarded requests), the capture's
  refusals, both listed refused; on 1.8.0-beta.1 (CI's 1.8 row, and a scratch worktree): the real
  `oauthTokenExchange()` captured, a full access-token exchange through ours (200, `aud` = the other resource) and an
  ID-JAG from the same host, and our startup error in either order. Mutations: 10 added, all caught.

## D-047: a vite override, as D-021 (2026-10-20) (removed by D-049)

The 0.5.0 release run stopped at its runtime audit (`pnpm audit --prod`), before anything was built or published:
three `launch-editor` advisories in `vite` >=8.3.0 <=8.3.2, published that afternoon, after the release PR's CI had
passed (GHSA-587h-7wmj-h5pm high, GHSA-698v-4r3x-3vcv and GHSA-r825-w8mm-5pxw moderate; all in the dev server's
open-in-editor, two of them on Windows only). The path is `better-auth-saml-idp` → `better-auth` → `vitest` → `vite`: Better
Auth's optional `vitest` peer, which the audit counts as D-021 describes. This package ships none of it.

The fix is the D-021 kind: the override `vite@>=8.3.0 <8.3.3 → ^8.3.4` (8.3.4, 2026-10-08). `vite` there is an
auto-installed peer, which pnpm keeps at its old resolution even with the override, so the lockfile's two `vite@8.3.2`
blocks were removed and its references pointed at 8.3.4, then `pnpm install` rewrote the entries (8.3.4's integrity
matches the registry) and `pnpm install --frozen-lockfile` accepts the result. `pnpm audit` is clean at every level.
Revisit when Better Auth's `vitest` peer resolves past 8.3.2 by itself.

## D-048: development pin 1.7.12, the floor stays 1.7.10 (2026-10-23)

The maintainer's decision (2026-10-20: "move to 1.7.12").

- **Change:** every `better-auth` and `@better-auth/*` development pin 1.7.10 → 1.7.12 (supersedes D-044's development
  pin, not its floor), and the SAML end-to-end project with them. Better Auth 1.7.12 needs `better-call` 1.4.4, which
  comes with it. The peer range stays `>=1.7.10 <1.8.0` and CI's floor rows stay on 1.7.10: no advisory covers
  1.7.10 or 1.7.11, and D-044 raises the floor only past a security fix.
- **1.7.12's changes we checked:** nothing in the token endpoint or token exchange. Its JWT-plugin fix (verify with
  the stored key's `alg`) we already make (D-038). `requireMcpAuth` now refuses Better Auth session JWTs; the demo
  MCP server checks tokens itself (`examples/workers/mcp-server/src/index.ts`) and refuses them too: it requires
  `iss` = `${origin}/api/auth` and `aud` = `${origin}/mcp`, and the JWT plugin signs session JWTs with
  `iss` = `aud` = `baseURL` (the origin; the cookie cache's `aud` is `better-auth:session-cache`).
- **Evidence:** the full suite on 1.7.12 (Node and workerd, 973 passed), typecheck, lint, `docs:check`,
  `pack:check`; `pnpm audit --prod` clean; the lockfile has only 1.7.12 (`better-auth`, every `@better-auth/*`); the
  SAML end-to-end (better-auth-saml-idp 1.2.0 from npm) passes on 1.7.12 (17/17).
- **Also needed:** the demo Workers, built from the development dependencies, run 1.7.12 from their next deploy.

## D-049: `better-call` exempt from the wait; the D-047 override removed (2026-10-23)

- **`better-call` in `minimumReleaseAgeExclude`** (amends D-024), the maintainer's decision (2026-10-23). Better
  Auth 1.7.12 (2026-10-20 11:59 UTC) needs `better-call` 1.4.4, published 13 hours earlier. Better Auth is exempt
  from the one-day wait so CI's latest-1.7 row tries it at once, but `better-call` wasn't: the row failed at install
  (`ERR_PNPM_NO_MATURE_MATCHING_VERSION`) and, being a required check, blocked every PR for about six and a half
  hours. `better-call` is Better Auth's own package and released with it, so it gets Better Auth's exemption. Socket
  Firewall still checks it in CI. **Risk accepted:** a bad `better-call` release reaches CI's latest-1.7 row without
  the day's wait, as a bad Better Auth release already could; the lockfile, and so what this package is built and
  released from, is unaffected.
- **The D-047 override removed.** vitest 5 (#53) is Better Auth's `vitest` peer now (its range includes `^5.0.0`),
  and it resolves `vite` 8.3.4 without the override, with the lockfile and from scratch. The lockfile keeps 8.3.4;
  `pnpm audit` is clean at every level.

## D-050: `zod` and `jose` as ranges, not exact pins (2026-10-23)

- **`"zod": "^4.6.5"` and `"jose": "^6.2.12"`** (were `4.6.7` and `6.2.12` exactly). The exact pins dated from
  Phase 0 with no decision behind them; Dependabot only bumped them. An exact pin makes a host whose tree resolves an
  older zod or jose (Better Auth asks for `^4.5.4` and `^6.2.3`) install a second, nested copy, and every later bump
  does it again. With ranges, one copy serves this package and Better Auth. The siblings already use `zod ^4.6.5`.
- **Floors:** zod 4.6.5, the sibling floor; the suite and typecheck pass on it (all 973 tests, as on 4.6.7). 4.6.6
  adds one hardening fix (array, set and map size limits checked before the elements are parsed). Here the
  arrays that come from outside input are already bounded by a length cap read first (tokens 16 KiB, SAML
  assertions 64 KiB, JWKS documents `maxBytes`, registry bodies 256 KiB), so the older floor gives little up. jose stays at 6.2.12, the version tested.
- The lockfile still resolves zod 4.6.7 and jose 6.2.12, so CI and the published build test the same versions as
  before. Dependabot's npm entry sets `versioning-strategy: increase-if-necessary`: its default treats some
  packages as apps and raises the floor on every bump (`^4.6.5` to `^4.6.8`), which would undo this. Now a bump
  inside the range moves only the lockfile; the exact development pins are bumped as before.
  No advisory covers zod 4.6.x or jose 6.2.x.

## D-051: `fast-uri`, `undici` and a development `zod` overrides, as D-021 (2026-10-26) (removed by D-082)

The nightly runtime audit (`pnpm audit --prod`) failed from 2026-10-24: four `fast-uri` advisories in <3.1.9,
published 2026-10-23 (GHSA-w74x-v6f9-j3xg and GHSA-wjr9-j795-jxcr moderate, GHSA-xhq7-xmqj-769h and
GHSA-333x-w4r6-6crp low). The path is `better-auth-saml-idp` → `better-auth` → `prisma` → `@prisma/dev` →
`@prisma/streams-local` → `ajv` → `fast-uri`: Better Auth's optional `prisma` peer, which the audit counts as D-021
describes. This package ships none of it. The OSV scan raised the same four, plus two development-only packages:
`undici` 7.29.1 through Miniflare and wrangler (GHSA-xjj6-f33q-929c high, GHSA-4qv8-2p9j-2685 and GHSA-f72v-6w45-q472
moderate; fixed in 7.30.1; the newest Miniflare still pins 7.28.0, so a wrangler bump wouldn't fix it), and `zod` 4.6.5,
the copy `@cloudflare/vitest-plugin` pins (GHSA-mrhx-c7xc-m3w5, high, fixed in 4.6.6).

The fix is the D-021 kind: `fast-uri@<3.1.9 → ^3.1.9`, `undici@>=7.0.0 <7.30.1 → ^7.30.1`, and
`@cloudflare/vitest-plugin>zod@<4.6.6 → ^4.6.6`. The `zod` override is scoped to the plugin on purpose: a bare `zod`
override would also rewrite this package's own `zod` specifier in the lockfile, and the published range is a separate
question (below). `pnpm update fast-uri` alone was tried first; it also moved `rolldown`, so it wasn't used. The
lockfile now has one copy each of `fast-uri` 3.1.9, `undici` 7.30.1 and `zod` 4.6.7; `pnpm audit` is clean at every
level, and the tests pass on both runtimes (workerd runs on the overridden `undici`). Revisit when Prisma's
dependencies, Miniflare and the Cloudflare vitest plugin move past these versions by themselves.

**Not changed here: the published `zod` range.** D-050's floor `^4.6.5` still lets a host resolve 4.6.5, and D-050's
"no advisory covers zod 4.6.x" no longer holds: GHSA-mrhx-c7xc-m3w5 (CVE-2023-54404 added 2026-10-23, after 0.5.1)
is the 4.6.6 hardening D-050 describes. D-050's reasoning about impact stands (outside input is length-capped before
it is parsed, and every array parsed from outside input has a `.max()`), but whether to raise the floor is the
maintainer's decision.

## D-052: development pin 1.7.13, the floor stays 1.7.10 (2026-10-26)

D-048's rule: development pins follow the newest 1.7.x once it is a day old.

- **Change:** every `better-auth` and `@better-auth/*` development pin 1.7.12 → 1.7.13 (published 2026-10-25), and
  the SAML end-to-end project with them. It brings `@better-auth/utils` 0.5.1 and `@better-fetch/fetch` 1.3.3;
  `better-call` stays 1.4.4. The peer range stays `>=1.7.10 <1.8.0` and CI's floor rows stay on 1.7.10: no advisory
  covers 1.7.10 to 1.7.12 (D-044).
- **1.7.13's changes we checked:** type declarations no longer list type-only exports as values (#11985), token
  endpoint authentication for the Vercel and Cloudflare social providers, Stripe SDK v23, an organization-members
  route; `@better-auth/utils` 0.5.1 adds raw byte secrets to OTP. Nothing in the token endpoint, token exchange,
  JWT, `oauth-provider` or `mcp` source.
- **Evidence:** the full suite on 1.7.13 (Node and workerd, 973 passed, 119 skipped), typecheck, lint, `docs:check`,
  `pack:check`; `pnpm audit` clean at every level; the lockfile has only 1.7.13 (`better-auth`, every
  `@better-auth/*`); the SAML end-to-end (better-auth-saml-idp 1.2.0 from npm) passes on 1.7.13.
- **CI's version switch (`scripts/use-better-auth.sh`) now also installs the `@better-auth/utils` the chosen Better
  Auth pins.** 1.7.13 is the first 1.7.x on utils 0.5.1. `@better-auth/core` takes utils as a peer, and pnpm keeps an
  auto-installed peer at its old version, so switching back to 1.7.10 (utils 0.5.0) left two copies of
  `@better-auth/core` and the floor rows failed typecheck (29 errors, as with drizzle-adapter in 1.7.8). With utils
  installed explicitly there is one 1.7.10 core again; typecheck and the full suite pass on 1.7.10.
  `better-auth-saml-idp`, an optional peer, still resolves its own `better-auth` at the development pin (the same
  pnpm behaviour); the suite, which loads it, passes on 1.7.10 with it.
- **Also needed:** the demo Workers, built from the development dependencies, run 1.7.13 from their next deploy.

## D-053: `zod` floor 4.6.6 (2026-10-26)

The maintainer's decision (2026-10-26), the question D-051 left open.

- **`"zod": "^4.6.6"`** (was `^4.6.5`, D-050). GHSA-mrhx-c7xc-m3w5 (high; CVE-2023-54404, added 2026-10-23, after
  0.5.1 shipped) covers zod 4.6.5 and earlier: `$ZodArray` collects an issue for every failing element with no cap,
  so a large array can exhaust memory. 4.6.6 is the hardening D-050 describes (size limits checked before the
  elements are parsed). D-050's "no advisory covers zod 4.6.x" no longer holds.
- **This package isn't exposed itself:** outside input is length-capped before zod sees it (tokens 16 KiB, SAML
  assertions 64 KiB, JWKS documents `maxBytes`, registry bodies 256 KiB), and every array parsed from outside input
  has a `.max()`. The arrays without one parse host configuration or the trust table's rows, written by the host's
  administrator. The range is raised anyway because it let a host install the affected zod next to this package,
  and scanners flag it; the same rule as D-044 for Better Auth: a floor rises past a security fix.
- **Cost:** a host whose lockfile still has zod 4.6.5 gets a second copy, the thing D-050 avoided, until it updates
  zod. Better Auth asks for `^4.5.4`, so one copy at 4.6.6 or later serves both. jose stays `^6.2.12`; no advisory
  covers it.
- **Evidence:** the suite and typecheck pass with every zod in the tree at 4.6.6 (all 973 tests, as on 4.6.7); the
  lockfile still resolves 4.6.7. The development override for `@cloudflare/vitest-plugin`'s pinned 4.6.5 (D-051)
  stays.

## D-054: the release job stages with npm 12.2.1 (2026-10-27)

- **`.github/npm-cli` pins `npm` 12.2.1** (was 12.2.0, published 2026-10-15). Its bundled `postcss-selector-parser`
  is 7.1.6, the fix for GHSA-rj75-hqrm-r3gf (moderate; Dependabot alert #34, 2026-10-26). It also bundles fixed
  `brace-expansion`, `http-cache-semantics` and `ip-address` copies. Same engines as 12.2.0; `npm stage` unchanged.
- **`.github/npm-cli/osv-scanner.toml` lists only what 12.2.1 still bundles:** `ip-address` GHSA-rxp7-6hxx-x8q5
  and `undici` GHSA-4qv8-2p9j-2685, GHSA-xjj6-f33q-929c (Dependabot #31–#33, dismissed as tolerable risk on
  2026-10-26; no npm release fixes them yet). The twelve earlier entries are fixed in 12.2.1 and removed.
- **Dependency review lets those three advisories through** (`allow-ghsas` in `dependencies.yml`; the
  maintainer's decision, 2026-10-27). Changing this folder's lockfile makes the review read npm's bundled undici
  6.29.0 and ip-address 10.7.2 as newly added, and the action can't exclude a folder, so the allowance is repo-wide. `runtime-audit`
  (`pnpm audit --prod`) still blocks them in what the package installs. Remove each ID when an npm release
  bundles undici 6.29.1 / ip-address 10.7.4 or later.
- **Later the same day (2026-10-27):** three more undici advisories (GHSA-2m5v-pch6-74hx, GHSA-qrxm-fqhp-jwvm,
  GHSA-9fm3-97px-rjf6; Dependabot #35–#37), fixed in 6.29.1, which no npm release bundles yet. In npm 12.2.1 only
  `node-gyp` loads undici, and the release job never runs it. Dismissed as tolerable risk (the maintainer's
  decision) and added to the OSV list. Not added to `allow-ghsas`: dependency review reads it only when this
  folder's lockfile changes, and the npm that changes it next should bundle the fix.
- **Why by hand:** Dependabot's weekly npm update for this folder never proposed 12.2.1. The release job, its
  provenance and the published package are otherwise unchanged; nothing for the changelog.

## D-055: development pin 1.7.14, the floor stays 1.7.10 (2026-10-27)

D-048's rule: development pins follow the newest 1.7.x once it is a day old.

- **Change:** every `better-auth` and `@better-auth/*` development pin 1.7.13 → 1.7.14 (published 2026-10-26), and
  the SAML end-to-end project with them. `better-call` 1.4.4, `@better-auth/utils` 0.5.1 and `@better-fetch/fetch`
  1.3.3 are unchanged. The peer range stays `>=1.7.10 <1.8.0` and CI's floor rows stay on 1.7.10: no advisory covers
  1.7.10 to 1.7.13 (D-044).
- **The SAML end-to-end project's `@better-auth/utils` override is now 0.5.1** (was 0.5.0, left over from 1.7.10):
  the Better Auth it pins asks for 0.5.1, and the project exists to run both packages on one Better Auth.
- **1.7.14's changes we checked:** two-factor TOTP accepts imported Base32 secrets stored as `base32:<secret>`
  (#12031) and Kakao sign-in forwards `loginHint` (#12045). Nothing in the token endpoint, token exchange, JWT,
  `oauth-provider` or `mcp` source.
- **Evidence:** the full suite on 1.7.14 (Node and workerd, 973 passed, 119 skipped), typecheck, lint, `docs:check`,
  `pack:check`; `pnpm audit` clean at every level; the lockfile has only 1.7.14 (`better-auth`, every
  `@better-auth/*`) and one `@better-auth/utils` (0.5.1); the SAML end-to-end (better-auth-saml-idp 1.2.0 from npm)
  passes on 1.7.14, 19 checks.
- **Also needed:** the demo Workers, built from the development dependencies, run 1.7.14 from their next deploy.

## D-056: ready for Better Auth 1.8's betas: two refusals moved upstream, a 500 closed (2026-10-29)

The weekly upstream watch (D-039) failed on 2026-10-19 and 2026-10-26 with four findings. Each was checked upstream
before acting on it.

- **better-auth/better-auth#9935 was closed unmerged (2026-10-15).** #11787 replaced it (merged to `next` the same
  day, in 1.8.0-beta.0 and later): oauth-provider's `authenticationContext: { acrValuesSupported, resolve }` puts the
  host's `acr`/`amr` in ID tokens and stores them on the code and refresh-token rows. #9935's RS256 default did not
  come with it: 1.8.0-beta.3's jwt plugin still has `keyPairConfig?.alg ?? "EdDSA"`, with no `DEFAULT_JWT_ALGORITHM`.
  The watch no longer follows #9935, so nothing watches the default now; `assertIssuableAlgorithm` and
  `signing-default.test.ts` (D-038) still hold whichever it is.
- **#11763, linked to #11267, was merged (2026-10-15):** "Phase 1: impersonation only"; access-token `acr`/`auth_time`
  come in a later phase, after #11267, which is still open. Acknowledged; #11267 closing still fails the watch.
- **On 1.8, a repeated `scope` or `subject_token` is refused by oauth-provider**, before our handler (it refuses any
  repeated form parameter except `resource` and `audience`): a 400 `invalid_request`, no ID-JAG, but no
  `id-jag.refused` event either, since our handler never runs. A repeated `resource` and an over-long `scope` still
  reach us (`unsupported_parameter`). The test asserts each version's refusal.
- **The 500 (fixed).** With `authenticationContext`, a host's resolver decides the ID token's `acr`/`amr`. The
  ID-token schema accepted a control character in them, the ID-JAG's schema (`core/jwt.ts`) doesn't, so
  `buildIdJag` threw: HTTP 500, empty body (reproduced on 1.8.0-beta.3 with `amr: ["pwd\u0007"]` and with an `acr`
  in `acrValuesSupported`). The ID token's `acr` and `amr` items now refuse control characters, so such a token is
  `invalid_subject_token`. Unreachable on 1.7 (always `acr: "0"`, no `amr`).
- **The same gap on the SAML path (fixed), reachable on 1.7.** `authnContextClassRef` from the verifier was a bare
  string: an empty class or one with a control character also reached `buildIdJag` and gave a 500 (reproduced with
  the test SAML IdP). It now needs 1 to 2048 characters and no control characters, else it is the verifier's
  malformed result (`invalid_subject_token`). better-auth-saml-idp takes the class from the host's own `authnContext`,
  so this needed the host to configure such a class.
- **Docs:** `docs/security.md` "How the person signed in", the README's policy section and the `SubjectTokenClaims`
  JSDoc no longer say an ID token can never claim MFA: on 1.8 it says what `authenticationContext.resolve` returned.
  A refresh-token subject still carries neither: 1.8 stores them on the row and this package doesn't read them
  (left for the maintainer to decide).
- **Telling 1.7 from 1.8 in tests:** `test/support/better-auth-version.ts`, by the `oauthTokenExchange` export
  (1.8 on). A version read doesn't work: oauth-provider doesn't export its `package.json`, workerd has no fs, and our
  own pin is what `scripts/use-better-auth.sh` rewrites.
- **Not acknowledged yet:** the two 1.8 pre-release findings (`npm:better-auth@1.8-pre`,
  `npm:@better-auth/oauth-provider@1.8-pre`): acknowledging them leaves later betas unwatched while CI's 1.8 row
  stays non-blocking. The maintainer's call.
- **Evidence:** on 1.7.14: typecheck, lint, `docs:check`, `pack:check`; the suite (Node and workerd) 977 passed,
  125 skipped (D-055: 973 and 119; +4 run, +6 skipped: the 1.8-only tests). On 1.8.0-beta.3 (a scratch copy, by
  `scripts/use-better-auth.sh latest-1.8`): typecheck, lint, `docs:check`, `pack:check`; the suite 989 passed,
  113 skipped, 0 failed (CI's 1.8 row had 2 failed, run 40587150382). New tests: `test/issuer/id-token.test.ts`
  (control character, empty value, 33 `amr`), `test/issuer/saml-subject.test.ts` (empty class, control character),
  `test/issuer/exchange.test.ts` (1.8: the resolver's values carried; a resolver that says nothing, with and without
  `"0"` supported; four values the ID-JAG can't carry). Mutations: both new refusals caught; the full issuer list 232 caught, 10 expected survivors, 0 problems.

## D-057: each tenant of one issuer has its own account namespace (2026-11-01)

Found while comparing draft -06 with the code. Draft -06 section 4.4.1 says a receiver "MUST resolve the subject only
within the recipient tenant", and section 6.3 that a multi-tenant issuer's `sub` is unique only with its tenant
(`iss`+`tenant`+`sub`). -04 already implied it.

- **The defect.** `resolveSubject` links by (`accountProviderId`, `sub`). Every trust entry's default
  `accountProviderId` is `id-jag:<issuer>`, tenant or not, and nothing stopped two entries for one issuer and different
  tenants from sharing it. Shown by a test before the fix: static entries for `t-1` and `t-2`, a user linked for
  `t-1`'s `sub`, an ID-JAG from `t-2` with the same `sub` → 200, that user.
- **The fix, without moving anyone's linked accounts.** The default stays `id-jag:<issuer>`. Two entries for one issuer
  whose tenants differ (an entry without a tenant counts as "any") and whose `accountProviderId` is the same are
  refused: static entries at startup (`resolveReceiverOptions` throws), table and sso rows when an ID-JAG for that
  issuer is redeemed (`findTrustedIssuer`: `untrusted_issuer`, "share an account namespace", and a warning), since
  rows can change at any time. A host gives each tenant its own `accountProviderId` (`ssoProviderId` on a row).
  Changing the default to include the tenant was rejected: a host with one pinned entry would lose its links.
- **Not covered here (part of supporting draft -06):** refusing an ID-JAG without `tenant` from an issuer the host marks
  multi-tenant. SAML `sub_id` mappings have their own namespace (issuer and qualifiers), unchanged.
- **Evidence:** `test/receiver/trust.test.ts`, two tests (static entries; table rows, including a row without a tenant
  and the fixed setup where each tenant resolves only its own subjects).

## D-058: development pin 1.7.15, the floor stays 1.7.10; npm's bundled glob and minimatch (2026-11-02) (pin and floor superseded by D-064)

D-048's rule: development pins follow the newest 1.7.x once it is a day old.

- **Change:** every `better-auth` and `@better-auth/*` development pin 1.7.14 → 1.7.15 (published 2026-11-01), and
  the SAML end-to-end project with them. `better-call` 1.4.4, `@better-auth/utils` 0.5.1 and `@better-fetch/fetch`
  1.3.3 are unchanged. The peer range stays `>=1.7.10 <1.8.0` and CI's floor rows stay on 1.7.10: no advisory covers
  1.7.10 to 1.7.14 (D-044).
- **1.7.15's changes we checked:** prototype-pollution false positives on metadata (#12142), `BETTER_AUTH_SECRETS`
  error messages (#12098), admin `update-user` and banned-user fixes (#12099, #12100), headers and cookies from a
  non-returning `hooks.before` kept (#12145; this package registers no `hooks`), and fixes in the Vue client,
  `genericOAuth`, username sign-in, the CLI, Stripe and API keys. Nothing in the token endpoint, token exchange, JWT,
  `oauth-provider` or `mcp` source.
- **npm's bundled `glob` 13.0.6 and `minimatch` 10.2.5** (GHSA-3g3m-2fjr-6pw4, GHSA-g3hv-75wg-m249; Dependabot #38,
  #39, both medium): the same case as D-054. They are inside npm 12.2.1 in `.github/npm-cli` (release job only, on
  patterns we control), npm 12.2.1 is the newest release, and its own ranges (`^13`, `^10`) don't reach the fixes
  (glob 14.0.2, minimatch 11.0.1). Dismissed as tolerable risk (the maintainer's decision, 2026-11-02), added to the
  OSV list and to Dependabot's ignore list for that folder. Not added to `allow-ghsas` (as D-054's later entries).
- **Evidence:** typecheck, lint, `docs:check`, `pack:check`, `pnpm audit --prod` clean; the suite 981 passed,
  125 skipped (unchanged from D-057); the SAML end-to-end project on 1.7.15, 19 passed.

## D-059: error codes as draft -06 profiles them (2026-11-03)

ID-JAG draft -05 (2026-10-30) profiles error codes on both sides, and -06 (2026-10-31) changes one of them. Until now
every refusal that depends on trust, users or policy was one generic `invalid_grant` (S8). Mark chose, 2026-11-03, to
follow the draft (decisions D1 and D2 in the private draft -06 plan).

- **Issuer** (sections 4.3.3 and 4.3.4.3). A subject token that fails validation → `invalid_request` (RFC 8693 section
  2.2.2: "a new subject token may help"): `invalid_subject_token`, `subject_token_expired`, and for SAML Assertions two
  new reasons, `subject_token_replay` and `subject_token_not_yet_valid` (the receiver's `replay` and `not_yet_valid`
  stay `invalid_grant`, so one reason keeps one code). More than one `audience` → `invalid_request`
  (`repeated_audience`). An audience with no resource server → `invalid_target` (`unknown_audience`): from the registry
  when it has no row for the audience, and from the `authorize` hook when it returns the new `{ decision:
  "unknown_audience" }` (a hook can't otherwise tell "unknown" from "not allowed"). A valid subject token whose user or
  client isn't allowed → `access_denied`: `policy_denied`, `blocked`, `no_policy`, `unknown_subject`, `banned_user`, and
  a pairwise client (`pairwise_client`, was `invalid_subject_token`: a new subject token would not help).
- **Receiver** (section 4.4.3). A valid ID-JAG whose subject isn't allowed here → `access_denied`: `unknown_subject`,
  `subject_rejected`, `banned_user`. These run after every trust check, so trust failures still look alike.
  Failures a retry may fix are not authorization answers: a lost first-use race, a database error, a
  `resolveSubject` that throws and a SCIM conflict that outlasts its retries are `subject_unavailable`
  (`invalid_grant`), not `subject_rejected`. Found because the concurrency tests' losers turned `access_denied`. A
  malformed `sub_id` is the ID-JAG failing a check: `invalid_claim` (public, `invalid_grant`).
- **What S8 still holds.** Descriptions stay generic for every non-public reason. Within `invalid_grant` (trust)
  and within `access_denied` (authorization) the caller can't tell reasons apart. What it now learns: whether its
  token was bad or the answer was no, and, at the issuer, whether an audience has a resource server. The caller there
  is an authenticated client of ours, so the second tells it only which audiences we serve. Blocks still run first: a
  blocked user gets `access_denied` for any audience.
- **Not in this change** (the rest of draft -06): the receiver checking every identifier in the `resource` claim,
  `allowPublicClients` (kept, marked as outside the draft), RS256 documentation and metadata, section numbers,
  `SUPPORTED_DRAFT`.
- **Evidence:** `test/core/errors.test.ts` pins the code of every changed reason and the two shared bodies;
  `test/issuer/refusals.test.ts`, `registry.test.ts`, the SAML and refresh-token subject tests, and the receiver tests
  assert each body; `test/interop/self.test.ts` runs the hook's `unknown_audience` end to end. 9 new mutants and
  the 9 changed ones caught (one documented survivor, unchanged).

## D-060: every resource in the claim must be ours; subject-token types proved (2026-11-03)

Draft -06 section 4.4.1: "If the resource claim is present, each identifier MUST be a protected resource governed by
this Resource Authorization Server ... If any identifier is not, [it] MUST reject the request with invalid_grant ...
because the ID-JAG was not issued for resources it governs."

- **Receiver.** Right after the `client_id` check, every identifier in the claim is looked up in the registered set, by
  exact string (draft section 4.3: Simple String Comparison); one that isn't there is `foreign_resource`
  (`invalid_grant`, generic). Before, we checked only the one resource we picked: `[ours, foreign]` with `resource=ours`
  was accepted. What stays: one resource per access token; the request may pick one from the claim, and one not in the
  claim is `unknown_resource` (`invalid_target`: the request's fault, not the token's). "None acceptable →
  access_denied" can't happen here: after this check every claimed resource is registered, and we refuse rather than
  narrow. Per-tenant resource sets (`aud_tenant`) are not modelled: the registered set is the server's.
- **Issuer, subject-token type** (section 4.3.3: the IdP MUST confirm the token is of the indicated type). End to end,
  as `subject_token_type=id_token`: our own ID-JAG, oauth-provider's JWT access token (`typ: at+jwt`, signed with the
  same JWKS as the ID tokens), an opaque access token and a refresh token are all `invalid_subject_token`; the two JWTs
  stop at the `typ` check. No code change: `id-token.ts` already refused them. Also proved: a granted resource is copied
  into the ID-JAG unchanged (case, trailing slash, default port).
- **Evidence:** `test/receiver/grant.test.ts` (foreign in every position, exact comparison, before the subject),
  `test/receiver/hosts.test.ts` (two registered resources, both claimed), `test/issuer/refusals.test.ts` (the token
  types, the pass-through). 5 new mutants caught; the `at+jwt` one first survived (the access token is also refused
  later, by `aud`), so the test now pins the `typ` step.

## D-061: public clients outside the draft; RS256 documented and advertised (2026-11-03)

Draft -06 makes client authentication a MUST on both sides (section 4.3.3: "The IdP MUST authenticate the Client";
section 4.4: a request with "neither client authentication nor a sender-constrained ID-JAG" MUST be refused), RS256
mandatory to implement (section 3), and adds an OPTIONAL issuer metadata field, `id_jag_signing_alg_values_supported`,
which "if present, ... MUST include RS256" (section 7.1). Mark's decisions D3 and D4, 2026-11-03.

- **`allowPublicClients` stays** on both sides, off by default, with the same behaviour. Removing it would break a
  host that relies on it for no gain to a host that doesn't; deprecating it would promise a removal we haven't
  decided. The startup warning now names the draft section it is outside of, and the README's conformance rows are ⚠️
  with that wording. The receiver's wording says sender-constrained ID-JAGs aren't supported here (DPoP, refused),
  so the exception in section 4.4 doesn't apply.
- **No change to the signing default.** It stays the `jwt()` plugin's key (EdDSA through Better Auth 1.7): making
  RS256 the default would add a key to an existing host's JWKS and change the algorithm under its receivers. The
  README and `docs/security.md` say to set `signingAlgorithm: "RS256"` for a receiver that accepts only RS256.
- **Metadata.** `checkIssuerHost` keeps the algorithm it resolved (`state.signingAlgorithm`); the metadata
  extension publishes `["RS256"]` only when that is RS256. We sign with one algorithm, so the list is that one; any
  other algorithm can't be published (the list would have to include RS256, which we wouldn't use).
- **Evidence:** `test/issuer/rs256.test.ts` (RS256 host: published in both discovery documents, and the ID-JAG is
  RS256), `test/issuer/signing-default.test.ts` (no `keyPairConfig`: published only if Better Auth's default is RS256;
  RS256 from `keyPairConfigs`: published), `test/issuer/exchange.test.ts` (ES256: absent), the two warning tests.
  7 new mutants caught.

## D-062: implements draft -06 (2026-11-03)

`SUPPORTED_DRAFT` moves to `draft-ietf-oauth-identity-assertion-authz-grant-06` (31 October 2026, expires 2027-05-04),
after D-057 and D-059 to D-061 closed the gaps a paragraph-level comparison of -04 and -06 found.

- **Nothing on the wire was renamed.** URNs, `typ`, grant types, claim names and the metadata fields we already
  published are the same. An -04 issuer and a 0.6.0 receiver interoperate, and the other way round, except that a
  client switching on `error` sees D-059's codes.
- **Section references.** Code comments, the README and `docs/security.md` cite -06's numbers; design records
  (`docs/tracks/`, `docs/phase-*.md`) and earlier DECISIONS keep the draft they were written against, which they name.
  Moved: section 4.4.3 → section 4.4.4 (refresh token; -06's section 4.4.3 is the new error-response section), section
  9.2 → section 9.3 (step-up), section 9.3 → section 9.4 (cross-domain use), section 9.5 → section 9.8 (subject trust),
  section 9.6 → section 9.9 (subject disclosure), section 9.8 → section 9.11 (sender constraining).
- **Conformance table.** Single use goes from ⚠️ to ✅: -06 section 4.4.4 says a receiver can "accept each ID-JAG only
  once by tracking its jti", which settles what wg issue #130 asked. New rows: the subject-token type (section 4.3.3),
  the profiled error codes on both sides (sections 4.3.4.3 and 4.4.3), `sub` for the resource authorization server
  (section 5.2: ⚠️, always the user's id; a pairwise RP registration isn't detected), tenants (sections 4.4.1 and 6.3),
  RS256 (section 3) and `id_jag_signing_alg_values_supported` (section 7.1).
- **Not changed by -06, still refused by name:** DPoP and mTLS binding, `authorization_details`, several resources per
  access token, minting `aud_sub` / `sub_id` / `aud_tenant`, accepting self-issued ID-JAGs, `actor_token`.
- **Draft watch.** `scripts/draft-watch.mjs` now reports -06 as both implemented and latest, 181 days before expiry.
- **Interop.** The dated rows in `docs/interop.md` were run against -04 releases; it says so. The weekly suite
  (Keycloak, node-oauth2-server, identity-provider.net) re-runs them; the live Okta and xaa.dev checks are #23.

## D-063: what the pre-release review found (2026-11-03)

Before publishing 0.6.0, Mark asked for a review by a fresh agent that hadn't built D-059 to D-062 and wasn't told
their conclusions. It found the remaining error-code gaps below, each confirmed against the draft text and the
code, and Mark chose (2026-11-03) `server_error` for a hook that throws and a new `unknown_resource` verdict.

- **`sub_id` refusals are `invalid_grant`.** Draft -06 section 3.2.2: a receiver that requires a SAML NameID `sub_id`
  MUST reject a missing, malformed, unsupported or unauthorized one with `invalid_grant`. D-059 moved `subject_rejected`
  to `access_denied` wholesale, and these four refusals used it. New reason `sub_id_rejected` (`invalid_grant`,
  generic); `subject_rejected` stays for the host's `resolveSubject` "reject", an authorization answer.
- **Our failures are not authorization answers.** Issuer: an `authorize` hook that throws, and a SAML verifier that
  throws something other than one of its refusals, are `internal_error` → HTTP 500 `server_error` with a generic
  description (the client mustn't be told a new token won't help; it is our fault). A verdict that fails validation
  stays `policy_denied`: it is a host bug, but a deterministic one. A refusal with a code a newer
  better-auth-saml-idp may add stays `invalid_subject_token`. Receiver: a JIT membership that can't be added (a
  database error, an organization that doesn't exist, an unknown role) is `subject_unavailable` (`invalid_grant`),
  as D-059 did for the receiver's other failures; the receiver keeps `invalid_grant` rather than a 500 for these, so
  its answers stay as D-059 set them.
- **`authorization_details` at the issuer** is refused (`authorization_details_unsupported`, `invalid_request`,
  public). Draft -06 section 4.3.3 says the IdP MUST process it; we ignored it, so a client that asked for less got the
  policy's scopes.
- **The hook can say `unknown_resource`** → `invalid_target` (draft -06 section 4.3.3: a resource the IdP doesn't grant
  MUST be `invalid_target`). Before, only the registry could; a hook could only deny (`access_denied`). The example
  IdP uses it.
- **SAML `ACCOUNT_INACTIVE`** (the Assertion's user is banned or gone) is `banned_user` (`access_denied`), as an ID
  token's banned user is, instead of a bad subject token.
- **Trust entries for different issuers sharing an `accountProviderId`.** Kept (an IdP that changed its issuer URL
  needs it, and it takes explicit configuration), with a startup warning for static entries and a note in
  `docs/security.md`. Table rows aren't checked.
- **Docs.** README quick start (it denied an unknown audience), the conformance table (`act` minting is ✅; ⚠️ for one
  resource per request, refresh tokens not rotated per section 9.2, `tenant` only when pinned, `aud_tenant`/`aud_sub`
  ignored; a row for `authorization_details` at the issuer), the Errors section (`server_error`, `sub_id`,
  `allowedClientIds` staying `invalid_grant` on purpose), `docs/security.md` (section 9.4, `typ` compared as a media
  type, pinning `tenant`, one `accountProviderId` per issuer), `SECURITY.md` and `CONTRIBUTING.md` (-06), stale
  comments, and a Breaking section at the top of the CHANGELOG, as `docs/versioning.md` promises.
- **Evidence:** `test/core/errors.test.ts` (the codes, the 500), `test/issuer/refusals.test.ts` (hook throws,
  `unknown_resource`, `authorization_details`), the SAML subject and refresh tests (`ACCOUNT_INACTIVE`, a crash, an
  unknown code), `test/receiver/sub-id.test.ts`, `membership.test.ts`, `grant.test.ts` (the warning). 13 new
  mutants and 4 updated ones, all caught.

## D-064: the Better Auth floor raised to 1.7.16; the email fallback checks the address itself (2026-11-04)

The maintainer's decision (2026-11-04, for 0.6.0).

- **Why:** Better Auth 1.7.16 (2026-11-03) fixed twelve advisories published the same day, every one covering 1.7.10
  to 1.7.15: one critical (GHSA-4wq4-2ppv-q3hg, the Expo authorization proxy), two high (GHSA-q747-mqgr-4gh7, the
  phone number plugin; GHSA-9p5w-h4pr-fcrc, the Electron plugin), the rest medium or low (OAuth sign-in, sessions with
  secondary storage or the cookie cache, email OTP, email change, organization roles, admin, MySQL serial ids,
  Stripe, passkey). Our floor 1.7.10 and our development pin 1.7.15 are affected; the demo Workers run 1.7.12.
- **One reaches this package.** GHSA-2f9c-7xj7-gh55's fix makes `internalAdapter.findUserByEmail` return a user only
  when its stored address equals the one asked for (NFC, case-insensitive). Before it, a database whose collation
  ignores accents (MySQL 8's default `utf8mb4_0900_ai_ci`) could return `jose@corp.com` for `josé@corp.com`. The
  receiver's email fallback (`resolve.ts`) links the ID-JAG's subject to the user that lookup returns, so on such a
  database an ID-JAG naming `josé@corp.com` could be linked, permanently, to the verified local user
  `jose@corp.com`. JIT's "email belongs to an existing user" check uses the same lookup (refusing too much, not too
  little). Needs a trusted issuer that will assert the look-alike address in a domain listed in `emailDomains`.
- **Our own check too** (the maintainer's yes, 2026-11-04). The email fallback refuses a user whose stored address
  isn't the one asked for (NFC, case ignored, as Better Auth 1.7.16 compares), `unknown_subject` with detail "email
  fallback: the database matched a different address", whatever Better Auth's lookup does: the receiver's own
  safety shouldn't rest on a peer's fix. JIT's check is left as it is: a look-alike there refuses (too much, never
  too little). Proved on MySQL 8.4 (default `utf8mb4_0900_ai_ci`) with Better Auth 1.7.15: without the check an
  ID-JAG for `josé@` got a token for the verified `jose@`; with it, refused. So published 0.5.x is exposed on MySQL
  or MariaDB with the email fallback and Better Auth before 1.7.16; upgrading Better Auth closes it.
- **Change:** peer range `>=1.7.16 <1.8.0` for `better-auth` and every `@better-auth/*` peer; every `better-auth`
  and `@better-auth/*` development pin 1.7.16 (supersedes D-058's 1.7.15); CI's floor rows 1.7.10 → 1.7.16 (Node 22
  and 24); the SAML end-to-end project on 1.7.16. 1.7.16, not 1.7.17 (2026-11-04, bug fixes only): it is the
  release with the fixes, and the newest a day old (D-024's wait).
- **Release:** in 0.6.0, already a minor release with a Breaking section; the floor raise is its first entry, as
  docs/versioning.md promises.
- **1.7.16's changes we checked:** 160 files, all in #12198 (the advisories). Outside `findUserByEmail` (above),
  nothing in `oauth-provider`, `mcp`, `sso`, `scim`, `cimd` or `jwt` source; the `oauth2` changes are social
  sign-in (`link-account.ts`, `state.ts`, string `email_verified` parsing), which this package doesn't import.
  `better-call` 1.4.4 → 1.4.5 comes with it (D-049); `@better-auth/utils` stays 0.5.1.
- **The SAML end-to-end project was stale since D-059:** it expected `invalid_grant` for five refusals that draft -06
  answers `invalid_request` (a replayed, tampered or other client's Assertion). It isn't in CI, so D-059 missed it;
  the five expectations now say `invalid_request`.
- **Evidence:** typecheck, lint, `docs:check`, `pack:check`, `pnpm audit --prod` clean; the suite 1005 passed,
  127 skipped (D-063's 1001/125 plus the new tests); the lockfile has one `better-auth`, one `@better-auth/core`
  and one `better-call`, nothing left on 1.7.15. The adapter matrix on MySQL 8.4 and Drizzle-MySQL (local
  container): 6/6 on 1.7.15 and on 1.7.16; the look-alike test fails on 1.7.15 without our check (a 200 for
  `jose@`'s user) and passes on 1.7.16 without it (Better Auth's fix alone), so each layer stops it. The new
  resolve tests fail with the check removed or made exact (both mutants caught by `scripts/mutate.py`). The SAML
  end-to-end project on 1.7.16, 19 passed. CI's latest-1.7 row ran 1.7.16 on 2026-11-04 (#88): 1001 passed.
- **Also needed:** the ruleset's required checks `test (1.7.10, 22)` and `test (1.7.10, 24)` are renamed to
  `test (1.7.16, 22)` and `test (1.7.16, 24)`. The demo Workers run 1.7.16 from their next deploy.

## D-065: development pin 1.7.18, the floor stays 1.7.16; the SAML end-to-end project against 1.8.0 too (2026-11-06)

D-048's rule: development pins follow the newest 1.7.x once it is a day old.

- **Change:** every `better-auth` and `@better-auth/*` development pin 1.7.16 → 1.7.18 (published 2026-11-05), and
  the SAML end-to-end project with them. `better-call` 1.4.5 and `@better-auth/utils` 0.5.1 are unchanged. The peer
  range and CI's floor rows stay on 1.7.16: no advisory covers 1.7.16 or 1.7.17 (D-064).
- **1.7.17 and 1.7.18's changes we checked:** session revocation with `secondaryStorage` and `storeSessionInDatabase`
  (#12212, #12259), `rememberMe` refresh (#12181), device authorization with a cached revoked session (#12216),
  trusted-origin wildcards (#12217), phone number, TOTP and two-factor fixes, `better-auth/test` helpers (#12244,
  #12250), and `verifyAccessToken` with `remoteVerify` and `typ` (#12249). This package uses none of those paths: it
  doesn't call `verifyAccessToken` and registers no session hooks.
- **better-auth-saml-idp 1.8.0** (2026-11-06, floor Better Auth 1.7.16) passes the SAML end-to-end project: 19
  passed, the same as 1.2.0. The project keeps 1.2.0, the lowest version our optional peer `>=1.2.0 <2` allows.
- **Evidence:** typecheck, lint, `docs:check`, `pack:check`; the suite 1005 passed, 127 skipped; one `better-auth`
  and one `@better-auth/core` in the lockfile; the SAML end-to-end project on 1.7.18, 19 passed with
  better-auth-saml-idp 1.2.0 and with 1.8.0.

## D-066: the issuer refuses an ID-JAG request that carries a DPoP proof (2026-11-07)

- **Why:** draft -06 section 9.11.1.1: if a DPoP proof is present, the IdP MUST validate it and bind the ID-JAG to its key
  (`cnf`). The issuer doesn't mint sender-constrained ID-JAGs (the ❌ section 9.11 row), and until now it ignored the `DPoP`
  header, so the client got an unbound ID-JAG while the README promised that every ❌ row is "refused by name, never
  silently ignored". A fresh-eyes review before the oauth.net listing found it (2026-11-07).
- **Change:** an ID-JAG requested with a `DPoP` header is refused: `invalid_request`, public description "DPoP-bound
  ID-JAGs are not supported.", audit reason `dpop_unsupported`. The SAML refresh-token path (`saml.refreshTokens`) is
  unchanged: it goes through oauth-provider's `issueTokens`, which validates a DPoP proof itself.
- **Who notices:** only a client that sends DPoP when it asks this issuer for an ID-JAG; before, it got an unbound one.
  We know of none: no production client has used this issuer yet (README, Issuer). What we have observed is on the
  other side: the ID-JAGs that Okta, xaa.dev and MCPJam sent to our receiver carried no `cnf`. A DPoP-capable client
  may try, because oauth-provider's metadata advertises `dpop_signing_alg_values_supported` for its own tokens; the
  README says so in the section 9.11 row. Binding ID-JAGs (`cnf.jkt` from a verified proof, with the receiver's section 9.11.1.2) is
  possible later with Better Auth's own DPoP helpers.
- **Release:** a patch release, under docs/versioning.md's exception for a security fix the draft requires.
- **Evidence:** tests (`test/issuer/refusals.test.ts`; `test/issuer/saml-refresh.test.ts` pins that the refresh-token
  path is still the provider's: an invalid proof there is `invalid_dpop_proof`) and one mutation target, caught.

## D-067: an ID-JAG without `scope` stays refused; a `scopesWhenAbsent` option was not adopted (2026-11-07)

- **What happened:** Claude Code's Cross App Access (`claude mcp add --xaa`), run live against the demo receiver with
  Okta on 2026-11-06 (Eastern), asks Okta for no scope; Okta then mints an ID-JAG with no `scope` claim, and the receiver refuses
  it (`no_scope`). A receiver option was drafted to grant such an ID-JAG the scopes the client is registered for here.
- **Not adopted:** draft -06 section 4.3.3: "The IdP MUST include the granted values, if any, in the resource, scope, and
  authorization_details claims." No `scope` claim means the IdP granted no scope; it does not leave the choice to the
  receiver. The option would have turned the IdP's narrowest answer into the client's widest grant, and this package's
  own issuer omits `scope` exactly when it granted none (`src/issuer/exchange.ts`). Other receivers refuse too
  ([Traefik's Okta guide](https://doc.traefik.io/traefik-hub/api-gateway/guides/xaa-okta) requires at least one scope). A fresh-eyes review found it before release; Mark decided to drop
  it (2026-11-07).
- **So:** unchanged behaviour. An ID-JAG with no `scope` is refused (`invalid_scope`, reason `no_scope`), or gets an
  empty-scope token with `allowEmptyScope`. The fix for Claude Code is on the client's side: ask the IdP for the scopes
  the server advertises. docs/interop.md records the run (PR #91).
- **Evidence:** one test pins the refusal (`test/receiver/grant.test.ts`, "an ID-JAG with no scope claim is refused").

## D-068: the receiver compares the account key exactly, sees every trust row, undoes a JIT user whose link failed, and refuses JWKS options that leave no keys between refetches (2026-11-09)

- **Account key, exactly.** Subjects are found by a database lookup on `(providerId, accountId = sub)`. A database
  whose collation ignores case or accents (MySQL's default) also returns another subject's row: a lookup for `José`
  returns `jose`'s. `sub` is case-sensitive (RFC 7519 section 4.1.2), and the receiver took the row as found, so an
  ID-JAG for one subject could be accepted as another user. The rows are now compared exactly before one is chosen or
  deleted (`src/receiver/resolve.ts`), as the email fallback already compared addresses (D-064). When more than 100
  rows match loosely, the lookup refuses (`subject_unavailable`) rather than conclude the subject has no account.
- **Every trust row for an issuer.** The `ssoProvider` and `idJagTrustedIssuer` lookups read at most 10 rows, before
  the tenant filter and before the ambiguity and shared-namespace checks. One issuer with more than 10 tenant rows (a
  shared, multi-tenant issuer) had tenants refused as `untrusted_issuer`, and a hidden row escaped the checks. They now
  read up to 1000 rows per source and refuse (`untrusted_issuer`) when there are more, rather than decide on part of
  the set (`src/receiver/trust.ts`).
- **JIT undoes a user whose account link failed.** The user and the membership JIT just created stayed behind when
  linking the account failed, so every retry was refused ("email belongs to an existing user"). They are now removed,
  and the request is refused as `subject_unavailable`, which a retry can get past.
- **Keys must outlive the refetch interval.** Keys are usable for `jwks.cacheTtlSeconds + jwks.maxStaleSeconds` after a
  fetch, and refetched at most once per `jwks.minRefetchIntervalSeconds` (at least 1). Both of the first two at 0 were
  accepted, and then every redemption failed with `jwks_unavailable`, even while the issuer was healthy; any sum below
  the interval left no keys between refetches. Such options are now refused at startup with a message saying which to
  change (`src/receiver/options.ts`).
- **Evidence:** a test for each, and each fails with its fix taken out (test/mutations/receiver.json lists them);
  `test/adapters` runs the account-key case on real databases, MySQL included.

## D-069: the issuer refuses a cut audit value for create-from-jti, a malformed or over-long grant, and a directory past its bounds (2026-11-09)

- **create-from-jti and a cut audit row.** After an ID-JAG's jti row expires, `/id-jag/blocks/create-from-jti` reads its
  user, client and audience from the `id-jag.issued` audit row. The audit log keeps at most 300 characters of a string
  (and marks the cut with "…"), while an audience can be 2048. A cut audience made a block that matched nothing, and
  the call reported success. It is now refused (400) and says to block by user, client and audience instead
  (`src/issuer/registry.ts`).
- **The authorize hook's scopes are scope tokens.** RFC 6749 section 3.3, as the registry already requires: `"read
  write"` returned as one scope became two once joined.
- **A grant longer than the scope claim holds is refused.** The ID-JAG's `scope` holds at most 4096 characters. A longer
  grant (possible when no scope is requested) failed as an empty server error when the ID-JAG was built; it is now
  refused as `policy_denied` (`src/issuer/exchange.ts`).
- **The registry directory refuses past its bounds.** It read at most 100 resource servers per audience and 1000
  policies per resource server, and decided on what it read. It now reads one more and refuses (`policy_denied`)
  when a bound is exceeded, as blocks already do (`src/issuer/directory.ts`).
- **Evidence:** a test for each, and each fails with its fix taken out (test/mutations/issuer.json).

## D-070: the checker never throws on a bad certificate or a deeply nested value, and names the receiver; the build works from a path with a space (2026-11-09)

- **A certificate that isn't base64.** `checkIdJag` works out a key's certificate thumbprints from `x5c` when an ID-JAG
  names its key by `x5t` instead of `kid`. One certificate that isn't base64, even on an unrelated key, made it throw
  instead of returning a report. Such a key now gives no thumbprints, as in the receiver's own key selection
  (`src/receiver/jwks.ts`).
- **A value nested too deeply.** `show`, which quotes values in the checker's messages, fell back to `String` when
  `JSON.stringify` overflowed the stack; `String` recurses through arrays the same way and threw too. It now shows a
  placeholder, so `checkIdJag` and `checkIssuerMetadata` return a report for any input.
- **Wording.** Four messages spoke of "this tester"; the checker also runs outside the public tester (the id-jag-check
  Action), so they now speak of the receiver, or drop the remark about the tester. The `sub_id` message says subject
  lookup depends on the receiver's configuration: a receiver with `samlSubjects` looks users up by `sub_id`.
- **The build.** `scripts/build.mjs` took its root from `URL.pathname`, which leaves a space as `%20`, so `pnpm build`
  failed in a checkout such as `~/My Projects/`. It uses `fileURLToPath`.
- **Metadata that isn't a JSON object.** `checkIssuerMetadata` read `metadata.issuer` without checking that the
  metadata was an object, so `null` (valid JSON, as a fetch can return) threw. It is now read as an empty document:
  every rule still reports, and `metadata.issuer` fails, saying the metadata must be a JSON object, which blocks a
  registration. The input is typed `unknown`, like `jwks`, so a caller can pass a fetched body as it is.
- **Evidence:** tests in `test/core/check.test.ts`, each failing with its fix taken out (three entries in
  test/mutations/core.json); `test/build-script.test.ts` fails if the build goes back to `URL.pathname`.

## D-071: the public tester counts only authenticated requests, takes its allowances atomically, keeps no orphan report, and bounds its key fetches (2026-11-09)

The public tester (`examples/workers/tester`):

- **The client's secret first.** It counted and recorded any answer but a 401 or `invalid_client`, and a client id is
  no secret. A request Better Auth refuses before the grant handler runs (a `resource` that isn't an absolute URI)
  passed that test without credentials, so a stranger could use up a registration's allowance and add reports to its
  results. The tester now checks the registration's client secret itself (it keeps it sealed for "Check an ID-JAG";
  read as the receiver reads it, compared in constant time) before anything is charged or fetched; the receiver then
  authenticates the client again, and an `invalid_client` from it gives the allowance back (`src/index.ts`).
- **Allowances are taken atomically.** The daily limits counted the reports already written: concurrent requests at
  the limit all passed, and deleting reports gave allowance back. A `testerAllowance` row per registration and per day
  is now taken atomically once the secret is checked, and given back if the receiver refuses the client or the
  redemption fails on the way. Migration 0004 seeds the rows from the reports already written, so deploying it doesn't
  reset the day's usage.
- **No report outlives its registration.** A redemption still running when its registration was deleted wrote its
  report afterwards, and nothing removed it. The insert now requires the registration, and the purge deletes reports
  whose registration is gone (`src/store.ts`).
- **Key fetches are bounded and current.** A failed JWKS fetch didn't record the attempt, so an issuer that was down was
  fetched on every request, and concurrent requests all fetched. One request a minute now claims the fetch with a
  conditional update of a new `jwksAttemptAt` (migration 0004), whether the fetch then succeeds or not;
  `jwksFetchedAt` stays the last success. The report's stored keys are also refetched once older than the receiver
  keeps its own (5 minutes), so a key rotated under the same `kid`, or a token named by `x5t`, is checked with the
  current keys, and a failed refresh doesn't make old keys count as fresh.
- **A JSON-RPC body that isn't an object** (`null`, a number, an array) is an invalid request (-32600), not a server
  error, at the tester's `/mcp` and the example MCP server; the admin endpoints treat it as an empty body.
- **`jwks.fetch` cites draft -06 section 4.4.1 and RFC 7521 section 5.2** (a receiver verifies the signature with these
  keys), as the id-jag-check Action does, rather than section 7.1.
- **Evidence:** `test/examples/tester-worker.test.ts` (workerd, D1), a test for each, each failing with its fix taken
  out.

## D-072: a development `fast-xml-parser` override, as D-051 (2026-11-11) (removed by D-082)

GHSA-474x-hrwr-fgx4 (low, published 2026-11-10): `fast-xml-parser` up to 5.11.2 spends quadratic CPU on a stop-node
body with many unterminated tags, and only with the non-default `stopNodes` option. Fixed in 5.12.0. The path is
`@better-auth/sso` (a development dependency here, `^5.8.0`) → `fast-xml-parser` 5.11.2. This package ships none of
it, and `@better-auth/sso` 1.7.18 builds both of its `XMLParser`s without `stopNodes`, so the advisory can't be
reached here either. Dependabot's security update for it failed.

The fix is the D-051 kind: `fast-xml-parser@<5.12.0 → ^5.12.0`. `pnpm update fast-xml-parser` was tried first; as with
D-051's `fast-uri`, it also moved `rolldown`, so it wasn't used. The lockfile now has `fast-xml-parser` 5.12.0 with its
own dependencies `strnum` 2.5.1 and `is-unsafe` 2.0.3, and nothing else changes; `pnpm audit` is clean at every level.
`@better-auth/sso`'s `^5.8.0` already allows 5.12.0, so the override can go at any later lockfile refresh that
keeps 5.12.0 or newer.

## D-073: development pin 1.7.22, the floor stays 1.7.16; the SCIM step refused without native transactions (2026-11-13)

D-048's rule: development pins follow the newest 1.7.x once it is a day old.

- **Change:** every `better-auth` and `@better-auth/*` development pin 1.7.18 → 1.7.22 (published 2026-11-12), and
  the SAML end-to-end project with them. `better-call` 1.4.5 and `@better-auth/utils` 0.5.1 are unchanged. The peer
  range and CI's floor rows stay on 1.7.16: no advisory has been published since D-064's.
- **What 1.7.21 changed for us:** better-auth/better-auth#12413. Before it, `scim()` on an adapter without native
  transactions threw in `init`, so Better Auth didn't start, and our docs said `@better-auth/scim` refuses such
  adapters. From 1.7.21 it logs an error, starts, and answers `/scim/v2/*` and its connection writes with 501
  (`supportsNativeSCIMTransactions`: `adapter.options.adapterConfig.transaction` is a function).
  `acquireActiveSCIMUserLink`, the one function the receiver calls, has no such check. Without a native transaction,
  `adapter.transaction` is Better Auth's fallback, which runs the callback without one, so the lookup's revision bump
  no longer detects a concurrent deprovisioning. Users written by another server with transactions (a shared
  database) would then be found.
- **Decision (2026-11-13, the second of two options):** the receiver logs an error at startup when
  `scim.acquireActiveSCIMUserLink` is set and the adapter has no native transactions, and refuses the SCIM step on
  every redemption that reaches it: `subject_unavailable`, detail "SCIM: the database adapter has no native
  transactions", with `scim.required: false` too, since this is a configuration problem, not a missing user. Option A,
  refusing to start, was not chosen: it stops every route, which is what upstream moved away from in #12413. The
  check is the one `@better-auth/scim` makes; `adapterConfig` has the same shape in `@better-auth/core` 1.7.16 and
  1.7.22.
- **Tests:** Node provisions a user with transactions, then reads through the adapter shaped as Better Auth shapes
  one without them (`fallbackTransactions` in test/receiver/scim.test.ts): refused, `required: false` included;
  startup logs the error only when `scim` is set. workerd runs on D1 itself, which has no native transactions:
  startup logs it, and a table trust row with `scimConnectionId` is refused before any lookup. Three mutation entries
  (the refusal, the check, the startup log) are caught.
- **Other 1.7.19–1.7.22 changes checked** (their release notes): #12409 (1.7.21) fixes the provider issuing
  "[object Promise]" as the refresh token when `formatRefreshToken.encrypt` is async; the issuer's refresh-token
  subject already awaits `formatRefreshToken.decrypt` (src/issuer/subject/refresh-token.ts), so that path now works
  end to end on 1.7.21 and later, and was broken by Better Auth itself before. #12327 (1.7.19, an unprefixed client
  secret gets the standard `invalid_client`), #11911 and #12389 (1.7.21, refresh-token reuse), #12395 (1.7.21,
  `resources` hanging on Workers), #12451 and #12448 (1.7.22, Workers), #12445, #12432 and #12446 (1.7.22,
  resource-server challenges and introspection, 401 instead of 500) and #12319 (1.7.19, plugin schema overrides)
  are Better Auth's own paths: `src/` calls none of `verifyAccessToken`, the resource-server helpers or
  introspection, and before this decision's tests the suite passed on 1.7.22 with the same counts as on 1.7.18.
- **CI's floor rows:** `scripts/use-better-auth.sh` now runs `pnpm dedupe` after installing the row's version. With
  the 1.7.22 lockfile, the 1.7.16 rows failed to load every file importing `@better-auth/mcp`: `mcp` and `cimd` 1.7.16
  take `@better-auth/oauth-provider` as `^1.7.16`, pnpm kept the lockfile's 1.7.22 for them, and that imports
  `INSECURE_REDIRECT_URI_MESSAGE`, which `@better-auth/core` has only from 1.7.20. `better-auth-saml-idp`'s
  `better-auth` and `@better-auth/core` peers had stayed on the lockfile's version the same way (1.7.18 before this
  pin), so the issuer's SAML tests ran a second, newer Better Auth on the floor rows. After the dedupe no 1.7.22
  package is left in the floor tree; the suite passes on it locally with the same counts as on 1.7.22.
- **Evidence:** typecheck, lint, `docs:check`, `pack:check`; the suite in both projects; the SAML end-to-end project
  on 1.7.22, 19 passed; one `better-auth` and one `@better-auth/core` in the lockfile.

## D-074: `checkExchange`, the rules for an IdP's token-exchange answer (2026-11-13)

- **What:** `checkExchange({ status, contentType, cacheControl, body, requestedScope, requestedResources })` checks an
  IdP's answer to the token exchange that asks for an ID-JAG (draft -06 section 4.3.4) the way `checkIdJag` checks
  the ID-JAG: nine rules, `exchange.*`, each with its level and source. Pure, and never throws (as D-070). It returns
  `idJag` (the answer's `access_token`) for `checkIdJag`, and for a refusal `error` (the OAuth error code and
  description, RFC 6749 section 5.2), so a caller can tell a refusal from a broken answer.
- **Exported** beside `checkIdJag`, so whoever runs an exchange against an IdP (a test client, a CI check) can check
  the answer without the tester. A rule's id, level and source are part of the API (docs/versioning.md); these nine
  are too.
- **How the rules read the draft:**
  - **A 200 with a JSON object, sent as `application/json`** (RFC 8693 section 2.2.1, RFC 6749 section 5.1), is
    `exchange.status`. Any other status fails it, with the IdP's error if it sent one, and nothing else is checked.
    An OAuth error sent with HTTP 200 and no token fails it too, and its `error` is given back: it is a refusal with
    the wrong status (RFC 6749 section 5.2), not a broken answer (added after the pre-release review, 2026-11-15).
  - **`token_type` in any case:** RFC 6749 section 5.1 says the value is case-insensitive.
  - **`scope` as a set of space-separated values.** When the answer has one, it must be the ID-JAG's `scope` claim:
    both name the scopes granted (sections 4.3.3, 4.3.4). When it has none, the ID-JAG's scope must be the requested
    one, since the answer's `scope` is REQUIRED when they differ. An empty `scope` grants nothing, which agrees with an
    ID-JAG without a scope claim ("the granted values, if any"); a scope claim that isn't a string isn't compared
    (`claim.scope` fails it).
  - **`expires_in`** is RECOMMENDED: absent is a warn. Present, it must be a positive whole number: that is the field's
    definition (RFC 6749 section 5.1), so this case is MUST, as `claim.scope` is for its form. More than 5
    seconds from the ID-JAG's `exp - iat` is a warn: the draft doesn't say they must be equal, and the two are
    measured at different moments.
  - **`refresh_token`** present is a warn (SHOULD NOT, section 4.3.4).
  - **`Cache-Control: no-store`** is a MUST (RFC 6749 section 5.1). `Pragma: no-cache`, which RFC 6749 also asks for,
    isn't checked: RFC 9111 section 5.4 deprecates `Pragma`.
  - **Each resource exactly as sent** (section 4.3.3): every value in the ID-JAG's `resource` must be one the client
    sent, character for character. A request with `resource` that succeeds without a `resource` claim fails, since an
    IdP that grants none of them refuses with `invalid_target`. A request without `resource` is info: the IdP MAY
    choose a default.
- **Not here:** the rules for the requests an IdP must refuse (section 4.3.3): D-076.
- **Evidence:** `test/core/check.test.ts`, both projects (a correct answer passes every rule; each rule fails or warns
  for its own reason; never throws). 15 entries in `test/mutations/core.json`, all caught; 5 more after the
  pre-release review (2026-11-15), all caught. Typecheck, lint,
  docs:check and pack:check pass; the suite has 1197 passed and 167 skipped.

## D-075: the public tester runs the whole flow as the client (2026-11-13)

The tester judged ID-JAGs someone else made: the person had to get their IdP to mint one by hand and paste it. Now
the tester can play the client (the AI agent's role) itself: the person's sign-in at their IdP, the token exchange,
and the redemption here, in one run. That also shows the IdP's side of the exchange (draft -06 sections 4.3.3 and
4.3.4), which pasting can't.

- **The run:** `POST /flow/start` takes the registration, the IdP client's id and secret, how that client
  authenticates, and the scope to ask for (`read` by default). It reads the issuer's metadata again (the registration
  keeps only the JWKS), which must still name the registered issuer, and takes `authorization_endpoint` and
  `token_endpoint` through the guard (public https, no redirects). The browser goes to the IdP's sign-in with
  OpenID Connect's authorization code request: scope `openid`, PKCE S256, `state` and `nonce`. `GET /flow/callback`
  exchanges the code for an ID token, verifies it (the issuer's JWKS, `iss` the registered issuer, `aud` the IdP
  client, `nonce`), asks for an ID-JAG by token exchange (`audience` this receiver, `resource` its `/mcp`), checks the
  answer with `checkExchange` (D-074), and redeems the ID-JAG with the registration's own client, as "Check an ID-JAG"
  does. The report lists the answer's rules first, then the ID-JAG's.
- **A page with a link to the IdP, not a redirect:** the pages' Content-Security-Policy has `form-action 'self'`, and
  browsers apply it to where a form's answer redirects. The page names the IdP's host before the person goes there.
- **What a run keeps, and for how long:** a `testerFlow` row (migration 0005) from start to callback: the SHA-256 of
  `state` (never the state), the IdP client's secret and the PKCE verifier sealed (`seal.ts`, as the registration's
  own secret), and in plain the IdP client's id, the token endpoint, the scope, the nonce and the tester's user id. A
  run is valid for 10 minutes; the purge runs every 5, so an abandoned run's row lasts at most about 15. The callback deletes the row as it reads it, so
  a state works once; the purge deletes expired rows, and they go with their registration and with "delete my data".
  The IdP's ID token, access token and refresh token are never stored or shown. The secret is entered again for each
  run, rather than kept for the registration's 24 hours.
- **Bound to the tester who started it:** the callback needs the same signed-in tester; another browser with the
  state is refused, and the run is spent. An `iss` on the way back must be the registered issuer (RFC 9207).
- **Preconditions, not rules:** a sign-in that fails (an error from the IdP, no code, no ID token for the code, an ID
  token that doesn't verify, one without `sub`, `exp` or `iat`, or with several audiences and not this client as
  `azp`) stops the run with a message and records nothing: that is OpenID Connect, not ID-JAG. The IdP's error text
  shown in that message is cut to 200 characters. A token exchange the IdP refuses is recorded: its report is the
  exchange's rules alone, with `error` `exchange_failed` and `httpStatus` 0, since nothing reached the receiver. So
  is a run whose ID-JAG the tester's own token endpoint answered for before the receiver: its limits
  (`not_redeemed`), an ID-JAG too large for it (`too_large`), or the registration's own client (`client_refused`).
  The abuse record's and the operator stats' counts of redemptions and refusals leave such rows out. A `HEAD` to the
  callback is refused (405), since a `GET` there spends the run.
- **Client authentication at the IdP:** `client_secret_basic` (form-encoded, RFC 6749 section 2.3.1) or
  `client_secret_post`. `private_key_jwt` isn't offered. By default ("Automatic") the method comes from the IdP's
  published `token_endpoint_auth_methods_supported` (absent means `client_secret_basic`, RFC 8414 section 2): Basic
  when listed, else the form body. A method the IdP doesn't list stops the run at `/flow/start`, before the person
  signs in, and gives the day's runs back: in the first live run, the form's default (Basic) against an IdP that
  takes only the form body failed after the sign-in, with nothing on the page to say why.
- **Limits:** a run is counted when it starts, before anything is fetched, and not given back (except the
  registration's, when the tester-wide one is used up): 10 a day per registration, 100 a day across the tester
  (`LIMITS`), on top of the redemption allowances its redemption takes. The ID-JAG is redeemed as soon as it is
  issued; anything else the run sends comes after. The requests to the IdP carry a
  `User-Agent` naming the tester.
- **Who the requests go to:** the addresses the registered issuer's metadata names, which may be on another host, and
  a registration is proven only when an ID-JAG signed with the issuer's key is redeemed. So a pending registration of
  an issuer someone else runs can point a run at that IdP: the person's browser to its sign-in, and the code exchange
  to its token endpoint. The callback needs only the run's `state`, not a sign-in there, so that request carries
  whatever client id and secret were typed and whatever `code` comes back: a guess at a client's credentials, one a
  run (10 runs a day per registration, 3 registrations a day across the tester), with the IdP's error shown back, cut
  to 200 characters. And whoever runs an issuer can name any public https token endpoint in its metadata, so a run's
  code exchange can be one form POST to an address of their choosing, through the guard. The token exchange waits
  for an ID token that verifies with the registered issuer's keys, which only that IdP can make, and the deliberately
  wrong requests for a confirmed registration (D-076).
- **Evidence:** `test/examples/tester-flow.test.ts` (workerd, D1), against an IdP stubbed at fetch that checks the
  client's credentials, PKCE and the redirect URI: a run end to end (the registration confirmed, nothing of the IdP's
  stored), `client_secret_post`, a state used twice, by another tester or late, a refused exchange, the answer's rules
  failing beside an accepted redemption, failed sign-ins, the start's checks, the limit, and the clean-up. 17 entries
  in `test/mutations/tester.json` (run in workerd: `scripts/mutate.py` takes `"project": "workerd"`), all caught.
  The tester's existing tests apply migration 0005 too. The suite has 1206 passed and 176 skipped. Since then: a
  `HEAD` to the callback refused, the IdP's text cut short, an ID token without `exp` or with another client as
  `azp` stopping the run, an ID-JAG kept back as too large or by an unusable client (each saying why), a run with the
  probes and the refresh token against the same full-database check, and a whole run against this package's own
  issuer as the IdP (sign-in, consent for `offline_access`, exchange, redemption, probes, refresh: every rule passes,
  D-078); their entries in `test/mutations/tester.json`, all caught.

## D-076: the tester's refusal probes (2026-11-13)

A run of the whole flow (D-075) can also send seven token exchanges with one thing wrong each, which the IdP must or
should refuse (draft -06 section 4.3.3). Opt-in, by a checkbox that says they may appear in the IdP's security logs;
sent one at a time after the ID-JAG is redeemed; each request carries the tester's `User-Agent`.

- **Only after an ID-JAG, and only for a confirmed registration.** If the IdP refused the correct request, a refusal
  of a wrong one proves nothing, so no probe is sent. And the probes go only to an IdP whose key signed an ID-JAG that
  was redeemed here (the registration is confirmed, perhaps by this run): someone who registered an issuer they don't
  run can't aim them at it. Otherwise each is reported as skipped, with the reason.

- **The seven, `probe.*` (examples/workers/tester/src/probes.ts):** `no_client_auth` (expects `invalid_client`),
  `two_audiences` (`invalid_request`), `unknown_audience` (`invalid_target`: an audience under the tester's origin that
  no IdP trusts), `resource_not_governed` (`invalid_target`: only `https://example.com/not-the-tester`),
  `access_token_as_id_token`, `id_jag_as_id_token` and `wrong_subject_type` (the ID token sent as `saml2`), the last
  three profiled `invalid_request`.
- **Grading:** an accepted probe (2xx) fails where the draft says MUST and is a warn where it says SHOULD. A refusal
  with the expected code passes. A refusal with another code fails where section 4.3.3 names the code for that case
  (the first four), and is a warn where the draft only profiles one (the other three: section 4.3.4.3, "Any OAuth
  error code MAY be returned"). A 2xx carrying an OAuth `error` and no `access_token` is a refusal sent with the wrong
  status (RFC 6749 section 5.2), graded on its code and at best a warn. A probe the run has nothing for (no access
  token from the sign-in, an access token that is the ID token itself, no ID-JAG from the exchange) is skipped, as is
  one whose answer couldn't be read, or was HTTP 429 or 5xx: a rate limit or a server error (the IdP's, or a
  gateway's) says nothing about what was wrong with the request, and a run sends about ten requests in a row.
- **`resource_not_governed`:** "The IdP SHOULD respond with invalid_target if any requested resource is not governed
  by the Resource Authorization Server identified by audience. It MUST respond with invalid_target if it grants none
  of them." The draft leaves how an IdP learns which resources an audience governs out of scope, so an IdP may grant
  this one: accepting it is a warn (SHOULD). But the probe names this one resource only, so a refusal grants none,
  and then the code MUST be `invalid_target`: another code fails.
- **Not probed:** an ID token issued to another client (needs a second client at the IdP), an expired ID token,
  SAML subject tokens, `authorization_details`, `actor_token`, DPoP.
- **Evidence:** `test/examples/tester-flow.test.ts` against stub IdPs: one that refuses what it must (every probe
  passes), one that accepts anything (the MUSTs fail, the SHOULD warns), one that always answers `invalid_grant` (the
  four named codes fail, the others warn); the probes only when asked for; none after a refused exchange or for an
  ID-JAG that doesn't confirm the registration; an IdP answering 429 and 502 (every probe skipped), one whose access
  token is its ID token (that probe skipped), one refusing with HTTP 200 (every probe a warn), and this package's own
  issuer (every probe passes). Entries in `test/mutations/tester.json`, all caught.

## D-077: a refresh token as the subject, in the tester's run (2026-11-13)

Draft -06 section 4.3 (`subject_token`): implementations MUST accept identity assertions and MAY accept refresh
tokens, so an IdP builder may want to know whether theirs does; section 4.3.2 is the example.

- **Opt-in, a second checkbox in the run's form.** The sign-in then asks for `openid offline_access`. If the IdP gave
  a refresh token, one more token exchange sends it as the subject (`subject_token_type`
  `urn:ietf:params:oauth:token-type:refresh_token`), with the run's audience, resource and scope, after the probes.
- **Reported as information only:** `exchange.refresh_subject`, OPTIONAL: "Supported" when the IdP issues an
  ID-JAG for it, "Not supported" with the IdP's error when it refuses, and a note when the sign-in gave no refresh
  token. The ID-JAG it may issue isn't checked or redeemed: the good exchange's ID-JAG is. The refresh token is
  never stored or shown.
- **Evidence:** `test/examples/tester-flow.test.ts`: supported (the third exchange carries the refresh token type,
  and no refresh token is in the database), not supported (`unsupported_token_type` in the message), and not asked
  for (no `offline_access`, no rule). 3 more entries in `test/mutations/tester.json`, all caught.

## D-078: a token exchange without client authentication gets `invalid_client` (2026-11-13)

Draft -06 section 4.3.3: "The IdP MUST authenticate the Client, and MUST reject a request without client
authentication with invalid_client (Section 5.2 of [RFC6749])." A request that named a client without its secret
was refused so (`public_client`, S5). One that named no client at all wasn't: Better Auth's oauth-provider (1.7.22,
`authenticateClient`) answers a request without `client_id` with `invalid_request` ("Missing required client_id"),
and the issuer passed that on.

- **The fix:** when the provider refuses and the request has no client credentials and no `client_id`, the issuer
  refuses with `client_authentication_failed` (`invalid_client`, HTTP 401, `WWW-Authenticate: Basic`, the generic
  description), and the refusal event says `authenticated: false`. A wrong secret, an unknown client and a client not
  registered for the grant still pass through as the provider answers them. A `client_secret` without its `client_id`
  authenticates nobody, so it counts as no client authentication too (added after the pre-release review,
  2026-11-15: it got the provider's `invalid_request`).
- **Found by** the public tester's own probe `probe.no_client_auth` (D-076), run against this package's issuer in
  `test/examples/tester-flow.test.ts`.
- **Evidence:** `test/issuer/refusals.test.ts` (both projects). 3 entries in `test/mutations/issuer.json`, all caught.

## D-079: development pin 1.7.25, the floor stays 1.7.16 (2026-11-15)

D-048's rule: development pins follow the newest 1.7.x once it is a day old.

- **Change:** every `better-auth` and `@better-auth/*` development pin 1.7.22 → 1.7.25 (1.7.23 published 2026-11-13,
  1.7.24 and 1.7.25 on 2026-11-14), and the SAML end-to-end project with them. `better-call` stays 1.4.5 and
  `@better-auth/utils` 0.5.1. The peer range and CI's floor rows stay on 1.7.16: no Better Auth advisory affects 1.7.16
  or later (checked 2026-11-15).
  better-auth-saml-idp and better-auth-scim-provisioning already develop on 1.7.25.
- **1.7.23 to 1.7.25's changes we checked:** one `better-call` copy shared across plugins (#12502) and an `APIError`
  from another copy recognised (#12503): this package already tells refusals apart with `isAPIError`, not
  `instanceof` (`src/core/errors.ts`), so either way works. oauth-provider checks PKCE and DPoP before it consumes an
  authorization code (#12499), verifies the tokens it issues with its own keys in process (#12578), and no longer
  puts a double slash in its endpoint URLs (#12598); `requireMcpAuth` resolves its signing keys without a request to
  itself (#12501). None of those is the token-exchange or jwt-bearer grant this package adds. #12501 is the Workers
  limit the example MCP server works around by checking tokens in process; using `requireMcpAuth` there again is a
  separate change.
- **Evidence:** typecheck, lint, `docs:check`, `pack:check`, and the example Workers' typecheck; the suite 1246
  passed, 198 skipped (Node and workerd); every `better-auth` and `@better-auth/*` package once in the lockfile, at
  1.7.25; the SAML end-to-end project on 1.7.25 with better-auth-saml-idp 1.2.0, 19 passed.

## D-080: ready for Better Auth 1.8; its CI row fails when a pre-release breaks the suite (2026-11-16)

The peer range stays `<1.8.0` until 1.8.0 is released (then a minor release widens it). CI's `latest-1.8` row had
every step `continue-on-error`, so it showed success while its tests failed: 28 failed on 1.8.0-beta.6, 74 on beta.10
(decided 2026-11-15: make it fail, but not as a required check).

- **Two changes in the package, neither visible on 1.7:**
  - **`act`:** 1.8's oauth-provider treats `act` as a reserved access-token claim: it drops it from `accessTokenClaims`
    and takes it from `issueTokens({ act })` instead. The receiver now passes it both ways; 1.7 ignores the parameter.
    Without this, on 1.8 an agent's access token carried no `act` and read as a person's, so an MCP server that allows
    agents less would have allowed it more. 1.8 keeps the actor's `sub_profile`; for a pairwise client it presents
    `act.sub` as a pairwise value unless `sub_profile` is `service`.
  - **`tokenExchangeFrom`** accepts an extension's string `name` (1.8's `oauthTokenExchange()` sets
    `"oauth-token-exchange"`): a label, so nothing is lost by capturing the grant without it.
- **Not ours, fixed in tests and examples:** 1.8's oauth-provider adds 11 nullable columns and refuses to start
  without them; the example Workers get a migration each (generated by comparing `examples/workers/schema.mts` on
  1.7.25 and 1.8.0-beta.10; 1.7 ignores them). 1.8 requires a client assertion's `aud` to be the issuer alone (RFC
  10070) where 1.7 requires the token endpoint, so the two CIMD tests pick it by version. One 1.8-only test still
  expected `invalid_grant` for an `invalid_subject_token`, which is `invalid_request` since draft -06.
- **Read through 1.8.0-beta.0 to beta.10's release notes for what tests wouldn't show:** the three changes hosts
  notice are in `docs/versioning.md` (new columns, the assertion `aud`, `act` for pairwise clients). The rest of 1.8
  touches paths this package doesn't use (social providers, passkeys, device codes, DPoP nonces) or only adds
  warnings (discovery metadata; no warning for our metadata in the run).
- **CI and the watch:** the `latest-1.8` row's steps no longer continue on error, and it isn't in the `protect-main`
  ruleset's required checks, so a pre-release that breaks the suite turns it red on every pull request and on main
  without stopping merges. The upstream watch acknowledges `npm:better-auth@1.8-pre`,
  `npm:@better-auth/oauth-provider@1.8-pre` and `issue:8023:pr:12517` (`oauthTokenExchange({ publicClients:
  "dpop-bound" })`, Better Auth's own exchange: ID-JAG requests stay with `idJagIssuer`, which still requires client
  authentication). 1.8.0 itself still fires `npm:...@1.8`.
- **Evidence:** the suite on 1.7.25 (1246 passed, 198 skipped, before the two new tests) and on 1.8.0-beta.10 (1258
  passed, 186 skipped; it was 74 failed); typecheck on both. `test/receiver/options.test.ts` checks that `act` reaches
  `issueTokens` both ways, and `test/issuer/other-token-exchange.test.ts` the `name` label, both on 1.7. 3 new entries
  in `test/mutations/` (1 receiver, 2 issuer), all caught.

## D-081: the runtime audit ignores one picomatch advisory, which has no fix yet (2026-11-17) (undone by D-082)

GHSA-fc5q-39xc-vjpf (CVE-2026-112366, high) is a ReDoS in picomatch: a glob such as `+(*)` can make it backtrack for
a very long time on a short string. It was published on 2026-10-19 and updated on 2026-11-17 to cover every release up
to 4.0.7, the latest. There is no fixed release, so an override (as in D-021 and D-051) has nothing to point at. The
runtime audit has failed since that update, on main from `cb12e63` and on every pull request.

The audit reaches picomatch through `better-auth-saml-idp` → `better-auth` → `vitest` → `picomatch`. Vitest is one of
Better Auth's optional peers, and the audit counts it the way D-021 describes. This package doesn't ship picomatch, and
the only globs Vitest gives it come from our own test configuration.

- **`pnpm.auditConfig.ignoreGhsas` in `package.json` lists this one advisory.** The audit still fails on any other
  advisory, picomatch's included. With the entry, `pnpm audit --prod --audit-level low` exits 0 and reports it as
  ignored; without it, it exits 1.
- **The npm CLI the release job stages with (`.github/npm-cli`) bundles picomatch 4.0.5** inside its own copy of
  tinyglobby. As with D-054, it can only change with a newer npm, so the advisory goes into that folder's
  `osv-scanner.toml` (until 2027-01-06) and picomatch into Dependabot's ignore list for the folder.
- **Dependabot alerts #42 (`.github/npm-cli`) and #43 (`pnpm-lock.yaml`)** are dismissed as tolerable risk once this
  is merged (the maintainer's decision, 2026-11-17).
- **When picomatch publishes a fix,** remove the `ignoreGhsas` entry. If Vitest's range doesn't bring the fixed
  version in by itself, add an override as in D-021.

## D-082: better-auth-saml-idp 1.8.0, and the audit workarounds removed (2026-11-22)

The runtime audit (`pnpm audit --prod`) has failed every night since 2026-11-20 on GHSA-7589-6fvf-x4pw (high, published
2026-11-19): a ReDoS in `effect`'s `Schema.TemplateLiteral`, in `effect` 3.22.0 and earlier, fixed in 3.22.1. The path
was `better-auth-saml-idp` 1.2.0 → `better-auth` → `prisma` 7.10.1 → `@prisma/config` → `effect` 3.20.0. `@prisma/config`
pins `effect` at exactly 3.20.0, and no newer Prisma 7 release exists, so Dependabot's security update failed
("update_not_possible"). This package ships none of it.

The cause was the same as in D-021 and D-081: `better-auth-saml-idp` was an optional peer and nothing else, so pnpm
recorded it in the root's production dependencies, and `--prod` walked Better Auth's optional peers through it. Being a
peer only also left it at 1.2.0 (2026-10-06) in the lockfile, nine releases behind 1.8.0 (2026-11-07), because
Dependabot never proposes a peer-only package; the SAML end-to-end project's exact pins were not in `dependabot.yml`
either.

- **`better-auth-saml-idp` 1.8.0 is an exact development dependency**, as `better-auth-scim-provisioning` already is.
  `pnpm audit --prod` now reaches only what a host installs with this package (`jose`, `zod`) and finds nothing, with no
  ignore entry. The full audit still lists `effect`, through this repository's own `prisma` development dependency
  (the adapter tests); the OSV scan reports that tier under code scanning without blocking.
- **The optional peer is `>=1.8.0 <2`** (was `>=1.2.0 <2`). The code needs nothing newer than 1.2.0: 1.8.0's
  `dist/exchange.d.ts` has the same `SamlIdpExchange` version 1 and the same nine error codes as
  `src/issuer/saml-exchange.ts`. The floor is a support choice: every release before 1.8.0 is deprecated on npm ("Allows
  Better Auth versions with security advisories; upgrade to 1.8.0 or later, with Better Auth 1.7.16+", read
  2026-11-22), and 1.8.0 is what this package now tests against. 1.8.0's own peers are `better-auth` and
  `@better-auth/core` `>=1.7.16 <1.8.0`, this package's range. Checked with the packed package in an empty project
  holding `better-auth-saml-idp@^1.7.1`: npm moved it to 1.8.0 without an error; pnpm kept 1.7.1 and reported a peer
  issue. With an exact `1.7.1`, npm stops with `ERESOLVE` (`Could not resolve dependency: peerOptional
  better-auth-saml-idp@">=1.8.0 <2"`), so for those hosts this is a breaking change: a minor release in 0.x. The
  startup error, the `saml` option's documentation and `docs/tracks/issuer.md` say 1.8.0 too.
- **The SAML end-to-end project** pins better-auth-saml-idp 1.8.0, `@xmldom/xmldom` 0.9.12 (1.8.0's own range is
  `^0.9.12`) and `jose` 6.2.18, and Better Auth 1.7.27 with the development pins, all as `devDependencies` now, so
  Dependabot puts them in the `dev` group with the root's saml-idp rather than in `runtime` (the shipped `jose` and
  `zod`). Its `@xmldom/xmldom@<0.8.15` override is gone: the one 0.8 copy left is `xml-crypto`'s own, at 0.8.15.
  `dependabot.yml`'s npm entry now covers `/test/interop/saml-idp-e2e` as well as `/`, with the same Better Auth
  exclusion and cooldown. That folder's lockfile is git-ignored, so Dependabot updates its `package.json` pins only.
- **D-081 undone:** GHSA-fc5q-39xc-vjpf (picomatch) was withdrawn on 2026-11-18. The `ignoreGhsas` entry, the
  `.github/npm-cli/osv-scanner.toml` entry, picomatch in that folder's Dependabot ignore list and the pointer comment in
  `dependencies.yml` are removed.
- **The D-021, D-051 and D-072 overrides removed**, all seven. A fresh resolve with none of them (no lockfile) already
  picks fixed versions of every package they forced: `deepmerge-ts` 8.0.2, `mysql2` 3.24.4 and 3.24.6, `sharp` 0.35.5,
  `fast-uri` 3.1.9, `undici` 7.30.1, `zod` 4.6.6 and 4.6.7, `fast-xml-parser` 5.12.1; `pnpm audit` on it lists only the
  `effect` advisory above. Removing them changes no resolved version in the lockfile.
- **Development pin 1.7.27** (D-048's rule; was 1.7.25), every `better-auth` and `@better-auth/*` package, and
  `better-call` 1.4.5 → 1.4.6, the exact version 1.7.27 depends on. `@better-auth/utils` stays 0.5.1. 1.7.27's
  notes that touch this package: unpinned signatures now prefer a key of the primary `jwks.keyPairConfig.alg`
  (#12655), which is the algorithm `idJagIssuer` checks at startup when `signingAlgorithm` isn't set
  (`src/issuer/plugin.ts`); the issuer still
  checks the algorithm of every ID-JAG it signs (`assertIssuableAlgorithm`, `src/issuer/exchange.ts`);
  `originBoundFields` now defaults to `["post_logout_redirect_uris"]` for CIMD clients (#12822), which this package
  doesn't set; `jwks_uri` and CIMD fetches work on Cloudflare Workers (#12817). The floor stays 1.7.16: no Better Auth
  advisory is newer than 2026-11-03.
- **Evidence:** `pnpm audit --prod --audit-level low` "No known vulnerabilities found"; typecheck, lint, `docs:check`,
  `pack:check`, the example Workers' and their tests' typecheck, and the three example Workers' `wrangler deploy
  --dry-run`; the suite 1260 passed, 208 skipped (Node and workerd; the database adapter rows run in CI); every
  `better-auth` and `@better-auth/*` package once in the lockfile, at 1.7.27; the SAML end-to-end project on 1.7.27
  with better-auth-saml-idp 1.8.0, 19 passed.

## D-083: development pin 1.7.28, and the receiver tests' auth instances share one connection lock (2026-11-24)

D-048's rule: development pins follow the newest 1.7.x once it is a day old.

- **Change:** every `better-auth` and `@better-auth/*` development pin 1.7.27 → 1.7.28 (published 2026-11-24), and the
  SAML end-to-end project with them. `better-call` stays 1.4.6 and `@better-auth/utils` 0.5.1, the versions 1.7.28
  depends on. The peer range and CI's floor rows stay on 1.7.16: no Better Auth advisory is newer than 2026-11-03
  (checked 2026-11-24).
- **Why the tests needed a change:** on 1.7.28, two tests in `test/receiver/concurrency.test.ts` failed, the six
  parallel JIT grants for one subject held at the account insert, and the same with SAML `sub_id`. 1.7.28 deletes a
  user inside a transaction (#12858; `deleteUser` in Better Auth's internal adapter), and those tests run two auth
  instances on one node:sqlite `DatabaseSync`. Given the bare `DatabaseSync`, each instance builds its own Kysely, with
  its own connection lock, over the one connection, so one instance's `begin` ran inside the other's transaction
  ("cannot start a transaction within a transaction"). The receiver's cleanup of the losing first use then failed and
  was logged (`src/receiver/resolve.ts`), and the user it should have removed stayed, never linked to the subject, as
  that path is meant to fail. Single-instance tests, and every test in workerd on D1, passed on 1.7.28 unchanged.
- **The fix, in the tests only:** the receiver tests' `database()` (`test/support/receiver-host.ts`) returns, on
  Node, one Kysely over a fresh in-memory database (`{ db, type: "sqlite", transaction: true }`, Better Auth's own
  option for a Kysely instance) instead of the bare `DatabaseSync`. Instances given the same one share its lock, as
  servers sharing a pool queue for its connections; a single instance runs as before, since Better Auth built the same
  Kysely from the `DatabaseSync` itself. The replay test in `test/receiver/hosts.test.ts` shares one database between
  two instances the same way and gets the shared lock too. The other helpers (`issuer-host.ts`, `hosts.ts`,
  `interop-hosts.ts`, `core-host.ts`) keep the bare `DatabaseSync`; the issuer registry tests that share one between
  instances pass on 1.7.28. A file database per instance was not used: node:sqlite waits for a file lock
  synchronously, and the lock's holder is in the same thread.
- **New development dependencies:** `@better-auth/kysely-adapter` (the `NodeSqliteDialect` Better Auth uses for
  node:sqlite), pinned with the other `@better-auth/*` packages and added to `scripts/use-better-auth.sh`, so CI's
  matrix moves it too; it has the same dialect from 1.7.16. `kysely` 0.29.9, in the range Better Auth takes
  (`^0.28.17 || ^0.29.0`), kept current by Dependabot's dev group.
- **1.7.28's other changes in what this package builds on:** oauth-provider adds a realm to its Basic challenge
  (#12789) and answers invalid client IDs without a 500 (#12854); overlapping JWKS refreshes keep the newer result
  (#12850); sso counts providers when enforcing its registration cap (#12929). The suite passes on 1.7.28 with no other
  change.
- **Evidence:** `pnpm audit --prod --audit-level low` "No known vulnerabilities found"; typecheck, lint, `docs:check`
  (139 links), `pack:check`, the example Workers' and their tests' typecheck, and the three example Workers'
  `wrangler deploy --dry-run`; the suite 1260 passed, 208 skipped (Node and workerd; the database adapter rows run in
  CI); on 1.7.28 without the `database()` change, `concurrency.test.ts` failed 2 of 14 on each of two runs, and with
  it, `concurrency.test.ts` and `hosts.test.ts` passed 20 of 20 on each of five runs; every `better-auth` and
  `@better-auth/*` package once in the lockfile, at 1.7.28, and `kysely` once, at 0.29.9; the SAML end-to-end project
  on 1.7.28 with better-auth-saml-idp 1.8.0, 19 passed.

## D-084: development pin 1.7.29 (2026-11-29)

D-048's rule: development pins follow the newest 1.7.x once it is a day old.

- **Change:** every `better-auth` and `@better-auth/*` development pin 1.7.28 → 1.7.29 (published 2026-11-28), and the
  SAML end-to-end project with them. `better-call` stays 1.4.6 and `@better-auth/utils` 0.5.1, the versions 1.7.29
  depends on. The peer range and CI's floor rows stay on 1.7.16: no Better Auth advisory is newer than 2026-11-03
  (checked 2026-11-29). No test or source change was needed.
- **1.7.29's "action required" notes:** `createVerificationValue` and `updateVerificationByIdentifier` in Better
  Auth's internal adapter can now return `null` (#12958, #12975). This package calls neither.
- **1.7.29's other changes in what this package builds on:** database errors with a non-unique driver code are no
  longer taken for unique violations (#12957); the jti table's single use doesn't depend on that, since
  `recordJti` (`src/core/replay.ts`) treats a failed insert as a replay only when the row is then found.
  oauth-provider's authorization endpoint redirects with `server_error` when a `verification.create.before` hook
  blocks storing the code (#12958), and its resource admin endpoints no longer answer 500 with Drizzle when a link
  already exists (#12951); after-commit hooks work with more than one copy of `@better-auth/core` (#12953).
- **Evidence:** `pnpm audit --prod --audit-level low` "No known vulnerabilities found"; typecheck, lint, `docs:check`
  (139 links), `pack:check`, the example Workers' and their tests' typecheck, and the three example Workers'
  `wrangler deploy --dry-run`; the suite 1260 passed, 208 skipped (Node and workerd; the database adapter rows run in
  CI); every `better-auth` and `@better-auth/*` package once in the lockfile, at 1.7.29; the SAML end-to-end project
  on 1.7.29 with better-auth-saml-idp 1.8.0, 19 passed.

## D-085: ready for Better Auth 1.8.0-beta.12: the issuer accepts either form of its issuer in its ID tokens, and the examples' new column (2026-11-29)

D-080 made the suite pass on 1.8.0-beta.10. On 1.8.0-beta.11 and beta.12, CI's 1.8 row (not required) failed 63
tests; on beta.12 all pass after this change, and nothing changes on 1.7.

- **The issuer's own ID tokens, `src/issuer/exchange.ts` and `src/issuer/subject/id-token.ts`:** 1.7's
  oauth-provider signs ID tokens with `iss` = `jwt.issuer ?? baseURL` as configured; from 1.8.0-beta.11 with the
  issuer it publishes, `getIssuer`'s (better-auth/better-auth#12714). The subject-token check compared `iss` with the
  raw value only, so on 1.8 a host whose `jwt.issuer` isn't in normal form (a trailing slash) would have had every ID
  token refused (`invalid_request`, reason `invalid_subject_token`). It now accepts either value: both are this host's
  issuer identifier, the signature must still be by one of its own keys, and an ID token signed before an upgrade
  keeps working, as Better Auth's own notes for #12714 advise. When the two are the same, nothing changes.
  `verifyOwnIdToken`, which `better-auth-id-jag/issuer` exports, takes the published value as an optional
  `publishedIssuer`; without it, only `issuer` is accepted, as before. The test of D-012's case expects the ID token's
  `iss` by version (`test/issuer/exchange.test.ts`), and a unit test covers both values and refuses others
  (`test/issuer/id-token.test.ts`).
- **The examples' column:** 1.8.0-beta.11's oauth-provider adds `oauthResource.accessTokenFormat`
  (better-auth/better-auth#12656) and refuses to start without it. Each example Worker gets a migration of its own
  for it (enterprise-idp 0004, mcp-server 0003, tester 0007), generated with `examples/workers/schema.mts` on
  1.8.0-beta.12 with the earlier migrations applied, rather than an edit of the D-080 migration, which deployed
  databases have already applied. 1.7 ignores the column. The four workerd tests that apply the migrations load it.
- **The example MCP server's test tokens, `test/examples/mcp-server-worker.test.ts`:** from 1.8.0-beta.11 oauth-provider
  accepts a JWT access token only with `typ: at+jwt` (better-auth/better-auth#12667), as its token endpoint signs
  them. The test signed its tokens through the jwt plugin's `signJWT` endpoint, which sets no `typ`; it now calls the
  plugin's `signJWT` function with that header, on every version. The example itself needed no change.
- **Read for changes the tests wouldn't show (beta.11 and beta.12 notes):** `requireMcpAuth` now expects the discovery
  issuer by default (#12714); the example MCP server passes `issuer` itself. An empty stored `allowedScopes` now allows
  every scope, and `allowedScopes: []` in the config fails at startup (#12743); the receiver reads only a configured
  resource's list, so this doesn't change what it grants. CIBA's `allowPublicClients` is removed (#12712); the
  receiver's own option of that name is unrelated. Nothing else in them touches this package.
- **Evidence:** on 1.8.0-beta.12, typecheck and the suite, 1274 passed and 196 skipped (Node and workerd); on 1.7.29,
  typecheck, lint, `docs:check` (139 links), `pack:check`, the example Workers' and their tests' typecheck, and the
  suite, 1262 passed and 208 skipped.

## D-086: the fresh-eyes review before 0.9.0: the issuer refuses either form of its issuer as an audience, and stale release text (2026-11-29)

A fresh-eyes review of `v0.8.0..830e03f` (one reviewer that hadn't seen the work, read-only, in its own copy) found no
blocker. It ran the suite on 1.7.16, 1.7.29 and 1.8.0-beta.12, installed the packed package into hosts on npm and
pnpm with and without better-auth-saml-idp, and checked the release text against the code. What it found, each
checked again before the change:

- **The issuer's own issuer as an audience, `src/issuer/exchange.ts`:** the token exchange refused an `audience`
  equal to the published issuer (`getIssuer`) only. `normalizeAudience` keeps a trailing slash, so with a
  `jwt.issuer` that isn't in normal form, an audience equal to that raw form went on to the host's policy, and with a
  policy that allows it, an ID-JAG addressed to the issuer itself was issued (reproduced). Both forms are now refused
  (`invalid_audience`), as D-085 accepts both in ID tokens; the raw form is computed before the check instead of at
  step 3. Low risk before: the host's own receiver compares `aud` with the published form. A test in
  `test/issuer/refusals.test.ts` covers both forms with loopback http audiences allowed, since the test host's
  issuer is http on localhost and would otherwise be refused as not https before this check, and a control audience
  on the same host is issued.
- **Release text:** `docs/versioning.md` said the weekly watch fails on a 1.8 pre-release, which it hasn't done since
  D-080; its 1.8 section now lists the issuer identifier in tokens as a fourth change for hosts, with
  `verifyOwnIdToken`'s `publishedIssuer`. The header comment of `.github/workflows/ci.yml` still called the 1.8 row
  non-blocking. CHANGELOG lines re-wrapped; a comment in `src/issuer/exchange.ts` said getIssuer may normalise
  "https", which it doesn't (it drops a trailing slash, a query and a fragment, and `URL` normalises the host's case
  and a default port).
- **Smaller ones:** D-080's entry named a person and a decision label (now "decided 2026-11-15"); two comments
  referred to a plan section a reader can't follow (`ci.yml`, `src/issuer/exchange.ts`); the example MCP server's
  route comment didn't name `/setup`'s rotate; `pnpm-workspace.yaml` said the SAML end-to-end project has its own
  lockfile, which isn't tracked.
- **Not changed:** other plan-section references in files this change doesn't touch; bold-label bullets in the
  docs and DECISIONS.md, the files' own style.

## D-087: the issuer's mutation list follows D-085 and D-086 (2026-11-30)

The weekly mutation run on 2026-11-30 failed in its issuer job
([run 46353172811](https://github.com/mmcintosh/better-auth-id-jag/actions/runs/46353172811)): 257 caught, 10
expected survivors, and 5 entries in `test/mutations/issuer.json` that no longer matched the code, because D-085 and
D-086 changed the lines they break. The mutation run isn't part of PR CI, so both changes and the 0.9.0 release went
out without it noticing. The checks themselves were in place and tested; only their mutations had stopped running.
Tests only, no change to the package.

- **The five entries brought up to date:** "S6 iss not checked", "Req own issuer as audience", "D-012: ID tokens
  checked against the normalised issuer", "D-B22 age cap checked after the issuer" and "P3-S3 path (a)" now match the
  current lines in `src/issuer/subject/id-token.ts` and `src/issuer/exchange.ts`. All are caught.
- **Five new entries, four for the halves of the two new checks and one for passing the published issuer:** an ID
  token with the published issuer refused, and one with the issuer as configured refused (D-085); an audience equal
  to the published issuer allowed, and one equal to the issuer as configured allowed (D-086). All four are caught.
  The fifth, the exchange not passing the published issuer to the ID-token check, survives on 1.7, which the run
  uses, because there the host's ID tokens carry the issuer as configured. On 1.8.0-beta.12 the D-012 exchange test
  catches it (checked). It is listed as an expected survivor with that reason.
- **Evidence:** `python3 scripts/mutate.py test/mutations/issuer.json` on Better Auth 1.7.29: 277 mutations, 266
  caught, 11 expected survivors, 0 problems, exit 0.

## D-088: development-only advisories: take the fix where one exists (`cross-spawn`, `effect`), ignore npm's bundled `glob` (2026-12-01)

GitHub published two advisories on 2026-12-01 that reach this repository but not the published package, and the
`effect` advisory from D-082 was still open. The maintainer set one rule for development-only advisories, the same
in this repository, better-auth-saml-idp and better-auth-scim-provisioning (2026-12-01): when a fix is inside the
ranges already allowed, a lockfile update; when an exact pin blocks it, a narrow override with its reason, removed
once upstream ships the fix; when no fix exists, dismissed as tolerable risk with an expiring ignore entry. An
advisory with a fix doesn't stay open. This replaces D-082's "reported under code scanning without blocking" for
`effect`; the OSV scan still reports the development tier without blocking.

- **`cross-spawn` 7.0.6 → 7.1.2** ([GHSA-ghv9-86vm-4v8m](https://github.com/advisories/GHSA-ghv9-86vm-4v8m),
  critical, Windows only; code scanning #35): command injection through batch files on Windows. The path is this
  repository's `prisma` development dependency (the adapter tests) → `@prisma/dev`, which pins `foreground-child`
  3.3.1 exactly, but `foreground-child` 3.3.1 asks for `cross-spawn` `^7.0.6`, so the fix (7.1.0) is inside its range.
  A lockfile update, no override. `pnpm update cross-spawn` also moved `postcss` and `source-map-js`, so it wasn't
  used: a temporary override resolved 7.1.2 and was removed again, and the lockfile change is `cross-spawn` alone.
- **`effect` 3.20.0 → 3.22.5 by an override** ([GHSA-7589-6fvf-x4pw](https://github.com/advisories/GHSA-7589-6fvf-x4pw),
  high; code scanning #34, open since 2026-11-20): `prisma` 7.10.1 → `@prisma/config`, which pins `effect` at exactly
  3.20.0. `"effect@<3.22.1": "^3.22.1"` under `pnpm.overrides`, as better-auth-saml-idp has had since 2026-11-29.
  Prisma's own 7.11 development builds depend on `effect` 3.22.1. The override touches only versions below the fix,
  so it does nothing once Prisma moves; remove it when a stable Prisma 7 release depends on a fixed `effect` (the
  newest stable release is still 7.10.1).
- **npm's bundled `glob` 13.0.6** ([GHSA-qxr8-q827-836c](https://github.com/advisories/GHSA-qxr8-q827-836c), medium;
  Dependabot #45): ignore patterns skip the brace-expansion limit that ordinary patterns get. The same case as the
  `glob` and `minimatch` entries in D-058: it is inside npm 12.2.1 in `.github/npm-cli`, which only the release job
  uses, on patterns we control. The fix is `glob` 14.0.6, and npm 12.2.3, the newest release, still asks for `^13.0.6`,
  so no fix is reachable. Dismissed as tolerable risk and added to that folder's OSV list with the same expiry as the
  others. `glob` is already in Dependabot's ignore list for the folder.
- **Evidence:** `pnpm audit` at every level finds nothing (before: `cross-spawn` and `effect`, both through `prisma`);
  the lockfile has one `cross-spawn` (7.1.2) and one `effect` (3.22.5); the Prisma CLI starts on `effect` 3.22.5. The
  Prisma adapter tests run in CI's `prisma-postgres` row.

## D-089: the release job's npm 12.2.3, and better-auth-saml-idp 1.8.1 in development (2026-12-01)

Two development-only moves, no change to the package.

- **npm 12.2.3 in `.github/npm-cli`** (was 12.2.1, the release job's CLI, D-026). It bundles `undici` 6.29.1 and
  `ip-address` 10.7.5, which fix the six advisories that folder's OSV list ignored for them (GHSA-rxp7-6hxx-x8q5 for
  `ip-address`; GHSA-4qv8-2p9j-2685, GHSA-xjj6-f33q-929c, GHSA-2m5v-pch6-74hx, GHSA-qrxm-fqhp-jwvm and
  GHSA-9fm3-97px-rjf6 for `undici`, each fixed in 6.29.1), so those six entries go, and so does the dependency review's
  `allow-ghsas` line, which held three of them (D-054). The `glob` and `minimatch` entries stay: npm 12.2.3 still
  bundles `glob` 13.0.6 and `minimatch` 10.2.5. Dependabot's update job for that folder has been failing, so this was
  done by hand: `npm install --package-lock-only` with the new version; the lockfile's `npm` integrity is the
  registry's for 12.2.3. Dependabot's ignore list for the folder is unchanged, since it holds npm's bundled
  dependencies as a kind.
- **Three more advisories in what npm bundles, raised 2026-12-01** (Dependabot #46 to #48), the same in npm 12.2.1
  and 12.2.3: `glob` 13.0.6 ([GHSA-3g3m-2fjr-6pw4](https://github.com/advisories/GHSA-3g3m-2fjr-6pw4), medium; already
  in the OSV list since D-058, raised again because the advisory now names 13.0.7 as a fix), `minimatch` 10.2.5
  ([GHSA-c859-jr93-m5j4](https://github.com/advisories/GHSA-c859-jr93-m5j4), medium, `minimatch.escape()` output;
  fixed in 11.0.8, and npm asks for `^10.2.5`) and `tar` 7.5.22
  ([GHSA-25mm-r35j-6hgm](https://github.com/advisories/GHSA-25mm-r35j-6hgm), high, a synchronous extraction that never
  finishes after a failing entry; fixed in 8.0.0, and npm asks for `^7.5.22`). Only a newer npm can bring any of them,
  and the release job's npm reads only the package tarball the same job has just built (`npm stage publish
  ./out/*.tgz`) and matches only patterns we control: the third case of D-088's rule.
  Dismissed as tolerable risk; the `minimatch` and `tar` advisories are added to the OSV list with the same expiry,
  and `tar` to Dependabot's ignore list for the folder.
- **better-auth-saml-idp 1.8.1** (was 1.8.0) as the development dependency and in the SAML end-to-end project. 1.8.1
  (2026-11-30) notices when a host's `verification.create.before` hook refuses a write, where 1.8.0 took it as done.
  One of those writes is the assertion-exchange record this package's SAML paths read: 1.8.1 now logs that it wasn't
  written, instead of leaving an exchange to fail later with nothing logged. Its peer range
  is unchanged (`better-auth` and `@better-auth/core` `>=1.7.16 <1.8.0`), and so is this package's optional peer
  (`>=1.8.0 <2`): 1.8.0 still works, 1.8.1 is what it is now tested against. The README and `docs/interop.md` name
  1.8.1 as the tested release.
- **Evidence:** the SAML end-to-end project on better-auth-saml-idp 1.8.1 and Better Auth 1.7.29: 19 passed, 0 failed.

## D-090: `ws` 8.23.1 by an override, past Miniflare's exact pin (2026-12-01)

[GHSA-37g9-w4hg-h9qr](https://github.com/advisories/GHSA-37g9-w4hg-h9qr) (high, published 2026-12-01): `ws` answers
every ping with a pong without limit, so a peer can exhaust memory; `ws` 8.x below 8.23.0. This repository had `ws`
8.21.0 through Miniflare (`@cloudflare/vitest-plugin` and `wrangler`, development only). Every Miniflare 5 release,
including 5.20261129.0-beta that `wrangler` 4.170.0 uses, pins `ws` at exactly 8.21.0, so no update reaches the fix:
the second case of D-088's rule, a narrow override.

- **`"ws@>=8.0.0 <8.23.0": "^8.23.0"` under `pnpm.overrides`.** It touches only the affected 8.x versions, leaves
  other majors alone, and does nothing once Miniflare moves; remove it when a Miniflare release depends on `ws` 8.23.0
  or later. better-auth-saml-idp and better-auth-scim-provisioning have the same `ws` 8.21.0 through Miniflare and
  take the same override.
- **Evidence:** the lockfile has one `ws` (8.23.1) and nothing else moved; `pnpm audit` finds nothing at any level;
  the workerd test project, which runs on Miniflare, 659 passed, 77 skipped; the three example Workers' `wrangler
  deploy --dry-run` succeed.

## D-091: 23 more advisories in what npm 12.2.3 bundles, `tar` and `glob`, ignored (2026-12-07)

Published 2026-12-02 to 2026-12-07, all in the release job's npm (`.github/npm-cli`, D-026), which bundles `tar`
7.5.22 and `glob` 13.0.6 (`inBundle` in that folder's lockfile). npm 12.2.3 is the latest npm and asks for `tar`
`^7.5.22` and `glob` `^13.0.6`; a bundled dependency comes inside npm's own tarball, so only a newer npm can bring a
fix. The release job's npm reads only the package tarball the same job has just built (`npm stage publish
./out/*.tgz`) and matches only patterns we control: the third case of D-088's rule, as in D-089.

- **Raised by Dependabot (#51 to #59), all `tar`:** GHSA-98v3-7xjr-fg83, GHSA-6wwr-g865-f46r, GHSA-72fp-85cc-g945,
  GHSA-4pf9-5fpx-xmr6, GHSA-3wwj-8j6r-q339, GHSA-jmj2-9c5q-vw73, GHSA-rgjp-p5j7-w36x and GHSA-p96f-8xj2-g85p, fixed in
  `tar` 8.0.0, and GHSA-ph3c-p786-j4rp, fixed in 7.5.24 (npm 12.2.3 bundles 7.5.22). Dismissed as tolerable risk.
- **Known to OSV, not raised by Dependabot when this was written:** 13 for `tar` (GHSA-343g-5v7x-x325,
  GHSA-5qxq-cgm8-6j7r, GHSA-7c32-79xj-j3jp, GHSA-9239-v992-p74f, GHSA-9hmx-4f52-v64x, GHSA-ffhw-4r4q-5cwv,
  GHSA-gvrf-jx37-rjv5, GHSA-hqgx-p3r3-2cfg, GHSA-mhqm-9wj8-w7r4, GHSA-mpg7-vg3p-wc3m, GHSA-qv2w-fc3h-pm27,
  GHSA-wpwg-r92p-fjjh, GHSA-xm6h-2993-3ch9; fixed in 8.0.0, one in 8.0.2) and 1 for `glob` (GHSA-c6wh-w8c3-cv3g,
  fixed in 14.0.6). If Dependabot raises them, they are dismissed the same way.
- **All 23 go on that folder's OSV list** with the same expiry as the rest (2027-01-06). Dependabot's ignore list for
  the folder already holds `tar` and `glob`: its security-update jobs for `tar` end with "All updates for tar were
  ignored".
- **Evidence:** OSV-Scanner 2.7.1 on `.github/npm-cli/package-lock.json` with that folder's list: "No issues found".

## D-092: development pin 1.7.30 (2026-12-15)

D-048's rule: development pins follow the newest 1.7.x once it is a day old.

- **Change:** every `better-auth` and `@better-auth/*` development pin 1.7.29 → 1.7.30 (published 2026-12-07), and the
  SAML end-to-end project with them, where the `@better-auth/utils` override moves 0.5.1 → 0.5.2, the version 1.7.30
  depends on. `better-call` stays 1.4.6. The peer range and CI's floor rows stay on 1.7.16: no Better Auth advisory is
  newer than 2026-11-03 (checked 2026-12-15). No test or source change was needed.
- **`fast-xml-parser` 5.12.0 → 5.12.1** comes with `@better-auth/sso` 1.7.30, and fixes GHSA-7cfw-w2rf-f3jc (denial of
  service in its attribute scanner), which the daily OSV scan reports for the development tree.
- **1.7.30's changes in what this package builds on:** the jwt plugin gives an EdDSA or ECDSA key stored without an
  algorithm the key's own one, not the configured one (better-auth/better-auth#13094); `keyAlgorithm`
  (`src/issuer/subject/id-token.ts`) already did the same for the ID tokens the issuer checks. The JWKS endpoint no
  longer adds the configured `crv` to RSA keys (better-auth/better-auth#13095). oauth-provider checks the DPoP proof of
  a rotated refresh token before it revokes the others (better-auth/better-auth#13091).
- **Evidence:** `pnpm audit` and `pnpm audit --prod --audit-level low` "No known vulnerabilities found"; typecheck,
  lint, `docs:check` (139 links), `pack:check`, the example Workers' and their tests' typecheck, and the three example
  Workers' `wrangler deploy --dry-run`; the suite 1264 passed, 208 skipped (Node and workerd; the database adapter
  rows run in CI); every `better-auth` and `@better-auth/*` package once in the lockfile, at 1.7.30; the SAML
  end-to-end project on 1.7.30 with better-auth-saml-idp 1.8.1, 19 passed.

## D-093: ready for Better Auth 1.8.0-beta.13: the examples' new column, and a client's own ID token algorithm (2026-12-15)

CI's 1.8 row (not required) failed from 1.8.0-beta.13 on; it passes after this change. Nothing changes on 1.7, and
the package's source didn't need a change.

- **The examples' column:** 1.8.0-beta.13's oauth-provider adds `oauthClient.idTokenSignedResponseAlg`
  (better-auth/better-auth#13128) and refuses to start without it. As in D-085, each example Worker gets a migration of
  its own (enterprise-idp 0005, mcp-server 0004, tester 0008), generated with `examples/workers/schema.mts` on
  1.8.0-beta.13 with the earlier migrations applied; run again with the new one, it prints nothing more to add. 1.7
  ignores the column. The four workerd tests that apply the migrations load it.
- **What the column is for:** a client can choose, with `id_token_signed_response_alg`, which of the jwt plugin's
  configured algorithms signs its ID tokens. The issuer takes those ID tokens as subject tokens, and already finds the
  key by `kid` among all the host's keys and its algorithm from that key (`verifyOwnIdToken`,
  `src/issuer/subject/id-token.ts`). A test covers it on 1.8: an ES256 ID token on an EdDSA issuer is accepted, and the
  ID-JAG keeps the issuer's own algorithm (`test/issuer/signing-algorithm.test.ts`).
- **beta.13's other breaking change** is the passkey plugin's, which this package doesn't use.
- **Evidence:** on 1.8.0-beta.13, typecheck and the suite, 1278 passed and 196 skipped (Node and workerd); on 1.7.30,
  typecheck, lint, `docs:check` (139 links), `pack:check`, the example Workers' and their tests' typecheck, and the
  suite, 1264 passed and 210 skipped.

## D-094: `mysql2` 3.26.6 in development, and the MySQL adapter tests allow the server's public key (2026-12-15)

`mysql2` is a development dependency here: only the adapter tests (`test/adapters`) connect with it.

- **3.24.6 → 3.26.6.** `mysql2`'s own security advisories published from 2026-11-30 to 2026-12-10 affect 3.24.6, among
  them GHSA-jxvc-9hcf-fw42 (critical, SQL injection on non-UTF-8 connection charsets, fixed in 3.26.0); the last is
  fixed in 3.26.5. The tests connect only to the CI job's own MySQL.
- **`allowPublicKeyRetrieval: true` in the MySQL tests' connections.** From 3.26.0 `mysql2` doesn't ask a server
  without TLS for its RSA public key unless told to (GHSA-cc6q-ch5m-cffx), and MySQL 8.4 signs in with
  `caching_sha2_password`, which needs that key or TLS. All 7 tests of both MySQL rows failed without the option. The
  server is a throwaway container on the same machine, the case the option is for. The version and the option come
  together, because 3.24.6 doesn't know the option.
- **Hosts that use MySQL** choose their own `mysql2`. One that moves to 3.26 and connects without TLS gets the same
  `PUBLIC_KEY_RETRIEVAL_NOT_ALLOWED` error, and should use TLS or `serverPublicKey` instead of this option.
- **Left as it is:** `prisma` 7.10.1 pins its own `mysql2` at exactly 3.24.4. Nothing here uses Prisma with MySQL.
- **Evidence:** on MySQL 8.4 (CI's image), the `mysql` and `drizzle-mysql` rows: 7 of 7 each on 3.24.6, 0 of 7 on
  3.26.6 without the option, 7 of 7 with it. Typecheck, lint, `docs:check` and `pnpm audit`. In the lockfile only
  `mysql2` moves, and `sql-escaper` 1.10.5, which it depends on, is added.

## D-095: the `ws` override is gone, Miniflare now depends on the fixed version (2026-12-16)

D-090's override was there because every Miniflare 5 release pinned `ws` at exactly 8.21.0, which
[GHSA-37g9-w4hg-h9qr](https://github.com/advisories/GHSA-37g9-w4hg-h9qr) affects. Miniflare 5.20261208.1, which
`wrangler` 4.173.1 and `@cloudflare/vitest-plugin` 1.11.3 use, pins `ws` 8.23.1 itself, so the condition D-090 set for
removing it is met.

- **Evidence:** the lockfile loses only the override's own line and still has one `ws` (8.23.1); `pnpm audit` finds
  nothing at any level. Typecheck, lint, `docs:check`, the suite (1264 passed, 210 skipped, the workerd project on
  Miniflare included), and the three example Workers' `wrangler deploy --dry-run` pass.

## D-096: development pin 1.7.31, and `vite` 8.4.4 in the lockfile (2026-12-20)

D-048's rule again: development pins follow the newest 1.7.x once it is a day old. The `vite` advisory is fixed in the
same change.

- **Better Auth:** every `better-auth` and `@better-auth/*` development pin 1.7.30 → 1.7.31 (published 2026-12-18), and
  the SAML end-to-end project with them, where the `@better-auth/utils` override moves 0.5.2 → 0.5.3, the version 1.7.31
  depends on. `better-call` stays 1.4.6. The peer range and CI's floor rows stay on 1.7.16: no Better Auth advisory is
  newer than 2026-11-03 (checked 2026-12-20). No test or source change was needed.
- **1.7.31's changes in what this package builds on:** an RSA key stored without an algorithm now counts as RS256 when
  the jwt plugin is configured for another key type (better-auth/better-auth#13492); `keyAlgorithm`
  (`src/issuer/subject/id-token.ts`) already did the same for the ID tokens the issuer checks. New RS256 keys are 3072
  bits unless `modulusLength` is set, and existing keys stay as they are (better-auth/better-auth#13145).
- **`vite` 8.3.4 → 8.4.4** (published 2026-12-15) for
  [GHSA-p4f5-76q4-ffq7](https://github.com/advisories/GHSA-p4f5-76q4-ffq7) (critical, code execution through a
  development server exposed to the network, fixed in 8.3.7). `vite` comes only through `vitest`, nothing here exposes
  its server, and this package ships none of it. Dependabot's update failed ("security_update_not_possible"), and
  `pnpm update` and a temporary override both left 8.3.4 in place, so the lockfile was edited as in D-047, without an
  override: `pnpm install --frozen-lockfile` accepts it, `pnpm dedupe --check` has nothing to change, and 8.4.4's
  integrity matches the registry. `rolldown` moves 1.2.19 → 1.5.1 with it.
- **`sql-escaper` 1.5.2 → 1.10.5** for the `mysql2` that `prisma` pins: `pnpm dedupe` now gives it the version this
  repository's own `mysql2` uses. Nothing here uses Prisma with MySQL.
- **Evidence:** `pnpm audit` and `pnpm audit --prod --audit-level low` "No known vulnerabilities found"; typecheck,
  lint, `docs:check` (139 links), `pack:check`, the example Workers' and their tests' typecheck, and the three example
  Workers' `wrangler deploy --dry-run`; the suite 1264 passed, 210 skipped (Node and workerd; the database adapter
  rows run in CI); every `better-auth` and `@better-auth/*` package at 1.7.31 only (`@better-auth/utils` at 0.5.3); the
  SAML end-to-end project on 1.7.31 with better-auth-saml-idp 1.8.1, 19 passed.

## D-097: two more advisories in what npm 12.2.3 bundles, `promzard` and `postcss-selector-parser`, ignored (2026-12-22)

Both are in the release job's npm (`.github/npm-cli`, D-026), bundled inside npm's own tarball (`inBundle` in that
folder's lockfile), so only a newer npm can bring a fix, and 12.2.3 is the latest. The release job runs only two npm
commands with it, `--version` and `npm stage publish ./out/*.tgz`: the third case of D-088's rule, as in D-091.

- **`promzard` 4.0.0** ([GHSA-fc4x-77cm-c82f](https://github.com/advisories/GHSA-fc4x-77cm-c82f), high): whoever
  controls the property names of the context it is given can run code. There is no fixed version. npm has it through
  `init-package-json`, for `npm init`.
- **`postcss-selector-parser` 7.1.6** ([GHSA-67xj-gfww-g738](https://github.com/advisories/GHSA-67xj-gfww-g738),
  medium): a crafted selector keeps the CPU busy; fixed in 7.1.8. npm has it through `@npmcli/query`, for dependency
  selectors such as those of `npm query`.
- **Dependabot's alerts #76 and #78** are dismissed as tolerable risk. Both advisories go on that folder's OSV list with
  the same expiry as the rest (2027-01-06), and both packages on Dependabot's ignore list for the folder: its
  security update for `postcss-selector-parser` failed with "security_update_not_possible".
- **Evidence:** OSV-Scanner 2.8.0 on `.github/npm-cli/package-lock.json` with that folder's list: these two before,
  "No issues found" after.

## D-098: the public tester hides a run's secrets, and doesn't redeem an ID-JAG that repeats one (2026-12-23)

"Run the whole flow" (D-075) quotes what the IdP answers and saves it with the report. An IdP can repeat what it was
sent, so the IdP client's secret or a token from the run could end up there unencrypted, and an ID-JAG's `jti`, `sub`,
scopes and actor also go into the receiver's own records.

- **Hidden in the report:** the whole quoted value, before it is cut short. Whether a rule passes or fails still comes
  from the real answer; only the message changes.
- **Not redeemed:** an ID-JAG that repeats one in its header or claims. The receiver is the package's own and its
  records keep what an ID-JAG says, so changing them for the tester would mean the tester no longer tests the real
  receiver. The run ends as `holds_secret`, the rule `exchange.no_secret` names the secret and the claim without the
  value, and a pending registration stays pending.
- **What counts:** 16 characters in a row of a secret, or all of one of 8 to 15, in any letter case, as it is or
  URL-encoded; the client's secret in base64 too, as HTTP Basic sends it. A shorter secret can't be told from ordinary
  text.
- **What doesn't:** a JWT's header, which every token signed with that key shares; what the tester itself asked for,
  such as the client id; and a user's id that a token is made from, while at least 16 characters of that token are
  unknown. Without these, ordinary ID-JAGs were held back.
- **Accepted limits:** half of a two-part opaque token used as the user's id is taken for an id. `acr` and `amr` aren't
  searched, because standard values such as `password` can equal a weak secret and the tester neither shows nor saves
  them. An IdP whose opaque tokens all begin with the same long text can have a good ID-JAG held back. An ID token
  returned as the ID-JAG is still redeemed: that mistake gets the usual rules, which say what is wrong, and the token
  itself isn't saved.
- **Evidence:** `test/examples/tester-secrets.test.ts` and `test/examples/tester-flow.test.ts`, which looks for the
  secrets in every table and on the page; the "secrets: ..." entries of `test/mutations/tester.json`, all caught; the
  suite 1305 passed, 215 skipped (Node and workerd).

## D-099: development pin 1.7.32 (2026-12-27)

D-048's rule again: development pins follow the newest 1.7.x once it is a day old.

- **Change:** every `better-auth` and `@better-auth/*` development pin 1.7.31 → 1.7.32 (published 2026-12-23), and the
  SAML end-to-end project with them. `@better-auth/utils` stays 0.5.3 and `better-call` 1.4.6, and nothing else in the
  lockfile changes version. The peer range and CI's floor rows stay on 1.7.16: no Better Auth advisory is newer than
  2026-11-03 (checked 2026-12-27). No test or source change was needed.
- **1.7.32's changes in what this package builds on**, from the published code of both versions:
  - `adapter.delete` with an empty `where` now leaves every row alone (better-auth/better-auth#13497). Every call in
    `src/` names a row by its `id`.
  - Better Auth warns when a plugin replaces another plugin's endpoint under the same key with a different route
    (better-auth/better-auth#13555). The warning appears nowhere in the suite's output.
  - `databaseHooks` get `null` as their context outside a request, instead of `undefined`
    (better-auth/better-auth#13589). The example tester's hooks don't use the context.
  - oauth-provider's only code change is the new `signedQueryExpiresIn` option, for the signed sign-in and consent
    query; the token endpoint is the same. `@better-auth/mcp`, `@better-auth/cimd` and `@better-auth/scim` change only
    their version.
- **Left as it is:** `prisma` 7.10.1 pins `mysql2` 3.24.4
  ([GHSA-f763-mv98-7rv9](https://github.com/advisories/GHSA-f763-mv98-7rv9), high). `prisma` 8.0.1 has a fixed one, but
  Better Auth 1.7.32's peer range ends at Prisma 7. Nothing here uses Prisma with MySQL.
- **Evidence:** the suite 1305 passed, 215 skipped (Node and workerd; the database adapter rows run in CI); typecheck,
  lint, `docs:check` (139 links), `pack:check`, the example Workers' and their tests' typecheck, and the three example
  Workers' `wrangler deploy --dry-run`; `pnpm audit --prod --audit-level low` "No known vulnerabilities found", and the
  full audit lists only that `mysql2`; the SAML end-to-end project on 1.7.32 with better-auth-saml-idp 1.8.1, 19 passed.

## D-100: `allowEmptyScope: "when-absent"`, a token with no scope only when nobody named one (2026-12-27)

D-067 keeps an ID-JAG with no `scope` refused, because it grants none. That stays the default. An operator could already
get a token with no scope with `allowEmptyScope: true`, but `true` also does so when the ID-JAG or the request names
scopes and none can be granted, so a client that asked for the wrong scope isn't told.

- **`"when-absent"`** issues the token with no scope only when neither the ID-JAG nor the request names a scope (absent,
  empty or blank). Named scopes that can't be granted are still `invalid_scope` (`no_scope`), and so are `openid` and
  `offline_access` alone: they are never granted here, but they were named.
- **A request that names a scope the ID-JAG doesn't carry is refused too.** RFC 6749 section 3.3 would allow ignoring it, but
  the client would get a token without what it asked for.
- **This isn't D-067's `scopesWhenAbsent`,** which granted the client's registered scopes. This grants none, so the IdP's
  narrowest answer stays the narrowest. The token does authenticate the user: an MCP server that checks only the token
  and not its scopes would let it in, which is why it is opt-in and the README says so.
- **Why now:** Claude Code asks Okta for no scope (docs/interop.md), and the Resource Authorization Server tests proposed
  for MCP's conformance suite (modelcontextprotocol/conformance#490, commit cd79c4b, a draft) redeem ID-JAGs with no
  `scope` and expect a token. Of their 35 checks the receiver passes 24 by default, 32 with `true` and 34 with
  `"when-absent"`. The one left wants `invalid_target` for a `resource` claim we don't govern; draft -06 section 4.4.1
  says that MUST be `invalid_grant`.
- **Not for a resource with `allowedScopes`.** oauth-provider refuses a token without a scope for it, after our single-use
  and subject steps: the ID-JAG was spent, JIT may have created the user, and the answer told a known user from an
  unknown one. `true` had this fault already. The receiver now looks for the list first and refuses with `no_scope`.
  It goes by the resource's row, as oauth-provider does, because a changed option doesn't update a row that exists
  (`resourceSeedMode` is `insertOnly` by default); the options count only while there is no row. The row is read only
  when there is no scope to grant.
- **What the early check can't see.** oauth-provider has no call that says whether it would issue a token, so this reads
  the row itself. It can still differ from oauth-provider's view with `cachedResources` (a copy per process), and while
  a failed startup seed in the `merge` or `overwrite` mode is still to be retried. Then the refusal comes late, as
  before, or a token that could have been issued is refused. Neither gives anyone a token they shouldn't have.
- **Evidence:** `test/receiver/hosts.test.ts`, the five `allowedScopes` cases; `test/receiver/grant.test.ts`, the two
  tests named `allowEmptyScope "when-absent"`; the "allowEmptyScope" entries of `test/mutations/receiver.json`, all
  caught; the suite 1321 passed, 215 skipped (Node and workerd).
