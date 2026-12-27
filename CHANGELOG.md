# Changelog

## [Unreleased]

### Added

- **`allowEmptyScope: "when-absent"`** on `idJagGrant()`: an ID-JAG with no `scope`, redeemed without asking for one,
  gets an access token with no scope instead of `invalid_scope`. Some clients never ask their IdP for a scope (Claude
  Code 2.1.319 with Okta, [docs/interop.md](docs/interop.md#claude-code-with-okta--our-receiver)). Scopes that the
  ID-JAG or the request names and that can't be granted are still refused, which `true` doesn't do. The default is
  unchanged: refuse.

### Fixed

- **`allowEmptyScope` with a resource that has `allowedScopes`**: `oauthProvider()` issues no token without a scope
  for such a resource, so the redemption was refused only after the ID-JAG was spent, the user looked up and, with
  `jitProvisioning`, created. It is now refused before any of that, going by the resource's database row. (With
  `cachedResources`, or while a failed startup seed in the `merge` or `overwrite` mode is still to be retried,
  `oauthProvider()` can go by another list than the row, and then it still refuses late.) The client still sees
  `invalid_scope`, and the audit reason is `no_scope` instead of `provider_refused`.

### Example

- **The example Workers' migrations add `oauthClient.idTokenSignedResponseAlg`**, the column Better Auth
  1.8.0-beta.13's oauth-provider adds (better-auth/better-auth#13128), in a migration of its own; 1.7 ignores it.
- **The public tester hides a run's secrets when an IdP repeats them** (`examples/workers/tester`). In "Run the whole
  flow", a report could quote the IdP client's secret or a token that the IdP repeated, for example in an error
  description, and was saved with it. Such a value is now hidden, and an ID-JAG that holds one isn't redeemed (the new
  rule `exchange.no_secret`). docs/test-your-idp.md now also says that reports and the receiver's records can include a
  test user's details, and that an ID-JAG's `sub` is stored.

## [0.9.0] - 2026-11-29

SAML subject tokens need better-auth-saml-idp 1.8.0 or later, and the package is ready for Better Auth 1.8, which the peer range doesn't allow yet: the receiver keeps an agent's act on 1.8, and the issuer accepts its own ID tokens with either form of its issuer.

### Breaking

What to change when you upgrade from 0.8.x:

- **Only with SAML subject tokens (`saml` on `idJagIssuer()`): better-auth-saml-idp 1.8.0 or later.** Earlier
  releases are deprecated on npm. Name 1.8.0 or later in your own `package.json`: with an exact older version there,
  npm stops with `ERESOLVE`, and pnpm keeps the older one and warns about the peer. Without better-auth-saml-idp,
  nothing changes. The details are under Changed.

### Changed

- **better-auth-saml-idp, for SAML subject tokens, is now `>=1.8.0 <2`** (the optional peer; was `>=1.2.0 <2`).
  The interface this package uses hasn't changed since 1.2.0 (`samlIdpExchange` version 1), but 1.8.0 is the release
  it is now tested against: the SAML end-to-end test (`test/interop/saml-idp-e2e`) passes all 19 checks on it, with
  Better Auth 1.7.29. Every earlier better-auth-saml-idp release is deprecated on npm ("Allows Better Auth versions
  with security advisories; upgrade to 1.8.0 or later, with Better Auth 1.7.16+"), and 1.8.0 asks for the same Better
  Auth range as this package (`>=1.7.16 <1.8.0`). A host without better-auth-saml-idp isn't affected. With an older
  one installed, npm moves it to 1.8.0 when the host's own range allows that (`^1.7.1` does), and stops with
  `ERESOLVE` when it doesn't (an exact `1.7.1`) until the host raises it; pnpm keeps the older one and warns about the
  peer.
- **The issuer also refuses its own issuer identifier as configured as an audience** (`invalid_audience`), when that
  isn't in normal form, such as a `jwt.issuer` with a trailing slash. Before, only the published form was refused,
  so a client could get an ID-JAG addressed to the issuer itself in the other form.
- **Ready for Better Auth 1.8, which the peer range doesn't allow yet (`<1.8.0`).** On 1.8.0-beta.12, the suite
  passes. The issuer accepts its own ID tokens with either form of its issuer identifier: from 1.8.0-beta.11
  oauth-provider signs them with the issuer it publishes (better-auth/better-auth#12714), where 1.7 uses `jwt.issuer`
  as configured, so with a `jwt.issuer` that isn't in normal form (a trailing slash) 1.8 would have had every ID token
  refused. `verifyOwnIdToken` takes the published one as `publishedIssuer`. The receiver also passes the ID-JAG's
  `act` to oauth-provider as its own `act` parameter: 1.8 drops `act` from the extra claims, where 1.7 takes it, so
  an agent's access token would have read as a person's.
  `tokenExchangeFrom` accepts an extension's `name`, which 1.8's `oauthTokenExchange()` sets. Nothing changes on 1.7.
  `docs/versioning.md` lists what changes for hosts on 1.8: new oauth-provider columns, a client assertion's `aud`
  as the issuer alone (RFC 10070), the issuer identifier in tokens, and `act` for pairwise clients. CI's 1.8 row now
  fails when a 1.8 pre-release breaks the suite (it isn't required for merging), and the weekly watch no longer
  reports 1.8 pre-releases; it still reports 1.8.0 itself.

### Example

- **The example IdP's sign-in and consent pages have a design**, a lighter one in the same family as the public
  tester's: a card with the demo IdP's own mark (inline, so the pages still load nothing), the logo's charcoal and cyan,
  Allow and Deny side by side, and light and dark from the system. Tested in workerd.
- **The public tester has its own help**: `/help` walks through each step with the deployment's own values, how to
  read a report, and common problems, and an ⓘ next to each step on the tester's pages links to its part. The same
  text is Markdown at `/help.md`, for a builder's AI assistant, and `/llms.txt` points an assistant at it, the full
  guide and the draft. One source (`src/help.ts`) makes all three. Tested in workerd: every info link points at a
  section.
- **The tester has a design, from its logo**: a header band in the logo's charcoal on every page (the logo, Home, Your
  results, Help), the home page's four steps as cards like the logo's bricks, the info link as a small cyan dot like
  its check, each rule's outcome as a coloured pill, and each report opening with its summary (the receiver's
  decision, the rules passed, and the refusal checks when the run sent them). Light and dark follow the system; system
  fonts only, so the pages still load nothing from other sites. Tested in workerd.
- **Every tester page a builder passes through has an ⓘ**, from the signed-out home page (what the tester is,
  signing in, each step) to the page before the IdP's sign-in, "Test again" and "Delete my data now" on the results
  page, and the footer's Help and For AI assistants on every page. Tested in workerd: each of those pages has one,
  and each step's help section has one pointing at it.
- **The example IdP and MCP server can serve from one custom domain** (`PUBLIC_ORIGIN`): their issuer identifier is
  then always that origin's, and a request to another address (the `workers.dev` one) gets a 308 to the same path
  there. Unset, as in local development, nothing changes. Tested in workerd for both.
- **The example MCP server keeps the IdP's users when the IdP's issuer changes** (`IDP_ACCOUNT_PROVIDER_ID`): set to
  the old issuer's account namespace (`id-jag:<old issuer>`), users linked under it are still found. Without it, they
  are unknown under the new issuer, and JIT provisioning refuses their emails, which already have users. Tested in
  workerd.
- **The examples README says when to turn a Worker's `workers.dev` address off** after a move to a custom domain:
  the redirect to the domain can't serve a browser-based tool (a CORS preflight never follows a redirect), nor a token
  for the old address.
- **The example MCP server's `/setup` can link an existing client to its current address** (`"link": "<client id>"`):
  a client registered through the old address is otherwise refused for the new `/mcp` (`invalid_target`). The client
  keeps its id and secret. It uses Better Auth's own `adminLinkClientResource`. Tested in workerd.
- **The example MCP server's `/setup` can give a client a new secret** (`"rotate": "<client id>"`), for a secret that
  was shown somewhere it shouldn't have been. The old secret stops working at once; the client id and its links stay.
  Only the operator who registered the client may. It uses Better Auth's own `rotateClientSecret`. Tested in workerd.
- **The example MCP server checks tokens with `requireMcpAuth`** (`@better-auth/mcp`), as Better Auth intends: since
  1.7.25 it reads the server's keys in process, which a Worker needs (it can't fetch its own address), so the
  example's own check is gone, and the example MCP server needs Better Auth 1.7.25 or later. On 1.8 it also refuses a
  token whose client is gone or disabled. A workerd test covers `/mcp` (`test/examples/mcp-server-worker.test.ts`), on
  1.7.25 and 1.8; it is skipped on earlier versions.
- **The example Workers' migrations add the columns Better Auth 1.8's oauth-provider adds** (for a database made on
  1.7; 1.7 ignores them), including `oauthResource.accessTokenFormat` from 1.8.0-beta.11 in a migration of its own.

### Documentation

- **README, checked against every change since 0.8.0.** Test your IdP points to the tester's own help (`/help`,
  `/help.md`, `/llms.txt`). Install links to what changes for hosts on Better Auth 1.8. Examples says the example MCP
  server checks tokens with `requireMcpAuth` and so needs Better Auth 1.7.25 or later (this package still needs
  1.7.16), and that the example IdP and MCP server can serve from one custom domain. Runtimes and databases says the
  CI row on Better Auth 1.8 fails when a 1.8 release breaks the suite, and isn't required for merging. Checked again
  before the release, with the SAML end-to-end test re-run on Better Auth 1.7.29 (`docs/interop.md`). Conformance
  says which `iss` an ID token may carry, Errors that an audience naming this issuer is `invalid_target`, and the
  examples README that an existing deployment applies the new migrations before it deploys.
- **Okta and xaa.dev re-run after the example MCP server moved to a custom domain** (`docs/interop.md`): Okta's ID
  token and refresh token, and xaa.dev's OIDC and SAML variants, accepted at the new address, each finding the same
  user as before. **Okta 2026.45.1 issued an ID-JAG with any scope asked for**, whatever the connection allowed
  (`admin`, which no Okta setting named; `read` with the connection set to `write`); on 2026-11-06 the same org
  refused `read admin`. Our receiver never sees the connection: it granted only the scopes the client and the
  resource also have, and refused when none was left. `docs/okta.md` follows: Okta's current menu and field names,
  the resource app's scope list, what turning cross-app access off and on removes, and that with Okta 2026.45.1 what
  limits an agent is its client's registered scopes at your server. README and `docs/security.md` state the
  receiver's scope rule in full: the scopes in all of the ID-JAG, the request, the client's and the resource's.

## [0.8.0] - 2026-11-16

A receiver with SCIM needs a database with native transactions, the issuer answers a token exchange without client authentication with invalid_client, and checkExchange checks an IdP's answer to the token exchange.

### Breaking

What to change when you upgrade from 0.7.x:

- **A receiver with `scim` on a trust entry needs a database adapter with native transactions**, or every ID-JAG for
  that entry is refused (`subject_unavailable`, `invalid_grant`) and startup logs an error. A `pg` pool, a `mysql2`
  pool or a SQLite database given straight to Better Auth has them; Drizzle, Prisma and Kysely given as `{ db, type }`
  or `{ dialect, type }` have them only with `transaction: true`; Cloudflare D1 never does. Turn them on, or remove
  `scim` from the trust entry. The details are under Security.
- **A token exchange without client authentication gets `invalid_client`** (HTTP 401) from the issuer, as draft -06
  section 4.3.3 requires; one without a `client_id` got `invalid_request` (HTTP 400), even with a `client_secret`. The
  details are under Fixed.

### Security

- **The receiver refuses the SCIM step on a database without native transactions** (D-073): every ID-JAG whose trust
  entry has `scim` is refused (`subject_unavailable`, with `scim.required: false` too), and startup logs an error
  when `scim.acquireActiveSCIMUserLink` is set. Without a native transaction the lookup can't detect a concurrent
  deprovisioning. `@better-auth/scim` refused to start on such a database (Cloudflare D1, for one) until 1.7.21,
  which starts and answers its own SCIM routes with 501 (better-auth/better-auth#12413); its
  `acquireActiveSCIMUserLink` doesn't check, so the receiver now does.

### Fixed

- **The issuer answers a token exchange without any client authentication with `invalid_client`** (D-078), as draft
  -06 section 4.3.3 says it MUST: HTTP 401 with a Basic challenge, reason `client_authentication_failed`. A request
  that named no client at all (no `client_id`, no credentials) got Better Auth's `invalid_request` ("Missing required
  client_id"), and so did one with a `client_secret` but no `client_id`. A `client_id` without a secret was already
  `invalid_client` (`public_client`).

### Added

- **`checkExchange`: the rules for an IdP's answer to a token exchange** (D-074). It checks the answer to a request
  for an ID-JAG (draft -06 section 4.3.4) as `checkIdJag` checks the ID-JAG: nine `exchange.*` rules (a 200 with
  JSON, `issued_token_type`, `token_type`, `access_token`, `scope`, `expires_in`, `refresh_token`,
  `Cache-Control: no-store`, and each resource in the ID-JAG exactly as the client sent it), each with its level and
  source. It returns the ID-JAG, for `checkIdJag`, and for a refusal the OAuth error, also when the IdP sends it with
  HTTP 200 (which fails `exchange.status`). Pure, and never throws. Its types are `ExchangeCheckInput` and
  `ExchangeReport`.
- **The public tester runs the whole flow** (`examples/workers/tester`, D-075). Given a client at their IdP for the
  tester, a person presses Run: the tester sends them to their IdP to sign in, exchanges the ID token for an ID-JAG
  (draft -06 section 4.3), checks the IdP's answer with `checkExchange`, and redeems the ID-JAG at its receiver as it
  does a pasted one. One report holds the answer's rules and the ID-JAG's. The IdP client's secret is kept, sealed,
  only for the run (deleted when it ends, or at most 15 minutes after it starts); the IdP's ID token, access token and
  refresh token are never stored. At most 10 runs a day per registration,
  and 100 across the tester. Migration `0005_flow.sql` adds the runs' table. The page after registering sets out the
  run as steps (the client to create at your IdP, then its id and secret), each field saying where its value comes
  from, and so does the results page until the first report (then the reports come first, and running again is folded
  below them); the pages say the sign-in is at the IdP, as one of its users, not with the account used for the
  tester; how the client sends its secret is taken from the IdP's published metadata by
  default.
- **The tester's refusal probes** (opt-in, D-076): with "Run the whole flow", seven token exchanges with one thing
  wrong each (no client authentication, two audiences, an untrusted audience, a foreign resource, an access token, an
  ID-JAG or a mislabelled ID token as the subject token), each graded `probe.*` on the IdP's refusal and its error code
  (draft -06 sections 4.3.3, 4.3.4.3). Sent only after the IdP issued an ID-JAG for the correct request and only for a
  confirmed registration, so they go only to an IdP whose key signed an ID-JAG at the tester.
- **A refresh token as the subject** (opt-in, D-077): the run's sign-in then asks for `offline_access`, and one more
  exchange sends the refresh token as the subject; `exchange.refresh_subject` says whether the IdP supports it, as
  information (draft -06 section 4.3: IdPs MAY accept refresh tokens).

### Documentation

- **README: install Better Auth's packages at one version.** The Install section says to install `better-auth` and
  every `@better-auth/*` package you use at one exact version, each named in your own `package.json`: each plugin
  requires a `better-auth` and `@better-auth/core` at least as new as itself, so one a package manager picks alone can
  be too new (npm: `ERESOLVE`; pnpm: a set this package can't load). Errors says a
  token exchange without client authentication is `invalid_client`; Examples says the example IdP issues ID-JAGs for
  the tester's run; `docs/versioning.md` lists `checkExchange` with the other checkers as public API. README and
  `docs/security.md` list the database adapters the SCIM step works on (Kysely needs `transaction: true` too).
- **The README, the docs and this changelog write "section 4.3.3"** in full, not with the section sign.
- **The tester's run of the whole flow, documented.** docs/test-your-idp.md: how to set up a client at your IdP
  for the tester and run it, the `exchange.*` and `probe.*` rules in the rules tables (the doc test checks them
  against the code), what a run still doesn't check, its limits, and what it keeps (for 15 minutes at most) and never
  keeps. README: the tester's run, and `checkExchange` beside `checkIdJag`.
- **README: the public tester and the MCP clients.** A "Test your IdP" section and a Features line point ID-JAG issuer
  builders to the tester, and the section to the id-jag-check Action for their CI; "Examples" covers its three
  Workers; Interoperability has VS Code 1.145.0 through to `tools/call` and both Claude Code rows.
  `docs/test-your-idp.md` gives the tester's address, lists every rule it reports with its level and source, and says
  what it doesn't check (the IdP's side of the exchange); a test keeps that list and the code in step.
- **The accepted algorithms name `Ed25519` too** (RFC 9864's name for EdDSA with Ed25519, which the receiver already accepts)
  in `docs/test-your-idp.md` and `docs/security.md`, as the README and the code already did.
- **Interoperability: Cloudflare's workers-oauth-provider.** The issuer's ID-JAGs were run by hand against its
  experimental ID-JAG receiver (1.2.4). Locally: RS256 accepted, ES256 when the receiver lists it in `algorithms`,
  EdDSA refused, and by default a lifetime over 360 seconds refused. With the receiver deployed: the ES256 flow, replay
  and another client refused, and new signing keys accepted. `docs/interop.md` has the results and how the two
  receivers differ. The README says where the package, the public tester and id-jag-check are listed on oauth.net's
  Cross-App Access page as of 2026-11-12.

### Example

- **The example IdP also issues ID-JAGs for the public tester** (`TESTER_AS_ISSUER`, `TESTER_RESOURCE`): only to
  clients registered with `/setup`'s `"for": "tester"`, whose `clientIdAtResource` is the tester registration's client
  id, and with the `read` scope only. A client registered for the MCP server gets no ID-JAG for the tester, nor the
  other way round. Such a client's redirect URI is the tester's `/flow/callback` by default, for the tester's "Run
  the whole flow". The policy and the redirect URI rule are exported (`policy` and `redirectUrisFor` in
  `enterprise-idp/src/auth.ts`) and tested. A consent page (`/consent`) answers a sign-in that asks for consent, as
  the tester's run does when it tries a refresh token (`prompt=consent` with `offline_access`), names the client and
  who is signed in, and says what each scope means; the Worker's `/setup`, sign-in and consent are tested in workerd
  (`test/examples/enterprise-idp-worker.test.ts`).

### Changed

- **The public tester's report lists `jwks.fetch` when it passes**, not only when it fails, first among the JWKS rules,
  so a registration's report shows every rule the tester checked.

## [0.7.1] - 2026-11-10

The receiver compares the account key exactly: on a case- or accent-insensitive database, an ID-JAG's sub could match another subject's account.

### Security

- **The receiver compares the account key exactly** (D-068): on a database whose collation ignores case or accents
  (MySQL's default), an ID-JAG's `sub` could match another subject's linked account, and the receiver accepted it as
  that account's user. `sub` is case-sensitive (RFC 7519 section 4.1.2).

### Fixed

- **Every trust row for an issuer is read** (D-068): more than 10 `ssoProvider` or `idJagTrustedIssuer` rows for one
  issuer no longer hide tenants or escape the ambiguity checks. Over 1000 rows per source is refused.
- **JIT removes the user and membership it created when linking the account fails** (D-068), so a retry works.
- **JWKS options whose keys can't outlive the refetch interval are refused at startup** (D-068): with
  `cacheTtlSeconds + maxStaleSeconds` below `minRefetchIntervalSeconds` (both 0, for one), every redemption failed.
- **create-from-jti refuses an audit row whose values were cut** (D-069): an audience over 300 characters made a block
  that matched nothing, and the call reported success.
- **The issuer's authorize hook must return scope tokens, and a grant over 4096 characters is refused** (D-069),
  instead of a scope split in two or an empty server error.
- **The registry directory refuses past its bounds** (D-069): over 100 resource servers for an audience, or 1000
  policies for a resource server, is refused rather than decided on part of them.
- **`checkIdJag` returns a report for a JWKS with a certificate that isn't base64, and for any nested value** (D-070),
  instead of throwing.
- **The checker's messages name the receiver, not the tester** (D-070).
- **`pnpm build` works in a checkout whose path has a space** (D-070).
- **`checkIssuerMetadata` returns a report for metadata that isn't a JSON object** (D-070), such as `null`, instead
  of throwing; `metadata.issuer` fails and blocks. Its `metadata` input is now typed `unknown`, like `jwks`.

## [0.7.0] - 2026-11-09

The rule-by-rule ID-JAG checker is public: checkIdJag and checkIssuerMetadata.

### Added

- **The rule-by-rule ID-JAG checker is public:** `checkIdJag` and `checkIssuerMetadata`, with their types
  (`RuleResult`, `RuleLevel`, `RuleOutcome`, `IdJagCheckInput`, `IdJagReport`, `MetadataCheckInput`). Every rule an
  ID-JAG (or an IdP's metadata and keys) is held to, each with pass, fail, warn, info or skip, its level and its
  source in draft -06 or an RFC, all at once rather than the receiver's first refusal. Pure: no network, no clock of
  its own. The public tester (`examples/workers/tester`) reports with it.

## [0.6.1] - 2026-11-09

A security fix: the issuer refuses an ID-JAG request that carries a DPoP proof, instead of answering it with an unbound ID-JAG.

### Security

- **The issuer refuses an ID-JAG request that carries a DPoP proof** (D-066): `invalid_request`, "DPoP-bound ID-JAGs
  are not supported.", audit reason `dpop_unsupported`. Draft -06 section 9.11.1.1 says the IdP MUST validate the proof and bind the ID-JAG to it; the issuer
  doesn't mint bound ID-JAGs, and it used to ignore the header and return an unbound one. A patch release, as
  docs/versioning.md allows for a security fix the draft requires. A SAML assertion exchanged for a refresh token is
  unchanged: oauth-provider checks a DPoP proof there itself. The new reason widens the exported `ReasonCode` type: a
  TypeScript `switch` over every reason that ends in `never` needs a `dpop_unsupported` case. New reasons normally wait
  for a minor release (docs/versioning.md); this one ships in a patch under the exception for security fixes the draft
  requires.
- **The receiver's handling of a DPoP proof is now pinned by a test** (oauth-provider's, after the single-use and
  subject steps): an invalid proof is `invalid_dpop_proof` and spends the ID-JAG; a valid one binds the access token.

### Documentation

- A fresh-eyes review of the README and docs against draft -06: the MCP Enterprise-Managed Authorization link (moved),
  a SAML `sub_id` refusal named with its real code (`sub_id_rejected`), the jwt-bearer and token-exchange rows that
  claimed other grants aren't shadowed, `act` minting marked ⚠️ (outside the draft's rules), `aud_tenant` described as
  single-tenant only, the quick start signing with RS256, the receiver's step order, Okta troubleshooting rows
  (`foreign_resource`, `subject_unavailable`, a missing `scope`), and smaller corrections.
- **The live Okta Cross App Access and xaa.dev checks re-run against the published 0.6.0** (#23):
  `docs/interop.md`. Okta: ID token and refresh token as the subject, replay refused, Okta's own refusals unchanged;
  xaa.dev: OIDC and SAML, 200 at every step.
- **Real MCP clients in `docs/interop.md`:** Claude Code 2.1.319 with Okta (refused, correctly: it asks for no scope,
  so Okta's ID-JAG has none) and with the example IdP (verified with tool calls); VS Code 1.145.0 with Okta re-run with
  tool calls. What a server needs to know about each, including that a refusal for any reason other than a missing scope
  belongs in an MCP tool error, not a 403 `insufficient_scope`, which made both clients sign in again.

### Example

- **A public "test your IdP" receiver** (`examples/workers/tester`, `docs/test-your-idp.md`): someone building an
  ID-JAG issuer signs in with GitHub or GitLab, registers their issuer for 24 hours, redeems ID-JAGs at this package's
  receiver, and reads every rule each one passed or failed, with the draft -06 section, beside the receiver's own
  decision. A registration is pending until an ID-JAG signed with the issuer's own key confirms it, so nobody can hold
  an issuer they don't run. Locked down: one registration per account, each issuer's subjects in their own sandbox,
  rate limits and daily budgets, a blocklist, a stored and a deploy-level kill switch, admin keys that can close but
  not reopen. Privacy: no email, picture, provider token or IP address is stored; what is personal lasts a day at most
  or until "delete my data now"; an abuse record of fingerprints (keyed hashes) lasts 7 days. Not deployed yet.
- **The tester is plug and play:** paste an ID-JAG into "Check an ID-JAG" and the tester redeems it with the
  registration's own client (its secret kept encrypted while the registration lasts); every value to configure has a
  copy button, and all of them come as one JSON template; the client-authentication choice moved under "Advanced".
  Each check on the results page shows its own decision (a redeemed ID-JAG no longer shows its later replay's
  refusal), and HEAD is answered like GET.

## [0.6.0] - 2026-11-04

### Breaking

What to change when you upgrade from 0.5.x:

- **Better Auth 1.7.16 or later** (`>=1.7.16 <1.8.0`, was `>=1.7.10`), for `better-auth` and every
  `@better-auth/*` peer (D-064): 1.7.16 fixed twelve security advisories. On an older 1.7.x, upgrade Better Auth and
  its plugins together first; npm warns about the peer range until you do. The details are under Changed.
- **A client that switches on the OAuth `error` code** sees draft -06's codes (D-059, D-063): `access_denied` for "a
  new token won't help", `invalid_request` at the issuer for a bad subject token, `invalid_target` for an unknown
  audience or resource, HTTP 500 `server_error` when the issuer's own code fails. The details are under Changed.
- **An issuer `authorize` hook** that denies an audience or resource it doesn't serve should now return
  `{ decision: "unknown_audience" }` or `{ decision: "unknown_resource" }` (draft -06 requires `invalid_target`); a
  plain deny still works, as `access_denied`. `AuthorizeResult` gained these two members, so an exhaustive `switch`
  over `decision` in your own code needs the new cases.
- **A request with `authorization_details`** is refused at the issuer (`invalid_request`); it used to be ignored.
- **A receiver ID-JAG whose resource claim names a resource you don't serve** is refused, even beside one you do
  (D-060).

### Security

- **Receiver: the email fallback could link a look-alike address** (D-064). On a database whose collation ignores
  accents (MySQL's and MariaDB's defaults), Better Auth before 1.7.16 answered a lookup for `josé@corp.com`
  with the user `jose@corp.com`
  ([GHSA-2f9c-7xj7-gh55](https://github.com/better-auth/better-auth/security/advisories/GHSA-2f9c-7xj7-gh55)), and
  the email fallback linked the ID-JAG's subject to that user: an ID-JAG for `josé@` was accepted as the verified
  local `jose@`, from then on. It needs a trusted issuer that asserts the look-alike address, in a domain listed for
  the fallback. Now the receiver checks the stored address itself (Unicode-normalized, case ignored) and refuses a
  different one (`unknown_subject`), whatever Better Auth does, and Better Auth 1.7.16 is required. **On 0.5.x,
  upgrading Better Auth to 1.7.16 or later closes it** (0.5.x accepts it). Hosts without the email fallback, or whose
  database tells accents apart (PostgreSQL, SQLite, D1 and MongoDB by default), are not affected.

### Changed

- **Requires Better Auth 1.7.16 or later** (D-064). Better Auth 1.7.16 (2026-11-03) fixed twelve advisories that
  1.7.10 to 1.7.15 have, among them
  [GHSA-4wq4-2ppv-q3hg](https://github.com/better-auth/better-auth/security/advisories/GHSA-4wq4-2ppv-q3hg)
  (critical; the Expo authorization proxy),
  [GHSA-q747-mqgr-4gh7](https://github.com/better-auth/better-auth/security/advisories/GHSA-q747-mqgr-4gh7) (high;
  the phone number plugin) and
  [GHSA-9p5w-h4pr-fcrc](https://github.com/better-auth/better-auth/security/advisories/GHSA-9p5w-h4pr-fcrc) (high;
  the Electron plugin). One of them reaches this package (see Security). No schema change.
- **Implements ID-JAG draft -06** (D-062): `SUPPORTED_DRAFT` is `draft-ietf-oauth-identity-assertion-authz-grant-06`,
  was -04. No claim, token type URN, grant type or metadata name changed, so an -04 ID-JAG is a valid -06 one. What
  changed is below: error codes, the `resource` claim, client authentication wording, a new optional metadata field. The
  README's conformance table cites -06's sections (several moved: step-up section 9.2 → section 9.3, self-issued section
  9.3 → section 9.4, subject trust section 9.5 → section 9.8, DPoP section 9.8 → section 9.11, refresh token section
  4.4.3 → section 4.4.4) and has rows for -06's new requirements. Single use of each ID-JAG is now ✅: -06 section 4.4.4
  allows a receiver to accept each ID-JAG once by tracking `jti`.
- **README**: plain headings (anchors lost their emoji prefix, so `#-conformance` is now `#conformance`), and the
  feature list says what the error codes tell a caller.
- **Error codes follow ID-JAG draft -06** (D-059). Draft -05/-06 profile which OAuth error code each refusal uses, so a
  client knows whether a new token will help. A client that switches on `error` needs updating; audit reason codes
  are unchanged except where noted.
  - Issuer: a subject token that fails validation (`invalid_subject_token`, `subject_token_expired`) is
    `invalid_request`, was `invalid_grant`. More than one `audience` is `invalid_request` (new reason
    `repeated_audience`), was `invalid_target`. An audience with no resource server in the registry is
    `invalid_target` (new reason `unknown_audience`, was `no_policy`/`invalid_grant`). A policy deny, a block, a
    banned or deleted user and "no policy" are `access_denied`, were `invalid_grant`. A pairwise client is
    `access_denied` (new reason `pairwise_client`, was `invalid_subject_token`). A SAML Assertion already exchanged
    or not yet valid is `invalid_request` (new reasons `subject_token_replay`, `subject_token_not_yet_valid`, were
    `replay`, `not_yet_valid`).
  - Receiver: `unknown_subject`, `subject_rejected` and `banned_user` are `access_denied`, were `invalid_grant`.
    A failure a retry may fix (a concurrent first use, a database error, a `resolveSubject` that throws) has its own
    reason, `subject_unavailable`, and stays `invalid_grant`. A malformed `sub_id` is `invalid_claim`
    (`invalid_grant`, with its description), was `subject_rejected`.
  - Trust failures at the receiver (issuer, signature, `aud`, `client_id`, replay) are still one generic
    `invalid_grant`.
- **Receiver: every resource in the ID-JAG's `resource` claim must be one of ours** (D-060, draft -06 section 4.4.1). An
  ID-JAG naming a resource this server doesn't govern, even beside one it does, is refused (`foreign_resource`,
  `invalid_grant`), whichever resource the request picks. It used to be accepted when the request picked ours, and
  refused as `unknown_resource` (`invalid_target`) otherwise. Identifiers are compared exactly.
- **Codes the pre-release review corrected** (D-063). Receiver: a SAML `sub_id` the trust entry can't use (absent under
  `requireSubId`, another format, transient, not mapped) stays `invalid_grant`, as draft -06 section 3.2.2 requires (new
  reason `sub_id_rejected`, split from `subject_rejected`, which is now `access_denied`). A JIT user whose organization
  membership can't be added is `subject_unavailable` (`invalid_grant`), was `subject_rejected`. Issuer: an `authorize`
  hook that throws is HTTP 500 `server_error` (new reason `internal_error`), was `policy_denied`; so is a SAML verifier
  that crashes. A SAML Assertion whose user is banned or gone (`ACCOUNT_INACTIVE`) is `banned_user` (`access_denied`),
  as for an ID token, was `invalid_subject_token`.
- **`allowPublicClients`'s startup warning** (both sides) now says the option is outside draft -06 (section 4.3.3 at the
  issuer, section 4.4 at the receiver), which makes client authentication a MUST. The option, its default (off) and its
  behaviour are unchanged (D-061).

### Added

- **Issuer: `id_jag_signing_alg_values_supported` in the metadata** (draft -06 section 7.1, D-061), as `["RS256"]`, when
  the issuer signs ID-JAGs with RS256. Omitted otherwise: if present the list MUST include RS256. Exported as
  `ISSUER_SIGNING_ALG_METADATA_FIELD`. The signing default doesn't change (the `jwt()` plugin's key); set
  `signingAlgorithm: "RS256"` for a receiver that accepts only RS256.
- **Issuer: `authorize` can answer `{ decision: "unknown_audience" }`** (D-059): the caller gets `invalid_target`,
  as draft -06 section 4.3.3 requires for an audience the IdP has no trust relationship with. A plain deny is
  `access_denied`.
- **Issuer: `authorize` can answer `{ decision: "unknown_resource" }`** (D-063): `invalid_target`, for a `resource`
  the audience doesn't govern (draft -06 section 4.3.3). Type `AuthorizeUnknownResource`.
- **Issuer: `authorization_details` is refused by name** (D-063, `authorization_details_unsupported`,
  `invalid_request`): draft -06 section 4.3.3 says the IdP MUST process it, and ignoring it issued the policy's scopes
  to a client that asked for less.
- **Receiver: a startup warning when trust entries for different issuers share an `accountProviderId`** (D-063): a
  `sub` from any of them links to the same local user. Allowed, for an IdP that changed its issuer URL.
- **Docs.** The conformance table marks as ⚠️ what is a deliberate limit: one resource per issuer request, refresh
  tokens not rotated (section 9.2), `tenant` enforced only when pinned, `aud_tenant`/`aud_sub` ignored; `act` minting is
  ✅ (it was listed as not minted). `docs/security.md`: pin `tenant` for a multi-tenant IdP with email fallback or JIT;
  one `accountProviderId` per issuer. The README quick start answers `unknown_audience`.

## [0.5.4] - 2026-11-01

### Security

- **Receiver: two tenants of one issuer could resolve to the same user** (D-057). Subjects are looked up by
  (`accountProviderId`, `sub`), and the default `accountProviderId` is `id-jag:<issuer>` whatever the tenant. With
  two trust entries for one multi-tenant issuer pinned to different tenants (or one pinned and one not), and no
  `accountProviderId` of their own, an ID-JAG from tenant B whose `sub` equals a tenant A user's was accepted as that
  user. A multi-tenant IdP's `sub` is unique only within its tenant. Now such static entries are a startup error,
  and such `idJagTrustedIssuer` rows are refused (`untrusted_issuer`, with a warning) until each tenant has its own
  `ssoProviderId`. Only hosts with several tenant entries for one issuer are affected; a single entry per issuer
  behaves as before.

## [0.5.3] - 2026-10-30

### Fixed

- **Issuer: a subject token's `acr` or `amr` the ID-JAG can't carry is refused, never a 500** (D-056). An ID token
  whose `acr` or an `amr` entry has a control character, or a SAML Assertion whose class is empty or has one, passed
  the subject-token check and then failed the ID-JAG's own claim check: HTTP 500, no ID-JAG issued. Now it's
  `invalid_subject_token`. The ID-token case needs Better Auth 1.8's `authenticationContext` (1.7 always says
  `acr: "0"`); the SAML case needs a SAML IdP configured with such a class.

### Documentation

- **How the person signed in, on Better Auth 1.8** (D-056): with oauth-provider's `authenticationContext`, an
  ID-JAG from an ID token carries exactly the `acr`/`amr` your resolver returned, so it can claim MFA. A refresh-token
  subject still carries neither. `docs/security.md` and the README's policy section.

## [0.5.2] - 2026-10-27

### Changed

- **Requires `zod` 4.6.6 or later** (`^4.6.6`, was `^4.6.5`, D-053).
  [GHSA-mrhx-c7xc-m3w5](https://github.com/advisories/GHSA-mrhx-c7xc-m3w5) (high) covers zod 4.6.5 and earlier:
  a large array can exhaust memory while zod collects its validation issues. This package caps the size of outside
  input before zod parses it, so it isn't exposed itself, but the old range let a host install the affected zod.
  A host whose lockfile still has zod 4.6.5 gets a second copy until it runs `pnpm update zod` (or the npm or yarn
  equivalent); Better Auth accepts 4.6.6 and later.

## [0.5.1] - 2026-10-23

### Changed

- **`zod` and `jose` are ranges now** (`^4.6.5` and `^6.2.12`, were exact `4.6.7` and `6.2.12`), so a host whose
  tree has an older zod or jose within those ranges shares one copy instead of installing a second (D-050).

## [0.5.0] - 2026-10-20

### Changed

- **Requires Better Auth 1.7.10 or later** (`>=1.7.10 <1.8.0`, was `>=1.7.5`), for `better-auth` and every
  `@better-auth/*` peer (D-044). Better Auth 1.7.7 fixed account-takeover advisories that 1.7.5 and 1.7.6 have:
  [GHSA-965c-763c-88jm](https://github.com/better-auth/better-auth/security/advisories/GHSA-965c-763c-88jm)
  (critical; the Magic Link plugin with social or Generic OAuth sign-in) and
  [GHSA-r4xp-prcw-77qf](https://github.com/better-auth/better-auth/security/advisories/GHSA-r4xp-prcw-77qf)
  (high; the OAuth Proxy plugin). This package uses neither plugin, but the old floor let a host install an affected
  Better Auth next to it. **On an older 1.7.x, upgrade Better Auth and its plugins together first**; npm warns about
  the peer range until you do. No code or schema change in this package.

### Fixed

- **Issuer: a malformed `resource` is a 400, never a 500** (D-045). A `resource` longer than 2048 characters or
  with a control character passed Better Auth's own check (1.7.x) and reached the ID-JAG builder, whose claim check
  threw: HTTP 500 (no ID-JAG was issued). On Better Auth 1.8 an empty `resource=` did the same. The issuer now checks
  `resource` itself (an absolute URI without a fragment, at most 2048 characters) and refuses anything else with
  `invalid_target` and the new public reason `invalid_resource`.

### Added

- **Issuer: another token exchange beside ours** (D-046). Better Auth 1.8's `oauthTokenExchange()` registers the same
  token-exchange grant as `idJagIssuer()`, and oauth-provider allows one handler per grant type, so listing both
  stops startup. New option `idJagIssuer({ otherTokenExchange })`: requests this plugin doesn't serve (a
  `requested_token_type` other than an ID-JAG, or a refresh token with SAML path (b)) go to that handler instead of
  being refused. New export `tokenExchangeFrom(plugin)` takes the handler out of a plugin like
  `oauthTokenExchange()`, and refuses one with parts it would lose. Listing both plugins now fails with a message
  saying this. Nothing changes without the option. Tested against `oauthTokenExchange()` on Better Auth
  1.8.0-beta.1 (the CI's 1.8 row); this release's peer range is still 1.7.
- **Issuer: step-up** (draft -04 section 9.2, D-043). The `authorize` hook can deny with
  `stepUp: { maxAge?, acrValues?, description?, uri? }`. The client then gets `insufficient_user_authentication`
  with `max_age`, `acr_values`, `error_description` and `error_uri` (RFC 9470's parameters), not the generic
  `invalid_grant`, so it can send the person back to sign in again, for example to a "confirm it's you" page. Off
  unless the hook asks; a deny without it is unchanged. Audited as the new reason `step_up_required`. A malformed
  `stepUp` is a malformed verdict (`policy_denied`).

## [0.4.0] - 2026-10-18

### Added

- **Issuer: `act` for agents** (D-036). The `authorize` hook can return `claims: { act: true }` (or
  `{ act: { sub_profile } }`) to name the requesting client as the actor in the ID-JAG, RFC 8693 `act` with `sub` =
  its client id at the IdP, as Okta does for AI agents. Off unless the hook asks; the actor is always the requesting
  client, never one the policy names. Receivers that require `act` (some do) now accept our ID-JAGs, and ours
  carries it into the access token. `sub_profile` is space-separated names of letters, digits, punctuation and
  symbols (D-040); anything else (blank, padded or doubled spaces, invisible, combining or blank-rendering characters)
  is a malformed verdict (`policy_denied`). On 0.3.0 a hook returning `claims: { act: … }` got no error and no `act`
  (the claim was dropped silently, and the agent's ID-JAGs looked like an app's): upgrade before relying on it.
- **Receiver: ID-JAGs that name their key by certificate thumbprint** (D-042). A header without `kid` is accepted
  when it carries `x5t` or `x5t#S256`; the key is the issuer's with that thumbprint (published, or worked out from its
  `x5c`). PingFederate never sends `kid`, so every PingFederate ID-JAG was refused (`missing_kid`); verified live with
  13.1.3 (docs/interop.md). `IdJagHeader.kid` is now optional.
- **Audit: `act`** (D-040). `id-jag.issued` and `id-jag.accepted` events (and audit rows' `details`) carry the
  ID-JAG's `act` as `{ sub, sub_profile? }`: the current actor only, log-safe. New exported type `ActSummary`.

### Fixed

- **Receiver: JWKS keys with `key_ops`, and no 500 on a key WebCrypto refuses** (D-041). A key published for
  `["wrapKey", "encrypt", "verify"]` (Oracle OCI IAM's) failed every ID-JAG it signed, as a 500: WebCrypto won't import
  an RSA or EC signing key for those usages, and the error's numeric `code` crashed the log sanitiser. A key whose
  `key_ops` includes `verify` is now used for verify only; one without `verify` is skipped; any key WebCrypto still
  refuses is `jwks_unavailable`.

- **Audit: strings are cut in code points, and lone surrogates repaired** (D-040). An event string over the cap
  (300; a refusal's detail, a long client id) could end in half a surrogate pair; a lone surrogate sent as a JSON
  escape reached handlers and the audit table as is. Both are now valid UTF-16, cut whole, a lone surrogate as U+FFFD.

- **Issuer: no assumption about Better Auth's default signing algorithm** (#19). The startup check took an unset
  `keyPairConfig.alg` to mean EdDSA, so `signingAlgorithm: "RS256"` would be refused on a Better Auth whose default is
  RS256 (better-auth#9935); and verifying the host's own ID tokens assumed EdDSA for a stored key without `alg`. Now
  an unset `keyPairConfig.alg` means Better Auth's own default, read from Better Auth (its `DEFAULT_JWT_ALGORITHM`
  where exported, else 1.7's EdDSA); each ID-JAG's actual algorithm is also checked when it is signed (not
  RS256/ES256/EdDSA: none is issued, a 500 with the algorithm in the server log); and a stored key's
  algorithm comes from the key (its `alg`, else the configured one when it fits the key type, else the key type).
- **README: the Okta trust-entry examples named `/oauth2/default`** (#21). Cross App Access ID-JAGs come from the
  org authorization server (`iss` `https://<org>.okta.com`, keys at `/oauth2/v1/keys`), so the examples refused every
  Okta ID-JAG (`untrusted_issuer`). Also: the org's `/.well-known/oauth-authorization-server` has no `jwks_uri`, so
  `discoveryUri` must be its `/.well-known/openid-configuration`.

### Example

- **The example MCP server lists the Enterprise-Managed Authorization extension** in its `initialize` reply
  (`capabilities.extensions["io.modelcontextprotocol/enterprise-managed-authorization"]`); MCPJam now reports it as
  advertised. The receiver already met the extension's discovery rule (its metadata's ID-JAG grant profile).
- **The example IdP tells AI agents from apps** (D-037): `--setup` registers both, the IdP names the agent in
  `act` (from client metadata `agent: true`), and the demo MCP server keeps agents read-only. `client.mjs
  --client=app` runs as the app. Re-run `--setup` once.
- **The example MCP server works with VS Code** (#25): `/setup` takes `"tokenEndpointAuthMethod":
  "client_secret_post"` (VS Code and xaa.dev's tester send the secret in the body), its clients carry no redirect URI
  (they only redeem ID-JAGs), and `GET /mcp` answers 405 instead of 200 (no server-to-client stream; VS Code polled
  it). The example IdP's `/setup` now also works on `http://localhost`. README: VS Code setup, running locally.

### Documentation

- **`docs/okta.md`: the receiver behind Okta Cross App Access** (#22): the trust entry (the org issuer, its keys),
  finding users, the Okta console values, what Okta's ID-JAG carries, cutoffs, and what each refusal means, from
  the live runs and the code. The console steps moved there from `docs/interop.md`.
- **The receiver's access token doesn't carry `auth_time` either** (#26), only `acr`/`amr` were named: README and
  `docs/security.md`. A test pins that none of the three reaches the access token or its introspection, so an
  upstream change that lets `auth_time` through (better-auth#11267) is noticed (the grant passes no `acr`/`amr`); `authTime` at `grant.ts` stays, with a comment that it has no effect yet.
- **How the person signed in** (`docs/security.md`, README; D-033): an ID-JAG's `auth_time`, `acr` and `amr` are
  copied from the subject token, never derived. From an ID token that is always `acr: "0"` and no `amr` (oauth-provider
  fixes them); only a SAML Assertion's class can claim MFA, so the SAML IdP must state only what the session did. A
  rule that requires MFA treats a missing value as not proven: at the receiver, in `resolveSubject`. Tests pin each
  of these.

### Interoperability

- **Two more ID-JAG implementations against the receiver**, in the weekly Interop workflow (`docs/interop.md`;
  D-035): MCPJam's Cross App Access debugger (`@mcpjam/sdk` 9.3.0), the whole flow to an MCP `initialize` and each of
  its ten attacks refused with the matching reason, for an ID token and for a SAML `sub_id`
  (`test/interop/mcpjam.test.ts`); and identity-provider.net, live, an independent issuer: ID token and refresh token
  subjects accepted, replay, another client id and an ML-DSA-signed ID-JAG refused (`test/interop/zipidp.test.ts`).
  Tests only; no runtime change.
- **A real MCP client: VS Code 1.141.0 with Okta** (#25), live, through to `initialize` and `tools/list` on the
  example MCP server (`docs/interop.md`): what a server must allow for it (`client_secret_post`, every advertised
  scope, the loopback redirect URI at the IdP).

## [0.3.0] - 2026-10-10

A smaller, explicit public API (breaking: internals no longer exported), the SCIM option types, and the layered-permissions example.

### Breaking

- **The public API is now an explicit list** (`src/index.ts`, `docs/versioning.md`; D-031): 52 runtime exports
  instead of 106. Removed, as internals nothing documented uses: `emit`, `auditRow`, `sweepAudit`, `refuse`,
  `logSafe`, `toApiError`, `providerErrorCode`, `providerRefusalReason`, `publicDescription`, `IdJagRefusal`, `jtiKey`,
  `recordJti`, `hasJti`, `jtiExpiresAt`, `sweepJtis`, `warnIfReplayUnsafe`, `JTI_RETENTION_MARGIN_SECONDS`,
  `checkTimes`, `newJti`, `isIdJagTyp`, `idJagClaimsSchema`, `lifetimeOption`, `skewOption`, `MAX_TOKEN_LENGTH`,
  `MAX_ACT_DEPTH`, `UNSUPPORTED_CLAIMS`, `parseSamlNameIdSubId`, `samlNameIdSubIdSchema`, `TRANSIENT_NAMEID_FORMAT`,
  `decide`, `checkBlocks`, `checkBlocksWithoutAudience`, `RegistryDirectory`, `normalizeAudience`,
  `verifyOwnIdToken`, `verifyOwnRefreshToken`, `verifyOwnSamlAssertion`, `decodeSaml2SubjectToken`,
  `MAX_SAML2_TOKEN_LENGTH`, `getSamlIdpExchange`, `assertionExchangeErrorCode`, `ASSERTION_EXCHANGE_ERROR_CODES`,
  `SAML_IDP_EXCHANGE_KEY`, `resolveSubject` (the function; the option is unchanged), `subjectKey`,
  `findTrustedIssuer`, `openIdConfigurationUrl`, `registeredResources`, `STRIPPED_SCOPES`, `addJitMembership`,
  `organizationRoles`, `unknownRoles`, `BUILT_IN_ORGANIZATION_ROLES`, `JwksCache`, and the internal types that went
  with them. If you used one of these, open an issue: adding an export back is not a breaking change.

### Added

- The SCIM option types `ScimTrustInput` and `AcquireActiveScimUserLink` are exported (they were missing in 0.2).

## [0.2.1] - 2026-10-08

Fixes the SCIM step from 0.2.0: parallel redemptions for one user are no longer refused.

- **Fix (SCIM, new in 0.2.0): parallel redemptions for one user were refused.** `acquireActiveSCIMUserLink` bumps the
  SCIM subject's revision on every lookup, so concurrent lookups of the same user conflict with each other, not only
  with a lifecycle change; on Postgres, 8 parallel redemptions for one active user got 3 tokens and 5
  `invalid_grant`. A conflict is now retried with exponential backoff and full jitter for up to 5 seconds (at most 40
  attempts), then refused, as before, and concurrent redemptions for the same user in one process share a single
  lookup (D-030). Found by the better-auth-scim-provisioning maintainer on Cloudflare with Postgres through
  Hyperdrive (D-029).
- Docs: on Cloudflare, create the auth database's Hyperdrive config with caching disabled.

## [0.2.0] - 2026-10-08

SCIM-provisioned users at the receiver: deprovisioning at the IdP stops the agent at your app too.

- Receiver: **SCIM-provisioned users** (D-027). A trusted issuer with `scim: { connectionId, required? }` resolves the
  ID-JAG's `sub` as the SCIM `externalId` through `@better-auth/scim`'s `acquireActiveSCIMUserLink` (passed in as
  `idJagGrant({ scim: { acquireActiveSCIMUserLink } })`): only an active provisioned user is found, and by default a
  subject with none is refused, so deprovisioning at the IdP stops the agent here too. The `idJagTrustedIssuer`
  table gains `scimConnectionId` and `scimRequired`. Needs a database with transactions (not D1). The
  `id-jag.accepted` event gains `resolvedBy`.
- **Migration, only with `trustedIssuerTable: true`:** the `idJagTrustedIssuer` table has two new nullable columns
  (`scimConnectionId`, `scimRequired`). Run `npx auth migrate` (or `npx auth generate` for Drizzle and Prisma).

## [0.1.0] - 2026-10-08

The first release: Identity Assertion JWT Authorization Grants for Better Auth, an issuer (experimental) and a receiver, draft -04.

- `idJagIssuer()`: issue ID-JAGs from a Better Auth IdP (RFC 8693 token exchange, ID-token subject tokens, policy hook
  and registry with an admin API, `better-auth-id-jag/client`).
- `idJagGrant()`: accept ID-JAGs at an MCP server's authorization server (RFC 7523 jwt-bearer, trusted issuers from
  config, `@better-auth/sso` or a table, audience-restricted access tokens).
- The shared core: ID-JAG parse/verify/build, errors, jti replay table, audit events. Draft -04.
- Issuer: refresh tokens this provider issued are accepted as subject tokens; **blocks** (a user, a client, an
  audience, or any combination, optionally until a date) stop new ID-JAGs and replace "revoke", which never revoked
  anything; `iss` is always the issuer the metadata publishes. The issuer is **experimental**.
- Receiver: `act` (who acts for the user, as Okta sends for an AI agent) is accepted and carried into the access
  token; an ID-JAG with `cnf` (key-bound) or `authorization_details` is refused until those are supported. Just-in-time
  provisioning adds the user to the trust entry's organization. New option `requireResourceClaim`. Single use stays,
  deliberately (oauth-wg issue #130).
- Both: the OAuth provider's own client-authentication refusals reach the audit events; a startup warning on database
  adapters that don't enforce unique keys.
- Issuer, experimental: **SAML assertions** from better-auth-saml-idp ≥ 1.2.0 as subject tokens, directly to an
  ID-JAG, or to a refresh token first (draft -04 section 4.5, MCP's SAML path; `saml: { subjectTokens, refreshTokens }`,
  `scope_required`, the `id-jag.refresh-issued` event). `maxIdTokenAgeSeconds` (an hour by default) and the `sid`
  session check stop old sign-ins; `blocks: { canManage }`; blocking from a `jti` falls back to the audit log.
- Receiver: users resolved by SAML NameID (`sub_id`, `samlSubjects`, `requireSubId`); the email fallback needs a
  verified local email and respects `account.accountLinking`; concurrent first use converges on one user and link
  instead of a 500; `jwks.maxStaleSeconds`; `jitRole`.
- Both: options accept `undefined` for every optional field (strict TypeScript hosts); one `events` object can serve
  both plugins. Tested on Postgres, MySQL, MongoDB, Drizzle and Prisma.
- Receiver: while an issuer's key set can't be fetched, its cached keys answer every request for up to
  `jwks.maxStaleSeconds` past their TTL, including the one whose refetch failed (logged as a warning). Core:
  `AUDIT_EVENT_TYPES`, every audit event type.
- Verified live against Okta Cross App Access (including the refresh-token subject and Okta's connection, assignment
  and deactivation controls) and Okta's xaa.dev testers (OIDC and SAML), and against Keycloak 26.8.0 and
  node-oauth2-server in the interop suite.
- Published from CI with npm provenance and a CycloneDX SBOM; every install in CI runs through Socket Firewall.

