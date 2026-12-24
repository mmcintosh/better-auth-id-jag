# Test your IdP

A public receiver for people building an **ID-JAG issuer** (an IdP that implements
[draft-ietf-oauth-identity-assertion-authz-grant-06](https://datatracker.ietf.org/doc/draft-ietf-oauth-identity-assertion-authz-grant/06/)).
Register your issuer, redeem an ID-JAG, and see every rule it passed or failed, each with the draft section it comes
from, next to what a real receiver decided. Or let the tester run the whole flow as the client: your sign-in at your
IdP, the token exchange, and the redemption, with your IdP's answers checked too. The receiver is this package's `idJagGrant()`, unchanged; the code is
[`examples/workers/tester`](../examples/workers/tester).

It is a testing aid: the rules as this package reads draft -06, with the code to show for each. It is not a
conformance or certification test, and its results are visible only to the account that registered.

**It runs at <https://idjag-tester.infowall.net>.**

The tester has its own help, in short: [/help](https://idjag-tester.infowall.net/help) walks through each step with
this deployment's values, how to read a report, and common problems, and the ⓘ next to each step on the tester's pages
links to its part. The same text is plain Markdown at [/help.md](https://idjag-tester.infowall.net/help.md), and
[/llms.txt](https://idjag-tester.infowall.net/llms.txt) points an AI assistant helping you build an issuer at what to
read. This page is the full reference.

## What it checks

Other tools cover other parts:
- [xaa.dev](https://xaa.dev) and [xaa.rocks](https://xaa.rocks) test clients and resource apps against their IdPs.
- [motd.xaa.rocks](https://motd.xaa.rocks) accepts any issuer's ID-JAG but doesn't say what's wrong with one.
- [id-jag-validate](https://github.com/peteretelej/id-jag-validate) checks a token you paste, offline, rule by rule.

This one is a live receiver for your IdP, and, in a run of the whole flow, a client of it. It answers three questions:
- Does a real receiver redeem your ID-JAG?
- If not, which rules does it break? You see all of them, not only the first.
- In a run: does your IdP answer a token exchange as the draft says, and refuse the requests it must?

| Where | Rules |
|---|---|
| Your metadata, at registration | Found at RFC 8414's location (or OpenID Connect Discovery's); `issuer` exactly the one you entered; `jwks_uri` https; `identity_chaining_requested_token_types_supported` lists the ID-JAG type; `id_jag_signing_alg_values_supported`, if present, includes RS256 (draft section 7.1) |
| Your JWKS, at registration | Keys present; no private or symmetric key material; at least one RSA, EC or OKP key; each with a `kid` |
| Each ID-JAG | `typ` `oauth-id-jag+jwt` (any case, `application/` optional); an accepted `alg` (RS256, ES256, EdDSA; never `none` or HS*); the key named by `kid` (or `x5t`); no `crit`; the signature, with your published keys, chosen as the receiver chooses them; `iss`, `sub`, `aud` (this receiver's issuer, a string or a one-element array), `client_id` (the client that authenticated), `jti`, `exp` and `iat` in whole seconds, the lifetime; `resource`, if present, names this receiver's MCP server; `scope` present and includes `read`; no `cnf` or `authorization_details` (not supported here); the optional claims' shapes (`act`, `sub_id`, `tenant`, `auth_time`, `acr`, `amr`); `email` or `aud_sub` (RECOMMENDED); and the receiver's own parser, as a last check |
| The redemption | The receiver's own decision: accepted, or refused with its reason (for example `replay`, `foreign_resource`, `no_scope`) |
| Your IdP's answer, in a run | A 200 with JSON; `issued_token_type`, `token_type` `N_A`, the ID-JAG in `access_token`; `scope` when the grant differs from the request; `expires_in`; no `refresh_token`; `Cache-Control: no-store`; each resource exactly as sent (draft sections 4.3.3, 4.3.4) |
| Wrong requests, in a run, if you ask | Refused, with the draft's error code: no client authentication, two audiences, an untrusted audience, a foreign resource, and an access token, an ID-JAG or a mislabelled ID token as the subject token (draft section 4.3.3) |

Each result is **pass**, **fail**, **warn** (allowed, but not what the draft recommends), or **info**. Rules marked
POLICY are this receiver's own choices, which the draft allows, for example that an ID-JAG without `scope` grants
nothing (section 4.3.3: the IdP includes "the granted values, if any").

### The rules

Every rule below is in the package's checker, [`src/core/check.ts`](../src/core/check.ts) (`checkIdJag`,
`checkIssuerMetadata` and `checkExchange`; `jwks.fetch`, `exchange.no_secret` and `exchange.refresh_subject` are in the
tester's [`index.ts`](../examples/workers/tester/src/index.ts), the `probe.*` rules in its
[`probes.ts`](../examples/workers/tester/src/probes.ts)),
written from the text of draft -06 and the RFCs it relies on. The level is the source's own word (MUST, SHOULD,
RECOMMENDED, OPTIONAL), or POLICY for this receiver's choice. A rule whose level differs by case (a claim that is
present but malformed, say) lists both.

**At registration: your metadata and keys.** A failed rule marked *blocks* stops the registration.

| Rule | Level | Source | What it checks |
|---|---|---|---|
| `metadata.location` | SHOULD | draft -06 section 7.1; RFC 8414 section 3 | Your metadata is at RFC 8414's location (OpenID Connect Discovery's is accepted as a fallback, with a warning) |
| `metadata.issuer` | MUST | RFC 8414 section 3.3 | The metadata's `issuer` is exactly the issuer you entered (blocks) |
| `metadata.jwks_uri` | POLICY | draft -06 section 7.1 | `jwks_uri` is an https URL (blocks) |
| `metadata.token_types` | SHOULD | draft -06 section 7.1 | `identity_chaining_requested_token_types_supported` lists the ID-JAG token type |
| `metadata.signing_algs` | MUST, if present | draft -06 section 7.1 | `id_jag_signing_alg_values_supported`, if present, includes RS256 |
| `jwks.fetch` | MUST | draft -06 section 4.4.1; RFC 7521 section 5.2 | Your JWKS can be fetched: a receiver verifies the ID-JAG's signature with these keys (blocks) |
| `jwks.keys` | MUST | RFC 7517 section 5 | It is a JSON object with a non-empty `keys` array (blocks) |
| `jwks.no_private` | MUST | RFC 7517 section 9.2 | No private or symmetric key material is published (blocks) |
| `jwks.usable` | MUST | draft -06 section 3 | At least one RSA, EC or OKP key (blocks) |
| `jwks.kid` | OPTIONAL | RFC 7517 section 4.5 | Every key has a `kid` |

**For each ID-JAG.**

| Rule | Level | Source | What it checks |
|---|---|---|---|
| `jwt.structure` | MUST | RFC 7519 section 7.2 | A compact JWT with a JSON header and claims; nothing else is checked without it |
| `header.typ` | MUST | draft -06 sections 4.4.1, 3.1; RFC 7515 section 4.1.9 | `typ` is `oauth-id-jag+jwt` (any case, `application/` optional) |
| `header.alg` | POLICY | draft -06 sections 3, 4.4.1 | An algorithm this receiver accepts: RS256, ES256, EdDSA or Ed25519 (RFC 9864's name for EdDSA with Ed25519), never `none` or HS*; notes that RS256 is the one every IdP and receiver must implement |
| `header.kid` | POLICY; MUST for a thumbprint's form | RFC 7515 sections 4.1.4, 4.1.7, 4.1.8 | The header names the key: a `kid`, or else an `x5t` / `x5t#S256` of the right form |
| `header.crit` | MUST | RFC 7515 section 4.1.11 | No `crit` (this receiver understands no critical parameters) |
| `signature` | MUST | draft -06 section 4.4.1; RFC 7521 section 5.2 | The signature verifies with a key from your JWKS, chosen as the receiver chooses it (signing keys only, by `kid`, else by thumbprint) |
| `claim.iss` | MUST | draft -06 sections 3.1, 4.4.1 | `iss` is exactly your registered issuer |
| `claim.sub` | MUST | draft -06 section 3.1 | `sub` is a non-empty string |
| `claim.aud` | MUST | draft -06 section 4.4.1 | `aud` is this receiver's issuer identifier: a string, or an array of exactly one |
| `claim.client_id` | MUST | draft -06 sections 3.1, 4.4.1 | `client_id` is present and is the client that authenticated |
| `claim.jti` | MUST | draft -06 section 3.1 | `jti` is present (each ID-JAG works once here) |
| `claim.exp` | MUST; POLICY for whole seconds | draft -06 section 3.1; RFC 7519 sections 2, 4.1.4 | `exp` is a NumericDate in whole seconds, not passed (60 s of clock skew) |
| `claim.iat` | MUST; POLICY for whole seconds | draft -06 section 3.1; RFC 7519 sections 2, 4.1.6 | `iat` is a NumericDate in whole seconds, not in the future |
| `claim.lifetime` | POLICY | draft -06 section 4.3.4 | `exp` minus `iat` is more than 0 and at most 900 s (the draft's example is 300) |
| `claim.nbf` | OPTIONAL | RFC 7519 section 4.1.5 | `nbf`, if present, has passed |
| `claim.resource` | OPTIONAL; MUST if present | draft -06 sections 3.1, 4.4.1 | If present: a string or a non-empty array of unique strings, each a resource this receiver governs |
| `claim.scope` | POLICY; MUST for its form | draft -06 sections 3.1, 4.3.3, 4.4.1; RFC 6749 section 3.3 | `scope` is one space-separated string and includes something this receiver grants (`read`); absent means nothing was granted |
| `claim.authorization_details` | POLICY | draft -06 section 4.4.1 | Not present: this receiver refuses Rich Authorization Requests for now |
| `claim.tenant` | OPTIONAL | draft -06 sections 3.1, 6.1 | `tenant`, if present, is a string (the tester registers single-tenant issuers) |
| `claim.act` | OPTIONAL | draft -06 section 9.10; RFC 8693 section 4.1 | `act`, if present, is an object with a `sub` |
| `claim.sub_id` | OPTIONAL | draft -06 section 3.2; RFC 9493 | `sub_id`, if present, is an object with a `format` (the tester resolves users by `sub` only) |
| `claim.cnf` | POLICY | draft -06 section 9.11.1.2 | Not present: this receiver doesn't take sender-constrained ID-JAGs |
| `claim.email_or_aud_sub` | RECOMMENDED | draft -06 section 3.1 | `email` or `aud_sub` is present, so a receiver can find or create the user |
| `claim.auth_time`, `claim.acr`, `claim.amr` | OPTIONAL | draft -06 section 3.1; OpenID Connect Core | If present: a NumericDate, a string, an array of strings |
| `receiver.parse` | MUST | this receiver | The receiver's own parser (`parseIdJag`, `src/core/jwt.ts`) accepts the header and claims, so the report can't say "every rule passed" on a token the receiver refuses for its shape |

Next to the rules, each report shows the receiver's own decision: the published `idJagGrant()` (`src/receiver/grant.ts`),
which redeemed or refused the ID-JAG, with its reason.

**In a run of the whole flow: your IdP's answer to the token exchange.** The tester asks for an ID-JAG with
`audience` this receiver's issuer, `resource` its `/mcp`, the scope you chose, and the ID token from your sign-in. Then
the ID-JAG's own rules follow, as above.

| Rule | Level | Source | What it checks |
|---|---|---|---|
| `exchange.status` | MUST | draft -06 section 4.3.4; RFC 8693 section 2.2.1; RFC 6749 section 5.1 | A 200 with a JSON object, sent as `application/json`; any other status, or an error sent with HTTP 200, fails with your IdP's error, and nothing else is checked |
| `exchange.issued_token_type` | MUST | draft -06 section 4.3.4 | `issued_token_type` is `urn:ietf:params:oauth:token-type:id-jag` |
| `exchange.token_type` | MUST | draft -06 section 4.3.4; RFC 8693 section 2.2.1 | `token_type` is `N_A` (any case, as RFC 6749 section 5.1 allows) |
| `exchange.access_token` | MUST | draft -06 section 4.3.4 | `access_token` holds the ID-JAG |
| `exchange.scope` | MUST | draft -06 sections 4.3.3, 4.3.4; RFC 6749 section 5.1 | `scope`, if present, is the ID-JAG's `scope` (an empty one says none was granted); if absent, the ID-JAG's scope is the one requested (it is REQUIRED when they differ) |
| `exchange.expires_in` | RECOMMENDED; MUST be a positive whole number when present | draft -06 section 4.3.4; RFC 6749 section 5.1 | `expires_in` is present, a positive whole number, and within 5 s of the ID-JAG's `exp` minus `iat` |
| `exchange.refresh_token` | SHOULD | draft -06 section 4.3.4; RFC 8693 section 2.2.1 | No `refresh_token` (SHOULD NOT be used) |
| `exchange.no_store` | MUST | draft -06 section 4.3.4; RFC 6749 section 5.1 | `Cache-Control: no-store` |
| `exchange.resource_echo` | MUST; OPTIONAL with no resource requested | draft -06 section 4.3.3 | Each resource in the ID-JAG is one the tester sent, exactly as sent |
| `exchange.no_secret` | POLICY | this tester | Reported only when it fails: the ID-JAG repeats your IdP client's secret or a token from the run in its header or claims. The tester then doesn't redeem it, so the ID-JAG's own rules aren't checked and a pending registration stays pending |
| `exchange.refresh_subject` | OPTIONAL | draft -06 sections 4.3, 4.3.2 | If you ask: whether your IdP issues an ID-JAG for a refresh token as the subject, as information |

**In a run, if you ask: requests your IdP must or should refuse.** Each is a token exchange with one thing wrong,
sent only after your IdP issued an ID-JAG for the correct request and only for a confirmed registration (so they go
only to an IdP whose key signed an ID-JAG here). Accepting one fails where the draft says MUST, and is a warn where it
says SHOULD. A refusal with another error code fails where the draft names the code for that case, and is a warn where
it only profiles one (section 4.3.4.3: "Any OAuth error code MAY be returned"). An answer of HTTP 429 or 5xx isn't
graded: the probe shows as skipped, since a rate limit or a server error says nothing about the request. An OAuth
error sent with HTTP 200 is a refusal with the wrong status (RFC 6749 section 5.2), so at best a warn.

| Rule | Level | Source | The request | Expected |
|---|---|---|---|---|
| `probe.no_client_auth` | MUST | draft -06 section 4.3.3 | No client authentication | `invalid_client` |
| `probe.two_audiences` | MUST | draft -06 section 4.3.3 | Two `audience` values | `invalid_request` |
| `probe.unknown_audience` | MUST | draft -06 section 4.3.3 | An `audience` no IdP has a trust relationship with | `invalid_target` |
| `probe.resource_not_governed` | SHOULD | draft -06 section 4.3.3 | A `resource` the tester doesn't govern | `invalid_target`; accepting it is a warn, refusing it with another code fails (it grants none of the resources asked for) |
| `probe.access_token_as_id_token` | MUST | draft -06 sections 4.3.3, 4.3.4.3 | The sign-in's access token as the subject token, said to be an ID token (skipped if it is the ID token) | refused; `invalid_request` profiled |
| `probe.id_jag_as_id_token` | MUST | draft -06 sections 4.3.3, 4.3.4.3 | The ID-JAG your IdP just issued as the subject token, said to be an ID token | refused; `invalid_request` profiled |
| `probe.wrong_subject_type` | MUST | draft -06 sections 4.3.3, 4.3.4.3 | The ID token, said to be a SAML 2.0 assertion | refused; `invalid_request` profiled |

### What it doesn't check

A pasted ID-JAG shows only what a receiver can see: the ID-JAG, and your metadata and keys. A run of the whole flow
also sees your IdP's side of the exchange (section 4.3.3), within the rules above. Not checked even then: an ID token
issued to another client, or expired, as the subject token; SAML assertions as the subject token;
`authorization_details`; `actor_token`; DPoP; client authentication other than a client secret; `Pragma: no-cache` on
the answer, which RFC 6749 section 5.1 also asks for (HTTP caches go by `Cache-Control`, and RFC 9111 section 5.4
deprecates `Pragma`). Nor does the list above claim to cover every MUST in the draft.

## How to use it

1. **Sign in with GitHub or GitLab** (gitlab.com). The account must be at least 30 days old.
2. **Register your issuer.** Enter your issuer identifier exactly as your ID-JAGs' `iss`. The tester reads your
   metadata and JWKS and shows the results. You get a client here, valid until your sign-in ends (24 hours after you
   signed in). The registration starts **pending**.
3. **Have your IdP mint an ID-JAG** with the values the registration page shows, each with a copy button (or all at
   once, as JSON): `aud` this receiver's issuer (`<tester>/api/auth`), `client_id` the client id you got here (not
   your IdP's own), `scope` `read`, and optionally `resource` `<tester>/mcp`, with the header `typ`
   `oauth-id-jag+jwt`.
4. **Paste it into "Check an ID-JAG"** and press Check. The tester redeems it with your client here, through the same
   token endpoint anyone would use, and adds the report to your results page.

   The first ID-JAG signed with a key from your issuer's published JWKS, with your issuer as `iss` and this client as
   `client_id`, **confirms** the registration: proof that you run the issuer. It is then redeemed as usual. Until
   then, others may register the same issuer too, and the first to confirm holds it while the registration lasts.
   So nobody can hold an issuer they don't run, unless the issuer signs ID-JAGs for anyone who asks (an open
   playground IdP); then anyone can confirm it.
5. **Read the report** at `<tester>/results`: every rule, and the receiver's own decision.

**Or run the whole flow (recommended).** The tester plays the client, as an AI agent would. The page you see after
you register sets out these steps, and so does your results page until your first report (then the reports come
first, and "Test again" is below them):

1. **At your IdP, create a client for the tester** (an "application" in most admin consoles; or reuse one): redirect
   URI `<tester>/flow/callback`, the authorization code grant (scope `openid`, PKCE S256) and the token exchange
   allowed, and permission to get ID-JAGs for audience `<tester>/api/auth` and resource `<tester>/mcp`, with your
   registration's client id here as the ID-JAG's `client_id`. The page lists these values, each with a copy
   button.
2. **Enter that client's id and secret** under "Run the whole flow". Leave "How the client sends its secret" on
   Automatic: the tester uses what your IdP publishes in `token_endpoint_auth_methods_supported` (`client_secret_basic`
   when listed or when nothing is listed, as RFC 8414 section 2 says; else `client_secret_post`), and the page after
   Run says which. Choose a method only if the client is set up differently; one your IdP doesn't list stops the
   run before you sign in, and doesn't count. With `client_secret_basic` the id and secret are form-encoded, as RFC
   6749 section 2.3.1 says. Leave the scope as `read`.
   Two boxes add checks: the refusal checks (recommended: seven wrong requests, which may appear in your IdP's
   security logs), and a refresh token as the subject (optional, only if your IdP issues refresh tokens; the sign-in
   then asks for `offline_access`, with `prompt=consent`).
3. **Press Run, then Continue** to your IdP's sign-in, and sign in there as one of your IdP's own users, not with
   the GitHub or GitLab account you used for the tester. If you're already signed in at your IdP, it may only ask
   you to allow the tester's client (with `offline_access` too when you asked for a refresh token). Your IdP sends
   you back to the tester.
4. **The tester does the rest:** it exchanges the code for an ID token and verifies it (your JWKS, `iss`, `aud` your
   client, `azp` if present, the `nonce`, and `sub`, `exp` and `iat` present), asks your IdP for an ID-JAG by token
   exchange, checks the answer, and redeems the ID-JAG here as a pasted one (it can confirm the registration too).
   Then, if you asked, it sends the probes (once the registration is confirmed, which this run's ID-JAG may do) and
   tries the refresh token. One report on your results page holds the answer's rules, the probes', and the ID-JAG's,
   next to the receiver's decision.

A sign-in that doesn't complete (an error from your IdP, no ID token, one that doesn't verify) stops the run with a
message, and records nothing: that part is OpenID Connect, not ID-JAG. If your IdP refuses the token exchange, the
report shows the refusal, nothing reaches the receiver, and no probe is sent. If the tester itself keeps the ID-JAG
from the receiver (its limits, an ID-JAG too large for it, or a problem with your registration's client here), the
report still shows your IdP's answers, and says why.

**From your own code instead:** the registration page also shows the client secret, once, and how to redeem with it:

```sh
curl <tester>/api/auth/oauth2/token -u <client_id>:<client_secret> \
  -d grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer \
  -d assertion=<your ID-JAG>
```

Then you can call the MCP server at `<tester>/mcp` with the access token: `whoami` shows what the receiver made of
your ID-JAG, `checks` the latest reports. If your code sends the secret in the request body rather than HTTP Basic,
choose `client_secret_post` under "Advanced" when you register.

Your users never sign in here. Each subject your ID-JAGs name becomes a sandbox user of your registration only. The
`email` claim isn't stored; `sub` is, in the receiver's records.

## Limits

- **Registrations:**
  - one active at a time per account, two a day;
  - three a day from one address;
  - three a day across everyone.
- **One confirmed registration per issuer at a time** (see step 4).
- **Redemptions:**
  - 10 a minute per registration from one address, and 50 a day per registration;
  - 300 a day across everyone, after which redemptions stop until 00:00 UTC.

  Only requests your client authenticated count, so nobody else can use up your allowance.
- **Runs of the whole flow:** 10 a day per registration, and 100 a day across everyone; each counts when it starts.
  A run waits 10 minutes for your sign-in, and its redemption counts as one.
- **Requests:** 30 a minute from one address, to any page.
- **The tester closes itself** after a run of server errors, until an operator reopens it. An operator watches it
  and can close it, end a registration, or block an account or network that abuses it.

## Privacy

The tester keeps what it needs to show you your results and to keep it open without being abused, in three layers.

**About you, for 24 hours at most:**
- your public login and when your account was created (for the 30-day rule);
- your provider's account id;
- your sign-in, which lasts 24 hours. A registration ends when your sign-in does, and everything about you is deleted
  within minutes after both have ended.

**Never stored:**
- the email of your GitHub or GitLab account (a made-up address that receives no mail stands in);
- your picture;
- your provider's tokens;
- in a run, your IdP's ID token, access token and refresh token;
- your IP address;
- your browser's user agent.

GitHub is asked only for `read:user`, GitLab for `read_user`.

**About your IdP, while the registration lasts:**
- its metadata report, its keys, and the client here, including the client secret, encrypted (AES-GCM, under a key
  derived from the deployment's own secret) so that "Check an ID-JAG" can redeem with it
  (`examples/workers/tester/src/seal.ts`);
- the sandbox users;
- each redemption's report and the receiver's logs of it.

Reports quote parts of your IdP's answers and ID-JAGs, such as error descriptions, scopes and an actor's id. The
receiver's records keep each ID-JAG's id, issuer, subject (`sub`), audience, scopes and actor, and why it was refused.
These can include a test user's details, such as an email address used as `sub`. If a value repeats your IdP client's
secret or a token from the run, the tester hides it, or doesn't redeem the ID-JAG. It can miss a piece shorter than 16
characters, a piece of a token used as the user's id, a secret shorter than 8, or one that was altered
(`examples/workers/tester/src/secrets.ts`).

**About a run of the whole flow, until your IdP sends you back, and at most 15 minutes:** your IdP client's secret
and the run's PKCE verifier, both encrypted the same way; your IdP client's id, the token endpoint, the scope, the
run's nonce, and a hash of its `state`. They are deleted when your IdP sends you back, or with "Delete my data now";
a run nobody comes back to expires after 10 minutes and is deleted within the next 5. Enter the secret again for the
next run.

**An abuse record, for 7 days, that isn't about you as a person.** It holds fingerprints (keyed hashes) of the
account, the address and its network: the same account always gives the same fingerprint, but a fingerprint can't
be turned back into the account or the address. With them it keeps:
- the account's age as a range;
- the IdP's host name;
- the counts of redemptions and refusals;
- how the registration ended.

The record also holds the account's and network's fingerprints under the blocklist's key (below), so that someone
caught abusing the tester can be blocked during those 7 days, even after their registration and their own data are
gone.

The weekly fingerprint key is deleted two weeks after it was made; the blocklist key, once nothing is blocked and
no abuse record uses it. Until then the fingerprints count as pseudonymous data: whoever holds the key could check
whether a given account made one. They are kept to enforce the daily limits and to spot abuse. Once a key is
deleted, and the restore history below has dropped it too (30 days), nobody, the operator included, can tell whose
its fingerprints were.

**A blocklist, for 30 days, only for accounts and networks caught abusing the tester.** It holds fingerprints under
the blocklist key.

**Delete my data now:** a button on your results page, which works even while the tester is closed. It ends your
registration and deletes everything about you and your IdP at once, your sign-in included. Only the abuse record
remains, for the rest of its 7 days: it holds no login, email or address, and the limits and the blocklist must
still work.

**Cloudflare** (its pages as read on 2026-11-07):
- **Request logs.** Cloudflare's [Workers pricing page](https://developers.cloudflare.com/workers/platform/pricing/)
  gives Workers Logs a retention of "7 Days" on the Workers Paid plan. The tester writes only its own log lines
  there: registration ids, IdP host names, and when it closes or ends a registration; never logins or addresses
  (`console.log` calls in `examples/workers/tester/src/index.ts`). Cloudflare's automatic per-request logs are
  turned off (`"invocation_logs": false` in its `wrangler.jsonc`).
- **Database restore history.** Cloudflare's [D1 Time Travel page](https://developers.cloudflare.com/d1/reference/time-travel/)
  says: "You do not need to enable Time Travel. It is always on." and "You can restore a database back to a point
  in time up to 30 days in the past (Workers Paid plan) or 7 days (Workers Free plan)." The page offers no way to
  turn it off or shorten it. So anything deleted from the tester's database can still be restored from that history
  for up to 30 days, by the operator only. The tester never stores the email of your GitHub or GitLab
  account, a provider token or an address, so that history holds nothing more about you than this page lists.

Nothing is shared or used for anything else. The site shows your results only to you. The services involved see
what they always see: GitHub or GitLab, your sign-in; Cloudflare, your request and its bot check (Turnstile).

Test data only: use test users, never real ones. There is no uptime promise.

## Running your own

The tester is an example Worker: [`examples/workers/tester`](../examples/workers/tester). It needs:
- a D1 database;
- a GitHub OAuth app (scope `read:user`) and, optionally, a GitLab one (scope `read_user`);
- a Turnstile widget;
- the three rate-limit bindings in its `wrangler.jsonc`;
- these secrets: `BETTER_AUTH_SECRET`, `GITHUB_CLIENT_SECRET`, `GITLAB_CLIENT_SECRET` (with GitLab),
  `TURNSTILE_SECRET_KEY`, and `ADMIN_STATS_KEY`, `ADMIN_CLOSE_KEY`, `ADMIN_OPEN_KEY`.

Each admin key must be at least 32 characters:
- **`ADMIN_STATS_KEY`** reads `/admin/stats`: counts, registration states and the abuse record (fingerprints, no
  personal data).
- **`ADMIN_CLOSE_KEY`** can close the tester (`POST /admin/close`), end one registration (`POST /admin/revoke`), or
  block a registration's account and/or network for 30 days and end it (`POST /admin/block`, by registration id,
  for 7 days after the registration was made). It can never reopen anything.
- **`ADMIN_OPEN_KEY`** reopens it (`POST /admin/open`).

Setting `TESTER_ENABLED` to anything but `true`, or `POST /admin/close`, closes everything except the home page,
`/admin`, signing out and "Delete my data now". Set `PUBLIC_ORIGIN` to the tester's address so that no other host name (such as its workers.dev one) is
served. Host the tester on its own domain, not a subdomain of a site with sign-ins of its own: its pages show what
testers' IdPs send, and browsers treat subdomains of one domain as the same site for cookies.
