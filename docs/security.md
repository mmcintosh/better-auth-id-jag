# Security

What this package defends against, what it needs from your app to do so, and what it doesn't do. The evidence for each control (the tests and mutation checks that keep it in place) is in [DECISIONS.md](../DECISIONS.md). To report a vulnerability, see [SECURITY.md](../SECURITY.md).

An ID-JAG is a bearer credential: whoever holds one, and can authenticate as the client it names, gets an access token for the user it names. Both sides are built to keep that window small and the decision with the enterprise.

## Host configuration

Things the plugins can't enforce on their own. Each startup warning below is worth treating as an error outside development.

- **A database that enforces UNIQUE.** Single use of each ID-JAG is a unique key on `idJagJti`: the INSERT is the check. Better Auth's memory adapter doesn't enforce it, and the plugin warns at startup. Use SQLite, D1, PostgreSQL, MySQL or another adapter that does.
- **The issuer needs `jwt()`, with local keys.** ID tokens and ID-JAGs are signed with the jwt plugin's keys and verified with the keys in your database, with no outbound request. The plugin refuses to start with `oauthProvider({ disableJwtPlugin: true })` (HS256 under each client's secret) or with remote keys (`jwt.sign`, `jwks.remoteUrl`).
- **Sign with ES256 or RS256** unless every receiver you target accepts EdDSA (`jwt()`'s default through Better Auth 1.7). Draft -06 makes RS256 mandatory to implement, so RS256 is the safe choice for a receiver you don't know. This is interop, not security, but a receiver that refuses your algorithm fails closed.
- **Configure a policy.** With neither `authorize` nor `registry`, every token exchange is refused (`no_policy`), and the plugin warns at startup.
- **Configure trusted issuers.** With none, every ID-JAG is refused, and the plugin warns at startup. With `sso: true` but no sso plugin, no sso provider is trusted (also a warning).
- **Restrict `canManage`.** The registry API (`registry.canManage`) decides who gets ID-JAGs for what, and the blocks API (`blocks.canManage`) who is cut off; either also reads the audit log. Each must return exactly `true`; give them to administrators only.
- **On Workers, give Better Auth `waitUntil`** (`advanced.backgroundTasks`). Without it, audit rows and event handlers are cut off when the response is sent.
- **Pin `tenant` for a multi-tenant IdP.** A trust entry without `tenant` accepts ID-JAGs from every tenant of that issuer (draft -06 section 4.4.1 says a receiver MUST check it). With `emailFallback` or JIT on such an entry, another tenant's administrators could set any email address, and draft -06 section 9.8 says to rely on email only from a tenant you trust as authoritative for it: pin the tenant whose domains you listed.
- **One `accountProviderId` per issuer.** Two trust entries for different issuers may share one on purpose (an IdP that changed its issuer URL), but then a `sub` from either links to the same local user. The receiver logs a warning at startup when static entries do; table rows aren't checked, so give each row its own unless you mean it.
- **Keep the audience exact.** Configure the receiver's issuer identifier, and enter it at the IdP (Okta's resource app: Machine Assignments, Resource server access, Issuer URL; your registry; your policy), exactly as `/.well-known/oauth-authorization-server` publishes it, path included.
- **Don't take "how they signed in" on faith.** See the next section.

## How the person signed in

An ID-JAG may carry `auth_time`, `acr` and `amr`. Both plugins pass them along and neither checks them, so they are only as honest as whoever first stated them.

- **The issuer copies, never derives.** They come from the subject token unchanged, and the `authorize` hook sees the same values.
  - **From an ID token:** on Better Auth 1.7, oauth-provider always writes `acr: "0"` and no `amr`, and strips both from `customIdTokenClaims`, so these ID-JAGs never claim MFA, even after a real second factor. On 1.8, oauth-provider's `authenticationContext.resolve` can state them, and the ID-JAG then says exactly what your resolver returned (D-056): it is only as honest as the resolver. Without a resolver, 1.8 behaves as 1.7.
  - **From a refresh token:** no `acr` or `amr`. 1.7 doesn't store them; 1.8 stores them on the refresh token, but this package doesn't read them yet, so these ID-JAGs never claim MFA.
  - **From a SAML Assertion (experimental):** `acr` is the Assertion's AuthnContextClassRef, as better-auth-saml-idp's `authnContext` set it; no `amr`. On 1.7 this is the one path that can claim MFA.
  - **A value the ID-JAG can't carry** (an empty value, a control character, more than 32 `amr` entries) refuses the subject token (`invalid_subject_token`); it is never dropped or changed.
- **At the SAML IdP, state only what the session did.** Derive the class from the session's own record of a second factor (for example, when it was completed and whether that is recent enough), not from the user's settings such as "has MFA set up". Use the same marker your access rules check, so the class can never claim more than they did. Systems downstream trust it as stated: Microsoft 365, with `federatedIdpMfaBehavior: acceptIfMfaDoneByFederatedIdp`, skips its own MFA when the class is `http://schemas.microsoft.com/claims/multipleauthn`, both with per-user MFA and with a Conditional Access "require MFA" policy (verified live, 2026-10-11).
- **When the IdP's users sign in upstream through Microsoft:** only a v1.0 ID token's `amr` says whether MFA happened (`["pwd","mfa"]` after it, `["pwd"]` without). A v2.0 token carries no `amr` or `acr`, even after a real second factor, and Microsoft's security defaults don't mean MFA happened. So "MFA done upstream" means a v1.0 token whose `amr` contains `mfa`, and anything else needs your own second factor.
- **A rule that requires MFA treats a missing value as not proven.** No `amr`, no `acr`, `acr: "0"` or a class you don't recognise is a refusal, never a pass. At the receiver, check in `resolveSubject` and return `{ action: "reject" }`: the access token the receiver issues doesn't carry `auth_time`, `acr` or `amr` (oauth-provider strips them from access tokens, even when a grant passes them), so your MCP server can't check later. At the issuer, check in `authorize`.

```ts
idJagGrant({
  resolveSubject: ({ claims }) =>
    claims.amr?.includes("mfa") ? { action: "continue" } : { action: "reject" },
});
```

## What the package enforces

### Both sides

| Threat | Control |
|---|---|
| A misconfiguration silently switching a check off | Options are validated at startup; an unknown key or an out-of-range value stops the plugin, naming each problem. |
| Failing open | No policy, no trusted issuer, no matching resource server, an empty key set, a fetch error: each is a refusal, never "allow" (S1). |
| A token of another kind accepted as an ID-JAG | `typ` must be `oauth-id-jag+jwt` (S2), compared as a media type: case-insensitively, with `application/` optional (RFC 7515 section 4.1.9); the issuer also refuses a `typ`'d token offered as an ID token. |
| Algorithm confusion | RS256, ES256 and EdDSA (`EdDSA` or `Ed25519`) only. No `HS*`, no `none` (S4). |
| Oversized or hostile input | Tokens longer than any real ID-JAG are refused before decoding (S9); JWKS and discovery bodies are capped in size and time, and fuzzed. |
| Long-lived credentials | ID-JAG lifetime: 300 s by default, never more than 900 s, at both ends (S7). |
| Probing users and policies | A refusal's description names the defect only when the caller sent it (a missing claim, a malformed token). Trust, keys, users, policy and blocks get the generic description for their code; the real reason goes to the audit log (S8). The code itself tells two groups apart, as draft -06 profiles them (D-059): a token that failed a check (`invalid_grant`; `invalid_request` for a subject token at the issuer) and a valid token whose user or client isn't allowed (`access_denied`). Within each group every reason looks the same. An authenticated client of the issuer also learns which audiences have a resource server (`invalid_target` for the others), as -06 requires. The one exception is chosen by the host: an `authorize` hook that denies with `stepUp` sends `insufficient_user_authentication` and its parameters (D-043). |
| Log injection and a growing audit table | Every caller-supplied string is made log-safe; refusals of a caller that never authenticated reach your handler but not the table. |

### Issuer (`idJagIssuer()`)

| Threat | Control |
|---|---|
| Exchanging someone else's token | The subject token must be an ID token or refresh token **this IdP** issued, **to the client presenting it** (S6), verified with local keys only (S10). |
| Public clients holding ID-JAGs | Client authentication required on both sides, as draft -06 requires (sections 4.3.3 and 4.4). `allowPublicClients` turns it off, outside the draft (S5; a startup warning). |
| An agent reaching more than intended | Code policy, registry policy or both; with both, both must allow and the narrower result wins (scopes ∩, shortest lifetime). Audiences are https and normalised; ambiguous resource servers are refused, and there are no wildcard client ids. |
| A user who should have lost access | Banned users (the admin plugin) are refused. Blocks refuse new ID-JAGs by user, client and audience, at once. The user is re-read from the database at each exchange. |
| An old sign-in minting ID-JAGs for hours | An ID token usually names no session, and the provider's live 10 hours, so an ID token older than `maxIdTokenAgeSeconds` (by `iat`; an hour by default) is refused even before it expires. An ID token that carries `sid` is refused once that session is gone. A refresh token stops working as a subject token once it is revoked or rotated. |
| A sender-constrained request answered with a bearer ID-JAG | A request carrying a DPoP proof is refused (`invalid_request`, audit reason `dpop_unsupported`): the issuer doesn't mint sender-constrained ID-JAGs, and answering with an unbound one would drop the binding the client asked for. Draft -06 section 9.11.1.1 says the IdP must validate the proof and bind the ID-JAG to it (D-066). |
| Leaking an email the user didn't verify | `email` goes into the ID-JAG only when the policy opts in **and** the email is verified. |
| A SAML assertion exchanged by the wrong party, or twice (experimental) | better-auth-saml-idp verifies the assertion: its signature, that this IdP issued it, its validity window, and that it was issued to the SP mapped to **the client that authenticated** (never a `client_id` in the body). It consumes it on success, so each assertion works once; a refusal before the signature (tampering, the wrong client) doesn't consume it. The XML is capped at 64 KiB. |
| A SAML assertion turned into a long-lived credential (path (b), experimental) | Only for confidential clients that list `refresh_token`. The scopes must include `openid` and `offline_access`, within `saml.refreshTokens.scopes` (default `openid offline_access profile email`), the client's and the provider's. Bans and (user), (user, client) and (client) blocks apply. The result is an ordinary provider refresh token: see the limitations below. |

### Receiver (`idJagGrant()`)

| Threat | Control |
|---|---|
| Forged ID-JAGs | Only trusted issuers, matched by exact `iss` (and `tenant`; two tenants of one issuer never share an account namespace, so one tenant's `sub` can't reach another's users); signature checked against that issuer's JWKS. The header names the key by `kid`, or else by an `x5t` / `x5t#S256` certificate thumbprint matched only against that issuer's own keys; a key or certificate carried in the token (`jwk`, `jku`, `x5c`, `x5u`) is never used, and a published key whose `key_ops` lacks `verify` is skipped. An ID-JAG naming this server as its issuer is refused (`self_issued`, draft -06 section 9.4). |
| An ID-JAG meant for another server | `aud` must equal this server's issuer identifier exactly: not the resource, the bare origin, or with a trailing slash. |
| A stolen ID-JAG redeemed by another client | The ID-JAG's `client_id` must be the client that authenticated; per-issuer `allowedClientIds` narrow it further. |
| Replay | Each `jti` is redeemed once per issuer, enforced by a unique key (S3), tested under concurrency. |
| SSRF and slow-loris through JWKS fetching | The only outbound requests are JWKS and discovery of configured issuers, https only, through the `fetch` you choose, with redirects refused, a timeout, a size cap, a cache and a minimum refetch interval (S10). |
| Taking over a local account | Subjects resolve through linked accounts, matched on the exact `sub`: a database whose collation ignores case or accents can return `jose`'s account for `José`, which is never taken (D-068). Email matching is off unless you list domains (or, with sso, the provider's domain is verified), takes only a user who verified the address, and only that exact address (Unicode-normalized, case ignored): a database that ignores accents can return `jose@` for `josé@`, which is refused (D-064); JIT is off unless you turn it on, and marks a new user's email verified only with `trustEmailVerified`: on the trusted issuer's word, since the ID-JAG has no `email_verified` claim to read. JIT that can't add the organization membership, or link the account, deletes the new user and refuses (D-068). |
| A user deprovisioned at the IdP still reaching the app (with `scim`) | The user is the one the trust entry's SCIM connection provisioned with `externalId` = `sub`, found by `@better-auth/scim`'s `acquireActiveSCIMUserLink` only while the SCIM user is active and the connection live. None found is refused (required by default), so an older account link, the email fallback or JIT can't bring the user back; an ID-JAG issued before the deprovisioning is refused too. The lookup runs in the adapter's transaction and detects a concurrent lifecycle change. |
| A SAML NameID naming the wrong user (`sub_id`) | NameID mappings come only from the trust entry `iss` already matched, so `sub_id.issuer` never makes an issuer trusted (draft -06 section 9.8). Qualifiers must match exactly, absent meaning absent. A transient NameID, a malformed `sub_id` or one with no mapping is refused, never resolved by `sub` instead. |
| Claims the receiver can't honour | `authorization_details` and `cnf` are refused by name rather than ignored. |
| Scope escalation | The token gets only the scopes in all of: the ID-JAG, the request (when it names any), the client's registered scopes (when it has any) and the resource's; an empty intersection is `invalid_scope` unless `allowEmptyScope`. The token is audience-restricted to the resource. |

## Known limitations

- **What stops the issuer, and what doesn't.** A new exchange is refused after a ban, a block, once the ID token is older than `maxIdTokenAgeSeconds` (an hour by default), once the session an ID token's `sid` names has ended, and once the refresh token is revoked (`/oauth2/revoke`) or rotated. **Signing out is not on that list** for an ID token without `sid` (oauth-provider puts `sid` in only for clients with `enable_end_session` or a back-channel logout URI): it keeps working until the age cap. An `offline_access` refresh token outlives sign-out by design; revoke it, or block the user.
- **An ID-JAG already issued lives out its lifetime.** Nothing above reaches an ID-JAG already issued: it stays valid at its receiver for at most its lifetime (300 s by default, 900 s at most), and access tokens the receiver issued from it (JWTs) live until they expire. There's no ID-JAG revocation protocol. Keep lifetimes short, and revoke at the receiver if you need to.
- **Blocking from a `jti` needs the audit log after a few minutes.** The issued `jti` row is swept a few minutes after the token expires; after that, `createFromJti` finds the ID-JAG only in the audit table (`auditLog`, for its retention), and otherwise answers 404 saying so.
- **A refused grant can burn its `jti`.** The single-use INSERT comes before the subject and token steps, so a refusal after it (an unknown subject, a JIT failure, a refusal by `oauthProvider()` itself) uses the ID-JAG up, and the client asks the IdP for a new one. Refusals that depend only on the token and this server's configuration (such as a missing required `resource`) come earlier and don't burn it. `oauthProvider()` checks the resource only when it issues the token: a disabled resource, a client not linked to it, a scope that its database row doesn't allow, or (with `allowEmptyScope`) no scope for a resource that has `allowedScopes`, is refused then, with no token issued. With `jitProvisioning` a new user may already have been created; without it, the answer differs for a known and an unknown user, to a client that holds a valid ID-JAG for that user.
- **JIT is compensation, not a transaction.** Better Auth's adapters give no transaction that works on D1. If removing a half-provisioned user also fails, it's logged, and the leftover user has no linked account, so it's never accepted.
- **A path (b) refresh token is a full provider refresh token.** A SAML assertion exchanged for a refresh token (draft section 4.5) gets an ordinary refresh token, as the draft and Okta specify. Besides yielding ID-JAGs, it works at `grant_type=refresh_token` for this IdP's access and ID tokens within its scopes, with no consent row (the SP's `tokenExchange` mapping is the authorization). A block stops its exchange for ID-JAGs but not that use; revoke it at `/oauth2/revoke`. Keep `saml.refreshTokens.scopes` small.
- **SAML users without an email can't be JIT-provisioned** at the receiver, because Better Auth users need an email. Link them beforehand, or provision them over SCIM and use `scim`.
- **SCIM needs a database with transactions.** The `scim` step needs a database adapter with native transactions: a `pg` pool, a `mysql2` pool or a SQLite database given straight to Better Auth, or Drizzle, Prisma or Kysely (as `{ db, type }` or `{ dialect, type }`) with `transaction: true`; never Cloudflare D1. On a database adapter without native transactions it's refused (`subject_unavailable`, with `scim.required: false` too), because the lookup detects a concurrent deprovisioning only inside a real transaction, and startup logs an error. `@better-auth/scim` 1.7.21 and later starts on such an adapter and answers its SCIM routes with 501. `scim.required: false` is a migration aid: with it, a deprovisioned user who is still linked by `sub` is found.
- **Concurrent first use with different emails.** Concurrent first redemptions for one new subject converge on one user and one link, except when JIT runs concurrently with *different* `email` claims for the same `sub`, which can leave two users. Pre-existing duplicates are never deleted; the oldest link (by `createdAt`, then id) wins.
- **Other implementations differ.** Keycloak ignores the ID-JAG's `scope` and `resource`; node-oauth2-server doesn't read `resource`. A policy that narrows them at our issuer doesn't narrow those servers' tokens: see [interop](interop.md).
- **The draft is a draft.** It may still change claims and rules, and its security considerations may grow. See [versioning](versioning.md#the-draft).
- **Not in this version:** pairwise subject identifiers, sender-constrained ID-JAGs (`cnf`), Rich Authorization Requests, and an admin API for trusted issuers.
