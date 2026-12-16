# Versioning

This package follows [Semantic Versioning](https://semver.org). **Before 1.0**, a minor release (0.x.0) may break things, and every break is at the top of its [CHANGELOG](../CHANGELOG.md) entry with what to change; a patch release (0.x.y) never does. From 1.0: a **major** release for a change that could break your app or the other side of the exchange, a **minor** release for anything new, and a **patch** release for fixes.

## The draft

ID-JAG is an IETF draft: [draft-ietf-oauth-identity-assertion-authz-grant](https://datatracker.ietf.org/doc/draft-ietf-oauth-identity-assertion-authz-grant/). Each release implements one draft, named in `SUPPORTED_DRAFT` ([src/core/urns.ts](../src/core/urns.ts)), the README and the release notes. Today that's **-06** (from 0.6.0; 0.5.x implemented -04).

A new draft can rename a claim, a token type URN or a metadata field. When one does:

- the release that adopts it says so at the top of its notes, with what changes on the wire;
- where the change is in what the *other* side sends or accepts, the receiver accepts both forms for at least one minor release where that's safe, so an IdP and an MCP server don't have to upgrade on the same day; the issuer moves to the new form only when the main receivers (Okta, Keycloak) have;
- before 1.0, that release is a minor one; from 1.0, a change that drops an old form is a major one.

A security fix the draft requires is the exception: it ships in a patch release, even if it refuses something an earlier release accepted.

## What counts as the public API

A change to any of these that could break an app using them as documented counts as breaking:

- **The plugins and their options**: `idJagIssuer()`, `idJagGrant()` and `idJagIssuerClient()` (`better-auth-id-jag/client`); every option's name, what it accepts and its default. Unknown options are refused at startup, so a new option never changes what an existing configuration means.
- **What's on the wire**: the ID-JAG the issuer signs (its `typ`, its claims and their meaning), the token-exchange and jwt-bearer requests each side accepts, the metadata fields each side advertises, the claims the receiver adds to the access token (`idjag`, `act`), and the OAuth `error` codes in responses.
- **What's refused**: a check that refuses something today keeps refusing it. Loosening one (accepting something new) can come in a minor release, only by an opt-in option unless it's a draft requirement.
- **The admin API**: the `/id-jag/*` routes' paths, their parameters, what they return, and who may call them (`canManage`).
- **Audit events**: the five event types, their fields, and the reason codes in `REASONS` ([src/core/errors.ts](../src/core/errors.ts)). New fields and new reason codes can come in a minor release, so handlers should ignore what they don't know and give an unknown reason a `default` branch.
- **The database schema**: the tables (`idJagJti`, `idJagBlock`, and with their options `idJagTrustedIssuer`, `idJagResourceServer`, `idJagPolicy`, `idJagAudit`) and their columns. A new or changed column needs a migration, so from 1.0 it comes only in a major release, announced at the top of its notes with the migration; a table that exists only with a new option can come in a minor release, since turning the option on is when you migrate. The rows are internal: read them through the admin API and the events.
- **The exports** listed in [src/index.ts](../src/index.ts), with their types, and nothing else (pinned by `test/api/public-api.test.ts`):
  - the plugins, and composing them yourself: `idJagIssuer`, `idJagGrant`, `handleTokenExchange`, `handleIdJagGrant`, `createIssuerState`, `checkIssuerHost`, `idJagGrantExtension`, `resolveIssuerOptions`, `resolveReceiverOptions`, the plugin ids;
  - the tables: the schema builders and table names;
  - the protocol constants, defaults and limits (`SUPPORTED_DRAFT`, the token and grant types, the metadata fields, the algorithms, the lifetimes and clock skew);
  - the refusal reasons and events: `REASONS`, `AUDIT_EVENT_TYPES`, `ID_JAG_REGISTRY_ERROR_CODES` and the event types;
  - an ID-JAG toolkit: `parseIdJag`, `verifyIdJag`, `buildIdJag`, and the rule-by-rule checkers `checkIdJag`, `checkIssuerMetadata` and `checkExchange` with their types. A rule's id, level and source are part of the API; its message wording isn't;
  - the option and record types.

  Everything else under `src/` is internal and can change in any release; `package.json` exposes only `.` and `./client`, so nothing else can be imported. A new export can come in a minor release; removing one is breaking.

## What doesn't

- Log messages, and the text of `error_description` (its *code* is the API; the generic descriptions stay generic on purpose).
- The examples in `examples/`, which follow the next release.
- Behaviour that contradicts the documentation is a bug, and fixing it can come in any release.

## Better Auth versions

The peer range covers the Better Auth versions this release is tested with: `>=1.7.16 <1.8.0` for `better-auth`, `@better-auth/core` and `@better-auth/oauth-provider`, so far. CI runs the suite on 1.7.16 and the latest 1.7.x. The floor rises past a Better Auth security fix (0.5.0 raised it from 1.7.5: 1.7.7 fixed account-takeover advisories; 0.6.0 from 1.7.10: 1.7.16 fixed twelve advisories); that is a minor release, with the reason at the top of its notes. A new Better Auth minor (1.8) gets a release of this package that widens the range once it's tested, usually a minor one. Until then, npm will warn about the peer range. A weekly watch (`scripts/upstream-watch.mjs`) fails when 1.8.0 of `better-auth` or `@better-auth/oauth-provider` is released (CI's 1.8 row runs the pre-releases, and fails when one breaks the suite), and when the upstream changes this package tracks land (better-auth/better-auth#8023 and #11267; #9935 was closed unmerged, replaced by #11787, D-056).

### On Better Auth 1.8, once it is supported

This package isn't released for Better Auth 1.8 yet (the peer range stops at `<1.8.0`), but runs on its pre-releases in CI. Four of 1.8's changes affect hosts of this package, beyond Better Auth's own upgrade notes:

- **New columns.** 1.8's `@better-auth/oauth-provider` adds columns to its tables and refuses to start until they exist ("Database schema mismatch"). Run your usual migration (`npx auth migrate`, or `npx auth generate`) when you upgrade. The example Workers carry migrations that add them (`oauthResource.accessTokenFormat` from 1.8.0-beta.11 and `oauthClient.idTokenSignedResponseAlg` from 1.8.0-beta.13 are each in a migration of their own).
- **A client assertion's `aud` is the issuer alone.** 1.8 follows [RFC 10070](https://www.rfc-editor.org/info/rfc10070) by default: a client authenticating with `private_key_jwt` (at the issuer, or at the receiver, as CIMD clients do) must sign its assertion for the authorization server's issuer identifier, not the token endpoint URL; anything else is `invalid_client`. Better Auth's `assertionAudience: "issuer-or-endpoint"` accepts either.
- **The issuer identifier in tokens.** From 1.8.0-beta.11 oauth-provider puts the issuer it publishes in its metadata in the `iss` of its tokens, ID tokens included, where 1.7 puts `jwt.issuer` (or the base URL) as configured ([better-auth/better-auth#12714](https://github.com/better-auth/better-auth/pull/12714)). The two differ only when the configured one isn't in normal form: a trailing slash, an uppercase host or a default port. `idJagIssuer()` accepts either form in an ID token, and refuses either as an audience. If your code calls `verifyOwnIdToken` itself, pass the published one as `publishedIssuer` too; without it, only `issuer` is accepted.
- **`act` for pairwise clients.** The receiver carries the ID-JAG's `act` into the access token on 1.8 as on 1.7. When the client that redeems it is a pairwise client, 1.8 presents `act.sub` as a pairwise value unless its `sub_profile` is `service`, so an agent's id from the IdP reaches that client hashed; `sub_profile` itself (Okta's `ai_agent`, for example) is kept.

## Node.js and runtimes

Node.js 22 and later, and Cloudflare Workers, as tested in CI. Dropping a Node.js version that's still maintained comes only in a major release (from 1.0).
