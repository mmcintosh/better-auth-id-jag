# better-auth-id-jag

Let AI agents reach your users' tools **with the enterprise's say-so, not a fresh consent screen per app**. This package adds **Identity Assertion JWT Authorization Grants** (ID-JAG: the grant behind the draft's *Cross-App Access* (XAA) pattern and MCP's *Enterprise-Managed Authorization*) to [Better Auth](https://www.better-auth.com), on both sides of the exchange: **issue them** from your identity provider, and **accept them** at your MCP server's authorization server. Runs on **Cloudflare Workers** and **Node.js 22+**.

[![npm](https://img.shields.io/npm/v/better-auth-id-jag)](https://www.npmjs.com/package/better-auth-id-jag)
[![CI](https://github.com/mmcintosh/better-auth-id-jag/actions/workflows/ci.yml/badge.svg)](https://github.com/mmcintosh/better-auth-id-jag/actions/workflows/ci.yml)
[![Better Auth](https://img.shields.io/badge/better--auth-%E2%89%A51.7.16%20%3C1.8-black)](https://www.better-auth.com)
[![Runs on](https://img.shields.io/badge/runs%20on-Workers%20%7C%20Node%2022%2B-f38020)](#runtimes-and-databases)
[![ID-JAG](https://img.shields.io/badge/ID--JAG-draft--06-informational)](https://datatracker.ietf.org/doc/draft-ietf-oauth-identity-assertion-authz-grant/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/mmcintosh/better-auth-id-jag/badge)](https://scorecard.dev/viewer/?uri=github.com/mmcintosh/better-auth-id-jag)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/15294/badge)](https://www.bestpractices.dev/projects/15294)
[![CodeQL](https://github.com/mmcintosh/better-auth-id-jag/actions/workflows/codeql.yml/badge.svg)](https://github.com/mmcintosh/better-auth-id-jag/actions/workflows/codeql.yml)
[![Socket](https://socket.dev/api/badge/npm/package/better-auth-id-jag)](https://socket.dev/npm/package/better-auth-id-jag)

```
person ─sign in─▶ IdP ─ID token─▶ agent ─token exchange─▶ IdP ─ID-JAG─▶ agent ─jwt-bearer─▶ MCP AS ─access token─▶ agent ─▶ /mcp
                  └──────────── idJagIssuer() ────────────┘                    └────── idJagGrant() ──────┘
```

> [!WARNING]
> **Experimental: this implements a draft, not a finished standard.** ID-JAG is an IETF Internet-Draft, [draft-ietf-oauth-identity-assertion-authz-grant-06](https://datatracker.ietf.org/doc/draft-ietf-oauth-identity-assertion-authz-grant/06/), still being worked on in the OAuth working group, and MCP's Enterprise-Managed Authorization builds on it. Its claims, URNs and rules can still change, and while they do, a 0.x minor release follows them, even when that breaks your setup. 1.0 waits until the draft settles. The **issuer** (`idJagIssuer()`) is newer than the receiver, and experimental in its own right. Review it for your own threat model before you rely on it in production.

> **Unofficial community plugin.** This project isn't affiliated with or endorsed by Better Auth. Status: **0.x, before 1.0**. It implements [draft-ietf-oauth-identity-assertion-authz-grant-06](https://datatracker.ietf.org/doc/draft-ietf-oauth-identity-assertion-authz-grant/06/) (exported as `SUPPORTED_DRAFT`). [What is and isn't implemented](#conformance). Verified live against **Okta Cross App Access** and Okta's **xaa.dev** testers (OIDC and SAML), with the MCP clients **VS Code** and **Claude Code**, against **Keycloak 26.8** and node-oauth2-server in an interop suite that runs weekly in CI with Docker, and end to end with **better-auth-saml-idp 1.8.1** for SAML ([what exactly](#interoperability)). Building an ID-JAG issuer? [Test it against this receiver](#test-your-idp). Every design decision and its evidence is in [DECISIONS.md](DECISIONS.md); every change is in the [CHANGELOG](CHANGELOG.md).

As of 2026-11-12, listed on oauth.net's [Cross-App Access page](https://oauth.net/cross-app-access/): this package under SDKs and Libraries, and the [public tester](#test-your-idp) and [id-jag-check](https://github.com/marketplace/actions/id-jag-check) under Test Tools.

## Features

- **Both roles in one package**: `idJagIssuer()` turns a Better Auth IdP (on `@better-auth/oauth-provider`) into an ID-JAG issuer over RFC 8693 token exchange; `idJagGrant()` lets an MCP server's authorization server (on `mcp()` or `oauthProvider()`) redeem them over the RFC 7523 jwt-bearer grant. Use either alone with any other implementation of the draft.
- **Policy you control**: a code hook (`authorize`), a database registry of resource servers and policies with an admin API, or both, where **both must allow** and the narrower outcome wins: fewer scopes, shorter lifetime.
- **Three kinds of subject token**: an ID token this IdP issued, a refresh token it issued (the draft's MAY, which xaa.dev's tester and long-running agents use), or, experimentally, a SAML assertion from [better-auth-saml-idp](https://github.com/mmcintosh/better-auth-saml-idp), directly or through a refresh token as the draft's section 4.5 and MCP describe.
- **Blocks**: stop a user, a client, an audience or any combination from getting ID-JAGs, now or until a date, through the API; or block from a `jti` seen in the audit log.
- **Strict at the receiver**: `typ` must be `oauth-id-jag+jwt`; RS256, ES256 and EdDSA (`EdDSA` or `Ed25519`) only, no `HS*`, no `none`; `aud` compared exactly with the issuer identifier; the ID-JAG's `client_id` must be the authenticated client; lifetime capped at 900 s; **single use** enforced by a database unique key.
- **Generic refusals**: the error code tells the caller whether a new token can help (draft -06), and nothing more: one untrusted issuer looks like another, or like a bad signature (`invalid_grant`); an unknown user looks like a denied policy (`access_denied`). Only defects in what they sent themselves (a missing claim, a malformed JWT) are named; the real reason goes to the audit log.
- **Trusted issuers from three places**: in code, from the OIDC providers you already have in `@better-auth/sso` (opt-in), or from a table, each with optional client allow-lists and `tenant` pinning.
- **Subject resolution in a fixed order**: users your IdP provisioned over SCIM (when you link the issuer to a SCIM connection), else linked accounts, then (only if you allow it) email fallback for listed domains, then (only if you allow it) JIT provisioning from a verified email, with organization membership. A `resolveSubject` hook runs before all of it.
- **SCIM-provisioned users**: with `@better-auth/scim` at your app, ID-JAGs resolve to the users the IdP provisioned, and deprovisioning at the IdP stops the agent there too.
- **Agent delegation**: an `act` claim (RFC 8693, as Okta sends to name the AI agent) is accepted and carried into the access token, and the issuer can send one for the clients your policy says are agents.
- **Audit trail**: `onIssued`, `onRefreshIssued`, `onAccepted`, `onRefused` and `onAdminChanged` events, and an optional audit table with retention, including the provider's own client-authentication refusals.
- **Testing**: the suite runs on Node and in workerd with D1; property-based tests; and a weekly mutation run that fails CI when a security check can be removed without a test noticing.
- **A public tester for IdP builders**: register your ID-JAG issuer at [idjag-tester.infowall.net](https://idjag-tester.infowall.net), paste an ID-JAG it minted or let the tester run the whole flow as the client, and see every rule it passed or failed, each with its source in the draft or an RFC, beside this receiver's own decision; in a run, your IdP's answer to the token exchange too ([docs/test-your-idp.md](docs/test-your-idp.md)).
- **Runs where your app runs**: a Better Auth plugin, not a separate server. Only `fetch` and Web APIs; the receiver's single outbound request (JWKS and discovery) goes through a `fetch` you can replace, for example with a Workers service binding.

## Contents

[Install](#install) · [Quick start](#quick-start) · [Issuer](#issuer-idjagissuer) · [Receiver](#receiver-idjaggrant) · [Checking an ID-JAG](#checking-an-id-jag-checkidjag) · [Database tables](#database-tables) · [Audit events](#audit-events) · [Errors](#errors) · [What ID-JAG controls](#what-id-jag-controls-and-what-your-mcp-server-still-must) · [Conformance](#conformance) · [Interoperability](#interoperability) · [Test your IdP](#test-your-idp) · [Examples](#examples) · [Runtimes and databases](#runtimes-and-databases) · [Not yet](#not-yet) · [Security](#security) · [Development](#development)

## Install

```sh
npm install better-auth-id-jag
```

Requires Better Auth `>=1.7.16 <1.8.0` (1.7.16 fixed a set of security advisories; see the [CHANGELOG](CHANGELOG.md)), `@better-auth/core` and `@better-auth/oauth-provider` in the same range (peer dependencies), and Node.js 22 or later or Cloudflare Workers. Both sides need Better Auth's `jwt()` plugin. Optional peers, used only when you install them: `@better-auth/mcp`, `@better-auth/sso` and `@better-auth/scim` (same range) for the receiver, and `better-auth-saml-idp` `>=1.8.0` for SAML subject tokens. Better Auth 1.8 isn't supported yet; what will change for hosts on it is in [docs/versioning.md](docs/versioning.md#on-better-auth-18-once-it-is-supported).

**Install `better-auth` and every `@better-auth/*` package you use at one exact version, each named in your own `package.json`**: `@better-auth/core` and `@better-auth/oauth-provider`, and `@better-auth/mcp`, `@better-auth/sso` or `@better-auth/scim` when you use them. Each of those plugins requires a `better-auth` and `@better-auth/core` at least as new as itself (`@better-auth/oauth-provider` 1.7.25 requires `^1.7.25`), so one your package manager picks on its own can be newer than your `better-auth`: npm then stops with `ERESOLVE`, and pnpm installs a set this package can't load.

## Quick start

**At the identity provider**, where people sign in:

```ts
import { betterAuth } from "better-auth";
import { jwt } from "better-auth/plugins";
import { oauthProvider } from "@better-auth/oauth-provider";
import { idJagIssuer } from "better-auth-id-jag";

export const auth = betterAuth({
  // …
  plugins: [
    // RS256: the one algorithm draft -06 requires every receiver to accept (jwt()'s default is EdDSA).
    jwt({ jwks: { keyPairConfig: { alg: "RS256" } } }),
    oauthProvider({ loginPage: "/login", consentPage: "/consent" }),
    idJagIssuer({
      authorize: ({ audience, client }) =>
        audience === "https://mcp.example.com/api/auth"
          ? { decision: "allow", scopes: ["read"], clientIdAtResource: client.metadata?.clientIdAtResource as string }
          : { decision: "unknown_audience" }, // not ours: invalid_target (draft -06)
    }),
  ],
});
```

**At the MCP server's authorization server**, which turns an ID-JAG into an access token:

```ts
import { betterAuth } from "better-auth";
import { jwt } from "better-auth/plugins";
import { mcp } from "@better-auth/mcp";
import { idJagGrant } from "better-auth-id-jag";

export const auth = betterAuth({
  // …
  plugins: [
    jwt(),
    mcp({ loginPage: "/login", consentPage: "/consent", resource: "https://mcp.example.com/mcp", scopes: ["read"] }),
    idJagGrant({
      trustedIssuers: [
        { issuer: "https://idp.example.com/api/auth", jwksUri: "https://idp.example.com/api/auth/jwks" },
      ],
    }),
  ],
});
```

> **With `exactOptionalPropertyTypes`:** Better Auth's own `oauthProvider()` and `mcp()` plugin types don't compile under that setting (upstream, not this package). Cast them where you list your plugins (`mcp({ … }) as unknown as BetterAuthPlugin`), as this repository's tests do.

Then create the tables with your usual migration (`npx auth migrate`, or `npx auth generate` for Drizzle and Prisma), and the agent can run the flow:

1. Get an ID token (or a refresh token) for the user from the IdP, as any OAuth client does.
2. **Token exchange** at the IdP's token endpoint: `grant_type=urn:ietf:params:oauth:grant-type:token-exchange`, `requested_token_type=urn:ietf:params:oauth:token-type:id-jag`, `subject_token=<id token>`, `audience=<the MCP authorization server's issuer>`, and optionally `resource` and `scope`.
3. **jwt-bearer** at the MCP authorization server's token endpoint: `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`, `assertion=<the ID-JAG>`, authenticating with the client id *that* server issued it.
4. Call `/mcp` with the access token.

> [!IMPORTANT]
> **The audience is the authorization server's issuer, exactly as its metadata publishes it**, path included: the `issuer` field of `/.well-known/oauth-authorization-server/api/auth`, for example `https://mcp.example.com/api/auth`. Not the MCP resource, not the bare origin, not with a trailing slash. The receiver compares it exactly. In Okta, that is the value for the resource app's **Machine Assignments** tab, **Resource server access**, **Issuer URL** ([docs/okta.md](docs/okta.md) has the whole Okta setup).

## Issuer: `idJagIssuer()`

> **Experimental.** The issuer works and is tested, including against Keycloak and node-oauth2-server, but no production client has used it yet. Its options and admin API may change in a 0.x minor release. Better Auth 1.8 (outside the supported range `<1.8.0` today) adds its own token exchange on the same grant type: see [Another token exchange](#another-token-exchange) for running both, once 1.8 is supported. The handler is also exported as a plain function (`handleTokenExchange`). The receiver isn't affected.

Adds the token-exchange grant to `@better-auth/oauth-provider`'s token endpoint, advertises `identity_chaining_requested_token_types_supported` in its metadata (and `id_jag_signing_alg_values_supported` when it signs RS256), and signs ID-JAGs with the `jwt()` plugin's keys.

### Options

| Option | Default | |
|---|---|---|
| `authorize` | | Code policy: `(input) => { decision: "allow", scopes, … } \| { decision: "deny", reason?, stepUp? }`. See [Policy](#policy). |
| `registry` | | Database policy: `{ enabled, canManage?, cacheSeconds? }` (`cacheSeconds`: 60 by default, 0 to 3600). See [Registry and admin API](#registry-and-admin-api). |
| `blocks` | | `{ canManage? }`: who may manage [blocks](#blocks) over the API. Blocks are enforced either way. |
| `maxIdTokenAgeSeconds` | `3600` | The oldest ID token (by `iat`) accepted as a subject token, even when it hasn't expired. 60 to 86400. An older one is refused as `subject_token_expired`; exchange the refresh token instead. |
| `allowPublicClients` | `false` | Let a public client exchange without client authentication. Outside the draft: -06 section 4.3.3 says the IdP MUST authenticate the client. Turning it on logs a warning at startup. |
| `signingAlgorithm` | the `jwt()` plugin's | `"RS256"`, `"ES256"` or `"EdDSA"`; must be the jwt plugin's `keyPairConfig.alg` (or Better Auth's default) or one of its `keyPairConfigs` (checked at startup). With `keyPairConfig.alg` unset, Better Auth's own default is used (EdDSA through 1.7). Whatever key Better Auth then signs with must be one of those three: an ID-JAG with any other is never issued (a 500, with the key's algorithm in the server log). Draft -06 makes RS256 mandatory to implement, so set `"RS256"` for a receiver that accepts only RS256; the metadata then lists `id_jag_signing_alg_values_supported: ["RS256"]`. |
| `defaultLifetimeSeconds` | `300` | When no policy sets a lifetime. At most 900. |
| `allowLoopbackHttpAudiences` | `false` | Allow `http://` audiences on `localhost`, `127.0.0.1` and `[::1]`, for local development. Otherwise audiences are https. |
| `sweepIntervalSeconds` | `3600` | Seconds between opportunistic sweeps of expired rows, per isolate. `0` never sweeps. |
| `saml` | | Experimental: `{ subjectTokens?, refreshTokens? }`. See [SAML subject tokens](#saml-subject-tokens). |
| `otherTokenExchange` | | A token-exchange handler for the requests this plugin doesn't serve, such as Better Auth 1.8's own (once 1.8 is supported). See [Another token exchange](#another-token-exchange). |
| `events` | | `{ onIssued?, onRefreshIssued?, onAccepted?, onRefused?, onAdminChanged? }`. See [Audit events](#audit-events). |
| `auditLog` | | `{ retentionDays }` (1 to 3650): also write events to the `idJagAudit` table. |

Options are checked when the plugin starts: an unknown key, a misspelling or an out-of-range number stops it with a message naming each problem, rather than silently switching a check off.

### Policy

The `authorize` hook gets the user as the database has it now, the requesting client (`clientId`, `name`, `referenceId`, `metadata`), the `audience`, the `resource` and the `requestedScopes`, and what the subject token said (`tokenType`, `sub`, `auth_time`, `acr`, `amr`, `raw`). The ID-JAG carries `auth_time`, `acr` and `amr` exactly as the subject token said them: the issuer never derives them. From an ID token on Better Auth 1.7 that is always `acr: "0"` and no `amr`, because oauth-provider fixes them, and only a SAML Assertion's class can say more; on 1.8, once it is supported here (the peer range is `<1.8.0` today), it will be whatever oauth-provider's `authenticationContext.resolve` returned. A refresh token carries neither. See [How the person signed in](docs/security.md#how-the-person-signed-in). An allow returns:

| Field | |
|---|---|
| `scopes` | The most this policy allows, as scope tokens (RFC 6749 section 3.3: no spaces). The ID-JAG gets these ∩ the requested ones (when any were requested). A grant longer than the ID-JAG's `scope` claim holds (4096 characters, joined) is refused (`policy_denied`). |
| `resource` | Only when the client sent none; otherwise it must equal the one it sent. |
| `lifetimeSeconds` | At most 900. The shortest wins when several sources allow. |
| `clientIdAtResource` | The client's id **at the resource authorization server**, which is usually not its id here. Default: its id here. |
| `claims` | `{ email?: boolean, tenant?: string, act?: boolean \| { sub_profile?: string } }`: opt in to sending the user's email (only when verified), a tenant, and `act`. `act` names the requesting client as the actor (RFC 8693: `{ sub: <its client id here> }`, plus `sub_profile` if you give one: space-separated names of letters, digits, punctuation and symbols, e.g. Okta's `"ai_agent web_app"`), for clients that act for the user, such as AI agents. The receiver carries it into the access token, so the MCP server can treat agents differently from people. Only the `authorize` hook can set it. Tell agents apart by something only an administrator sets, not by metadata a client registers for itself (dynamic registration, a client ID metadata document): a client could otherwise drop the mark and lose the agent rules. |

A deny's `reason` goes to the audit log only, never to the caller, who gets the generic `access_denied`. For an audience you don't serve at all, return `{ decision: "unknown_audience" }` instead: the caller gets `invalid_target`, which tells it to change the request rather than ask for access (draft -06 section 4.3.3). Use it only for an audience you don't know, never for one this user or client may not use. In the same way, for a `resource` the audience doesn't govern, return `{ decision: "unknown_resource" }` (also `invalid_target`, which draft -06 section 4.3.3 requires). With the registry, both are `invalid_target` already. If the hook throws (its database is down, say), the caller gets HTTP 500 `server_error`, not a refusal: the failure is yours, and a new token wouldn't change the answer.

**Step-up** (draft -06 section 9.3). To tell the client the person must sign in again, for example because their second factor is older than the resource allows, deny with `stepUp`:

```ts
authorize: ({ subjectToken }) =>
  mfaIsRecent(subjectToken.auth_time)
    ? { decision: "allow", scopes: ["read"] }
    : { decision: "deny", reason: "mfa too old", stepUp: { maxAge: 300, uri: "https://idp.example.com/confirm", description: "Confirm it's you, then try again." } },
```

The client gets HTTP 400 `{ "error": "insufficient_user_authentication", "error_description": "Confirm it's you, then try again.", "error_uri": "https://idp.example.com/confirm", "max_age": 300 }`, RFC 9470's parameters (`acrValues` becomes `acr_values`). All four fields are optional; the description defaults to "The subject does not meet the authentication requirements." `description` is printable ASCII without `"` or `\` (at most 300 characters), `uri` an absolute https URL without credentials or a fragment; anything else is a malformed verdict (`policy_denied`). A step-up tells the client that this user got past identity and policy lookup, so return it only for that. An administrator's block, or a registry that refuses, still answers with the generic body: the hook runs after them. Whether the client shows the description or opens the link to the person is up to the client.

**The client has two ids.** The MCP server registers the agent and gives it its own client id; the ID-JAG's `client_id` must be that one, because the receiver checks it against the client that presents the ID-JAG. Keep the mapping somewhere the policy can read it, for example in the IdP client's metadata, as [the example](#examples) does.

### Registry and admin API

With `registry: { enabled: true, canManage }`, resource servers (`idJagResourceServer`) and policies (`idJagPolicy`) live in the database, and their admin API is mounted under `/id-jag/*` for users `canManage` returns exactly `true` for (a throw denies). Blocks have their own `blocks: { canManage }`, so they can be managed without the registry and by different people. The audit route (`/id-jag/audit`, with `auditLog`) is mounted with either and open to either. Every change emits `onAdminChanged` with the acting user.

```ts
import { createAuthClient } from "better-auth/client";
import { idJagIssuerClient } from "better-auth-id-jag/client";

const authClient = createAuthClient({ plugins: [idJagIssuerClient()] });

await authClient.idJag.resourceServers.create({ resourceServer: { audience, name, scopes } });
await authClient.idJag.policies.create({ policy: { resourceServerId, name, subjectKind, clientIds, scopes } });
await authClient.idJag.blocks.create({ block: { userId, clientId, audience, reason, expiresAt } });
await authClient.idJag.blocks.createFromJti({ jti, reason });
```

An audience can have at most 100 resource servers, and a resource server at most 1000 policies: past either bound, exchanges for it are refused (`policy_denied`) rather than decided on part of them.

With both `authorize` and `registry`, both must allow. Without a `canManage` its routes aren't mounted, but the tables are still read: blocks are checked on every exchange whether or not `blocks.canManage` is set.

### Blocks

A block (`idJagBlock`) refuses new ID-JAGs for a user, optionally narrowed to a client and an audience, until `expiresAt` or until it is deleted. `createFromJti` builds one from an ID-JAG this issuer minted: from its `jti` row while that lasts (until a few minutes after the token expires), then from its `id-jag.issued` audit row, so blocking from a `jti` seen in the audit log needs `auditLog`. The audit log keeps at most 300 characters of a value: when the ID-JAG's user, client or audience was longer, `createFromJti` from its audit row is refused (400), and the block is made with `userId`, `clientId` and `audience` instead. A block stops **issuance**: an ID-JAG already issued lives at most its lifetime (300 s by default), and an access token already issued by the receiver is the receiver's to revoke.

**What stops an exchange:** a ban, a block, an ID token older than `maxIdTokenAgeSeconds` (an hour by default), an ID token whose session has ended (only for clients whose ID tokens carry `sid`: those with `enable_end_session` or a back-channel logout URI), and revoking the refresh token at `/oauth2/revoke`. Signing out alone doesn't stop an ID token without `sid` (it works until the age cap), nor an `offline_access` refresh token (revoke it, or block the user).

### SAML subject tokens

> **Experimental.** This needs [better-auth-saml-idp](https://github.com/mmcintosh/better-auth-saml-idp) **≥ 1.8.0**, with token exchange turned on for the SP. It is unit-tested against a stub of that package's interface and verified end to end against the released 1.8.1 ([test/interop/saml-idp-e2e](test/interop/saml-idp-e2e/README.md)): both paths, replays, a tampered assertion and another client's attempt.

When people sign in to an agent through SAML, using your Better Auth server as the SAML IdP, the agent holds an Assertion. It can exchange that Assertion at your token endpoint (RFC 8693, `subject_token_type=urn:ietf:params:oauth:token-type:saml2`, the Assertion as base64url or padded base64). The SAML IdP does the verification:
- the Assertion carries its own signature;
- it was issued to the SP that is mapped to the authenticated client (`tokenExchange: { clientId }` on the SP);
- it is within its validity window;
- it hasn't been exchanged before (single use);
- the user and the session are still good.

The issuer then re-reads the user and applies bans and blocks.

```ts
betterAuth({
  plugins: [
    jwt(),
    oauthProvider({ /* … */ }),
    samlIdp({ /* … an SP with tokenExchange: { clientId } … */ }), // before idJagIssuer()
    idJagIssuer({
      authorize,
      saml: {
        subjectTokens: true,                     // (a) Assertion → ID-JAG
        refreshTokens: { scopes: ["openid", "offline_access", "profile", "email"] }, // (b) Assertion → refresh token
      },
    }),
  ],
});
```

- **(b) is what Okta and MCP's Enterprise-Managed Authorization use** (draft -06 section 4.5). The client sends `requested_token_type=urn:ietf:params:oauth:token-type:refresh_token`, `scope=openid offline_access …` and no `audience` or `resource`. It gets back `{ issued_token_type: …:refresh_token, access_token: <the refresh token>, token_type: "N_A", scope, expires_in }`, then exchanges that refresh token for ID-JAGs as usual. Only confidential clients that list `refresh_token` in their grant types can do this. The scopes must include `openid` and `offline_access` and stay within your list, the client's and the provider's. Bans and (user), (user, client) and (client) blocks apply. The ID-JAG policy runs later, when the refresh token is exchanged. Each refresh token issued emits `onRefreshIssued`.

  **It is an ordinary refresh token from your provider**, the same as one from a sign-in, and that is what the draft and Okta specify. At `grant_type=refresh_token` it yields your IdP's own access tokens and ID tokens (for the scopes it was issued with), until it expires or is revoked. No consent row is created: the SP's `tokenExchange` mapping in better-auth-saml-idp is the authorization. So keep `refreshTokens.scopes` to what the agent needs. The example above, which is also the default, allows `profile` and `email`, so that refresh token can read the user's profile and email at `/oauth2/userinfo`. A block stops its exchange for ID-JAGs, not its use at `grant_type=refresh_token`; revoke it at `/oauth2/revoke` to stop both.
- **(a)** exchanges the Assertion directly for an ID-JAG, through the same policy as an ID token. `auth_time` is its AuthnInstant and `acr` its AuthnContextClassRef.
- **Either way, an Assertion works once.** Exchanging it again is refused, and so is presenting it from another client. Any `saml` option makes startup fail unless better-auth-saml-idp's exchange capability is on the context, which means **install `samlIdp()` before `idJagIssuer()`**. Assertions are capped at 64 KiB of XML.

### Another token exchange

oauth-provider allows one handler per grant type, and this plugin registers the token-exchange grant. For later: this package supports Better Auth `<1.8.0` today. Better Auth 1.8 adds its own token exchange, `oauthTokenExchange()` (a user's access token for an access token to another of your APIs), which registers the same grant, so the two can't both be listed: startup fails. Keep this plugin's and hand it theirs:

```ts
import { oauthProvider, oauthTokenExchange } from "@better-auth/oauth-provider"; // 1.8
import { idJagIssuer, tokenExchangeFrom } from "better-auth-id-jag";

plugins: [
  jwt(),
  oauthProvider({ /* … */ }),
  idJagIssuer({ authorize, otherTokenExchange: tokenExchangeFrom(oauthTokenExchange()) }), // not oauthTokenExchange() itself
]
```

- **Who answers what.** `requested_token_type` = ID-JAG (or, with `saml.refreshTokens`, a refresh token) is this plugin's, as before. Any other value, or none, goes to `otherTokenExchange` unchanged, before this plugin checks or records anything: that handler authenticates, refuses and logs it. A repeated `requested_token_type` stays here and is refused. Without `otherTokenExchange`, nothing changes: other values are refused (`invalid_request`; audit reason `unsupported_requested_token_type`).
- **`tokenExchangeFrom(plugin)`** runs the plugin's `init` once against a stand-in and keeps the handler it registers. It throws if the plugin does anything that would be lost that way (endpoints, schema, hooks, other grants, metadata), so an upgrade of the other plugin can't silently drop part of it.
- Listing both plugins anyway stops startup with a message that says this. Any handler of the same shape works as `otherTokenExchange`, not only Better Auth's.

## Receiver: `idJagGrant()`

Adds the jwt-bearer grant to the host's token endpoint (`mcp()` or `oauthProvider()`) and advertises `authorization_grant_profiles_supported`. For each request it checks, in order:
1. the client authenticated, and is confidential;
2. the ID-JAG's format (`typ`, `alg`, a key reference: `kid`, or else an `x5t` / `x5t#S256` certificate thumbprint as PingFederate sends, required claims, refused claims, lifetime) and its time claims, which are checks a caller can make for itself, so they come before anything that depends on whom we trust;
3. that the issuer is trusted, looked up from the unverified `iss` before any key is fetched;
4. that it isn't self-issued, then the signature against the issuer's JWKS, then `aud`, exactly;
5. that `client_id` is the authenticated client, and that every resource in the ID-JAG's `resource` claim is one of ours (else `invalid_grant`: the ID-JAG wasn't issued for us, draft -06 section 4.4.1);
6. the resource the token is for: the one the request names (one at most, and it must be in the claim), else the claim's only one, else `defaultResource` or the only registered resource (`invalid_target` otherwise);
7. the scopes, which only narrow, decided before the subject so `no_scope` can't reveal whether a user exists; then the chosen resource must be one you registered (`invalid_target`), so a request for an unregistered resource can see `no_scope` first;
8. single use of `jti`;
9. the subject.

**Single use, deliberately.** Draft -06 section 4.4.4 lets a client re-present an unexpired ID-JAG for a new access token, and lets a resource authorization server instead "accept each ID-JAG only once by tracking its jti". This receiver accepts each ID-JAG **once**; a re-presented one is `invalid_grant`, which the draft tells the client to answer with a fresh ID-JAG. Keycloak and node-oauth2-server do the same (tested), and so does Authelia's library (from reading its source). A client that needs another access token gets a fresh ID-JAG from the IdP, which keeps revocation at the IdP. An ID-JAG is burnt at step 8 even when step 9 then refuses it, so a captured token can't be used to probe for users. The access token it issues is audience-restricted to the resource.

### Options

| Option | Default | |
|---|---|---|
| `trustedIssuers` | `[]` | Issuers configured in code. See [Trusted issuers](#trusted-issuers). |
| `sso` | `false` | `true` or `{ providerIds?, emailFallback?, jitProvisioning?, allowedClientIds? }`: also trust `@better-auth/sso`'s OIDC providers. |
| `trustedIssuerTable` | `false` | Also read trusted issuers from the `idJagTrustedIssuer` table (adds the table). |
| `resolveSubject` | | `(input) => { action: "link", userId } \| { action: "continue" } \| { action: "reject" }`. Runs before the default resolution. |
| `scim` | | `{ acquireActiveSCIMUserLink }`, imported from `@better-auth/scim`: needed when a trusted issuer has `scim`. See [SCIM-provisioned users](#scim-provisioned-users). |
| `defaultResource` | | The resource when neither the ID-JAG nor the request names one. Must be a registered resource. |
| `requireResourceClaim` | `false` | Refuse an ID-JAG without a `resource` claim. |
| `allowEmptyScope` | `false` | What to do when no scope can be granted. `false` refuses (`invalid_scope`), and `true` issues a token with no scope. `"when-absent"` issues one only when neither the ID-JAG nor the request names a scope, and still refuses scopes that are named and can't be granted. A resource with `allowedScopes` never gets such a token (`oauthProvider()` doesn't issue one), so it is still refused. The token is a signed-in user with no permissions, so turn this on only if your MCP server checks scopes (`requiredScopes` on `requireMcpAuth()`, or a check in each tool). |
| `allowPublicClients` | `false` | Accept a client without client authentication. Outside the draft: -06 section 4.4 says a request with neither client authentication nor a sender-constrained ID-JAG MUST be refused, and sender-constrained ID-JAGs aren't supported here. Logs a warning at startup when set. |
| `clockSkewSeconds` | `60` | Allowed skew on `iat`, `nbf` and `exp`, 0 to 300. |
| `maxLifetimeSeconds` | `900` | The longest `exp − iat` accepted. |
| `fetch` | the global `fetch` | The only fetch the receiver uses (JWKS and discovery). |
| `jwks` | | `{ timeoutMs: 5000, maxBytes: 65536, cacheTtlSeconds: 600, minRefetchIntervalSeconds: 60, maxStaleSeconds: 3600 }`. An unknown `kid` (or certificate thumbprint) refetches, at most once per interval. While the issuer's JWKS can't be fetched, cached keys keep working for at most `maxStaleSeconds` past their TTL, then every request is refused until a fetch succeeds. `cacheTtlSeconds + maxStaleSeconds` must be at least `minRefetchIntervalSeconds`, or there would be no keys between refetches (refused at startup). |
| `events`, `auditLog` | | As for the issuer. |

### Trusted issuers

```ts
idJagGrant({
  trustedIssuers: [
    {
      issuer: "https://acme.okta.com",         // the exact `iss`: Okta Cross App Access signs as the org itself
      jwksUri: "https://acme.okta.com/oauth2/v1/keys", // or discoveryUri (see below)
      allowedClientIds: ["agent-1"],          // only these clients may present its ID-JAGs
      organizationId: "org_acme",             // recorded, and where JIT puts new users
      jitRole: "member",
      emailFallback: { domains: ["acme.com"] },
      jitProvisioning: { trustEmailVerified: true },
    },
  ],
});
```

`issuer` and `tenant` (for multi-tenant IdPs) together identify an entry; listing one twice is a startup error. A multi-tenant IdP's `sub` is unique only within its tenant, so **each tenant of one issuer needs its own `accountProviderId`**: two entries for one issuer with different tenants (or one with a tenant and one without) that share it are a startup error, and table rows that do are refused (`untrusted_issuer`) until each has its own `ssoProviderId`. `jwksUri` and `discoveryUri` must be https; a discovery document's `issuer` must equal `issuer` exactly, and it must have a `jwks_uri`. An ID-JAG whose `iss` is this server itself is refused. Up to 1000 `ssoProvider` rows and 1000 enabled `idJagTrustedIssuer` rows are read for one issuer, all of them before the tenant and namespace checks; with more, the issuer is refused (`untrusted_issuer`).

**Okta:** Cross App Access ID-JAGs come from the org authorization server, so `iss` is `https://<org>.okta.com`, not a custom authorization server such as `/oauth2/default`, and its keys are at `https://<org>.okta.com/oauth2/v1/keys`. For discovery, use the org's `/.well-known/openid-configuration`: its `/.well-known/oauth-authorization-server` has no `jwks_uri` (checked 2026-10-14). The whole Okta setup, with the console values and what each refusal means: [docs/okta.md](docs/okta.md).

### Who the subject is

1. `resolveSubject`, if set, can link, reject, or continue.
2. With `scim` on the trust entry (after the `sub_id` rules, when the entry has `samlSubjects`): the user that SCIM connection provisioned with `externalId` = `sub`, while active. If there's none, the grant is refused, and steps 3–5 don't run, unless `scim.required` is `false`. See [SCIM-provisioned users](#scim-provisioned-users).
3. A linked account: `providerId` = `accountProviderId` (default `id-jag:<issuer>`), `accountId` = the ID-JAG's `sub`, compared exactly. `sub` is case-sensitive (RFC 7519 section 4.1.2): on a database whose collation ignores case or accents (MySQL's default), the account linked for `jose` is never taken for `José`.
4. Only if `emailFallback` lists the domain: a local user with that verified email, which is then linked. Only that exact address (Unicode-normalized, case ignored), even on a database whose collation ignores accents.
5. Only if `jitProvisioning` is on: a new user, from the `email` claim, marked verified only with `trustEmailVerified`, and linked. With `organizationId` and the organization plugin, they become a member with `jitRole`. If the membership can't be added or the account can't be linked, the new user is removed and the grant refused, so a retry can work.

Otherwise the grant is refused (`unknown_subject`). A banned user (the admin plugin) is refused too.

**To require MFA, do it in `resolveSubject`**: return `{ action: "reject" }` unless `claims.amr` includes `mfa` (or `claims.acr` is a class you trust). A missing `amr` or `acr`, or `acr: "0"`, means not proven, never done. The access token the receiver issues doesn't carry them, nor `auth_time`, so your MCP server can't check later. See [How the person signed in](docs/security.md#how-the-person-signed-in).

### SCIM-provisioned users

When the IdP provisions its users to your app over SCIM (Better Auth's [`@better-auth/scim`](https://www.better-auth.com/docs/plugins/scim) at your app, and, for a Better Auth IdP, [better-auth-scim-provisioning](https://github.com/mmcintosh/better-auth-scim-provisioning) there), the receiver can resolve ID-JAGs to those users. Deprovisioning at the IdP then stops the agent at your app too:

```ts
import { acquireActiveSCIMUserLink, scim } from "@better-auth/scim";

plugins: [
  scim({ connections: [{ id: "acme-idp", credentials: [{ type: "bearer", id: "acme", token: process.env.ACME_SCIM_TOKEN }] }] }),
  idJagGrant({
    scim: { acquireActiveSCIMUserLink },
    trustedIssuers: [{ issuer: "https://idp.acme.com/api/auth", jwksUri: "https://idp.acme.com/api/auth/jwks", scim: { connectionId: "acme-idp" } }],
  }),
],
```

- **The ID-JAG's `sub` is the SCIM `externalId`.** Our issuer's `sub` is the IdP's user id, which is better-auth-scim-provisioning's default `externalId`; a `mapUser` that changes `externalId` breaks the link. For Okta, its SCIM must send the Okta user id as `externalId`.
- **Only active users of that connection.** `acquireActiveSCIMUserLink` finds the user that this connection provisioned, while the SCIM user is active and the connection isn't decommissioned. It never falls back to the email, the userName or a deleted identity. A user deactivated, deleted or banned at the IdP (better-auth-scim-provisioning deactivates them) is refused, even with an ID-JAG issued before that. A banned local user is refused too.
- **Required by default.** With no active provisioned user, the grant is refused (`unknown_subject`), so a deprovisioned user can't come back through an older account link, the email fallback or JIT. `scim: { connectionId, required: false }` falls through to those steps instead, as a migration aid only: a deprovisioned user who is linked by `sub` is then still found. Users that `@better-auth/scim` creates have `emailVerified: false`, so the email fallback never matches them, and JIT refuses their email as taken. The email fallback and JIT also need the issuer to send `email` at all (our issuer: `claims: { email: true }` in the policy).
- **Needs a database with transactions.** The lookup runs in the adapter's transaction. It bumps the SCIM subject's revision, so a concurrent deprovisioning is detected, and so two lookups of the same user conflict with each other too: an agent redeeming several ID-JAGs for one user at once. Concurrent redemptions for the same user in one server process share a single lookup (a request that joins a lookup already running gets its answer, so a deprovisioning committed in that moment is seen by the next lookup, as with any request that arrived a moment earlier), and a conflict is retried from fresh state with a short random backoff, for up to 5 seconds, then refused. **Lookups of one user still commit one at a time** across processes (a limit of `@better-auth/scim`), so keep the auth server close to its database: about 2 lookups a second for one user with the database 45 ms away, hundreds next to it. It works on a database adapter with native transactions: a `pg` pool, a `mysql2` pool or a SQLite database given straight to Better Auth, or Drizzle, Prisma or Kysely (as `{ db, type }` or `{ dialect, type }`) with `transaction: true`. **Not on Cloudflare D1**: on an adapter without native transactions, every ID-JAG whose trust entry has `scim` is refused (`subject_unavailable`, with `required: false` too), and startup logs an error. `@better-auth/scim` 1.7.21 and later starts on such an adapter and answers its SCIM routes with 501; earlier versions don't start.
- **Provisioning is asynchronous, and the step fails closed.** A user whose SCIM create hasn't reached your app yet (just signed up, an email not yet verified, the SCIM target down and retrying) is refused, and a retry succeeds once it's delivered. Only users the IdP provisions to that target resolve: better-auth-scim-provisioning sends only users with a verified email by default (`requireVerifiedEmail`), and a target can be scoped to an organization or a list. Everyone else is refused, which is the point.
- **Your `resolveSubject` hook runs first.** A hook that returns `link` decides before the SCIM step, so it can bring back a user SCIM would refuse: that overrides `scim.required`. Its `trustedIssuer` says which entries have SCIM (`scimConnectionId`).
- **Access tokens already issued** live until they expire, as with every cutoff: see [What ID-JAG controls](#what-id-jag-controls-and-what-your-mcp-server-still-must). `@better-auth/scim` ends the user's sessions at your app when they're deprovisioned.
- **In the `idJagTrustedIssuer` table**, set the `scimConnectionId` column to the connection id; the `scimRequired` column is `required` (null means true). A row with `scimConnectionId` on a host that didn't pass `acquireActiveSCIMUserLink` is refused, not resolved some other way.
- **With `samlSubjects` on the same entry**, the `sub_id` rules come first: a missing `sub_id` with `requireSubId`, a malformed one or one from an unmapped SAML issuer is refused, even for a provisioned user. SCIM then resolves by `sub`.
- **On Cloudflare Workers, use Postgres through Hyperdrive, not D1.** Verified locally under `wrangler dev` (workerd), not yet against Hyperdrive in the cloud. With a Better Auth instance per request, set `advanced: { database: { validateSchema: false } }` (its background schema check would otherwise run on every request), and **create the auth database's Hyperdrive config with caching disabled** (`wrangler hyperdrive create … --caching-disabled`): with Hyperdrive's default query cache, a revoked Better Auth session stayed valid for about a minute in that test. The SCIM lookup itself isn't affected, since it runs in a transaction, which Hyperdrive doesn't cache.
- The `id-jag.accepted` event says how each user was found (`resolvedBy`: `"scim"`, `"account"`, `"email"`, `"jit"` or `"hook"`).

### SAML NameID subjects (`sub_id`)

When your users sign in through SAML (`@better-auth/sso`), the IdP can put the SAML NameID it would send you in the ID-JAG's `sub_id` (draft section 3.2, format `saml-nameid`). A static trust entry with `samlSubjects` then resolves users by that NameID instead of `sub`. The account key becomes `providerId` = the mapping's `accountProviderId` and `accountId` = the NameID. That is the same key `@better-auth/sso` stores for a SAML sign-in, so set `accountProviderId` to the sso SAML provider's `providerId`. This applies to steps 3–5 above. The hook still runs first. Mappings are only read from the trust entry that `iss` matched, so `sub_id.issuer` never makes an issuer trusted. A mapping matches when `issuer` is equal and `spNameQualifier` and `nameQualifier` are equal, with "not configured" meaning "must be absent". It also checks `nameIdFormats` if you list any. A malformed `sub_id`, a transient NameID, or one with no matching mapping is refused (`sub_id_rejected`, `invalid_grant`; a malformed one is `invalid_claim`, also `invalid_grant`), never resolved by `sub` instead. With `requireSubId: true`, an ID-JAG without a SAML `sub_id` is refused as well. Without `requireSubId`, such an ID-JAG falls back to `sub`. A trust entry without `samlSubjects` ignores `sub_id`. Each SAML namespace needs its own `accountProviderId`, so the same NameID from two IdP connections gives two users. JIT still needs an `email` claim, because Better Auth users have an email address. The `idJagTrustedIssuer` table has the same two settings, as a `samlSubjects` JSON column and a `requireSubId` column.

```ts
trustedIssuers: [{
  issuer: "https://acme.okta.com",
  jwksUri: "https://acme.okta.com/oauth2/v1/keys",
  samlSubjects: [{
    issuer: "http://www.okta.com/exk123",                 // the SAML IdP entity ID (sub_id.issuer)
    spNameQualifier: "https://mcp.example.com/saml/sp",   // omit if the IdP sends none
    nameIdFormats: ["urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"],
    accountProviderId: "acme-saml",                       // the @better-auth/sso SAML providerId
  }],
  requireSubId: true,
}],
```

## Checking an ID-JAG: `checkIdJag()`

The receiver stops at the first refusal. `checkIdJag` runs every rule that can be checked from the ID-JAG itself, the issuer's keys and the time, and reports them all, so an IdP builder sees everything wrong at once. It doesn't see the receiver's own state: whether the `jti` was used before, how the client authenticated, whether `iss` is the receiver itself, or who the subject is there. So it is a report, not a gate: the receiver's decision is what counts. It is pure (no network, no clock of its own), so you pass the issuer's keys and the time. The [public tester](docs/test-your-idp.md) reports with it, and so does [id-jag-check](https://github.com/mmcintosh/id-jag-check), a GitHub Action that runs these rules in your IdP's CI.

```ts
import { checkIdJag, checkIssuerMetadata } from "better-auth-id-jag";

const { results } = await checkIdJag(token, {
  issuer: "https://idp.example.com",            // iss must equal it exactly
  audience: "https://mcp.example.com/api/auth", // this receiver's issuer identifier
  resource: "https://mcp.example.com/mcp",
  grantableScopes: ["read", "write"],
  clientId: undefined,                          // the client that authenticated, when known
  jwks,                                         // the issuer's JWKS, or null: the signature rule is then skipped
  now: Math.floor(Date.now() / 1000),
});
for (const r of results) if (r.outcome === "fail") console.log(r.id, r.level, r.cite, r.message);
```

Each result has an `id` (such as `claim.client_id` or `signature`), a `level` (`MUST`, `SHOULD`, `RECOMMENDED`, `OPTIONAL`, or `POLICY` for this receiver's own choices, which the draft allows), its source (`cite`: a section of draft -06 or an RFC), an `outcome` (`pass`, `fail`, `warn`, `info` or `skip`) and a message. `checkIssuerMetadata({ issuer, source, metadata, jwks })` checks an IdP's metadata and keys the same way; its `blocking` lists the rules that would stop a receiver from using them.

`checkExchange` checks an IdP's answer to the token exchange that asks for an ID-JAG (draft -06 section 4.3.4), for code that plays the client: the status and JSON, `issued_token_type`, `token_type`, `scope`, `expires_in`, no `refresh_token`, `Cache-Control: no-store`, and each resource exactly as sent. It returns the ID-JAG, for `checkIdJag`, and for a refusal the IdP's OAuth error:

```ts
import { checkExchange } from "better-auth-id-jag";

const response = await fetch(tokenEndpoint, { method: "POST", headers, body: exchangeRequest });
const { results, idJag, error } = checkExchange({
  status: response.status,
  contentType: response.headers.get("content-type"),
  cacheControl: response.headers.get("cache-control"),
  body: await response.json().catch(() => undefined),
  requestedScope: "read",                                // the scope sent, if any
  requestedResources: ["https://mcp.example.com/mcp"],   // the resource values sent
});
```

Given arguments of the types they declare, none of the three throws, whatever the token, answer, metadata or keys contain. A rule's id, level and source are part of the API; its message wording isn't ([docs/versioning.md](docs/versioning.md)).

## Database tables

| Table | Side | When |
|---|---|---|
| `idJagJti` | both | Always: single use of each ID-JAG (the issuer records the ones it mints). **Needs a database that enforces UNIQUE**; the plugin warns at startup on an adapter that doesn't. |
| `idJagTrustedIssuer` | receiver | With `trustedIssuerTable: true`. |
| `idJagResourceServer`, `idJagPolicy` | issuer | With `registry`. |
| `idJagBlock` | issuer | Always. |
| `idJagAudit` | both | With `auditLog`. |

Generate them with `npx auth generate` or `npx auth migrate`. Expired `jti` and audit rows are swept opportunistically.

## Audit events

```ts
idJagIssuer({
  events: {
    onIssued: (e) => log("id-jag.issued", e),
    onRefused: (e) => log("id-jag.refused", e), // e.reason: the real reason code
    onAdminChanged: (e) => log("id-jag.admin", e),
  },
  auditLog: { retentionDays: 90 },
});
```

Events carry the `jti`, the issuer, subject, client, audience, resource and scopes, and, in issued and accepted events, the actor (`act`: `{ sub, sub_profile? }`) when the ID-JAG names one; never a token; every string a caller could have sent is made log-safe. Handlers observe and never gate: they run in the background, and a throw is logged and changes nothing. Refusals by the OAuth provider itself (a wrong client secret, a client not allowed the grant) reach `onRefused` too, while the provider's response goes out unchanged. A refusal of a caller that never authenticated goes to the handler but **not** to the table (`authenticated` is `true` only after client authentication succeeded), so nobody can grow your audit table at their own pace.

**On Workers, give Better Auth `waitUntil`**, or the audit writes are cancelled when the response is sent:

```ts
import { waitUntil } from "cloudflare:workers";

betterAuth({ advanced: { backgroundTasks: { handler: waitUntil } } /* … */ });
```

## Errors

Refusals are standard RFC 6749 / RFC 8693 error responses (`invalid_request`, `invalid_client`, `invalid_grant`, `unauthorized_client`, `invalid_scope`, `invalid_target`, `access_denied`, and `server_error` with HTTP 500), plus RFC 9470's `insufficient_user_authentication` for a step-up, with the codes draft -06 profiles, so the client knows what to do next:

- **Issuer:** a request without client authentication (no client secret, or no client at all) is `invalid_client`, HTTP 401. A subject token that failed validation (expired, malformed, issued to another client, revoked) is `invalid_request`: get a new one. More than one `audience`, an `authorization_details` parameter, or a DPoP proof (the issuer doesn't mint DPoP-bound ID-JAGs), is `invalid_request`. An audience with no resource server, or a resource it doesn't govern, is `invalid_target`, and so is an audience that isn't an https issuer identifier, or is this issuer itself. A valid subject token whose user or client isn't allowed (a policy deny, a block, a banned or deleted user, including behind a SAML Assertion) is `access_denied`: a new token won't help. Your `authorize` hook throwing, or the SAML verifier failing, is HTTP 500 `server_error`: try again later.
- **Receiver:** an ID-JAG that failed a check (issuer, signature, `aud`, `client_id`, times, a replay, a resource that isn't ours) is `invalid_grant`: get a new one. So is a SAML `sub_id` the trust entry can't use (draft -06 section 3.2.2), and a client outside a trust entry's `allowedClientIds` (deliberately: `access_denied` there would tell the caller the issuer is trusted). A valid ID-JAG whose subject isn't allowed here (unknown, rejected by your `resolveSubject`, banned) is `access_denied`. A failure on our side (a concurrent first use, a database error, your `resolveSubject` throwing, a JIT organization membership or account link that can't be made) stays `invalid_grant`, since a retry may help.

The `error_description` names the problem only when the caller sent it: a missing parameter, a malformed JWT, a wrong `typ`, an expired assertion. Every other refusal gets the generic description for its code, so an agent can't tell an unknown user from a denied policy, or one trust failure from another. The specific reason (`untrusted_issuer`, `bad_signature`, `wrong_audience`, `client_mismatch`, `replay`, `unknown_subject`, `policy_denied`, `blocked`, …) is in the `onRefused` event and the audit table. The full list is `REASONS` in [src/core/errors.ts](src/core/errors.ts).

## What ID-JAG controls, and what your MCP server still must

ID-JAG is **coarse-grained, enterprise-controlled access**: may this agent act for this user at this app, and with which scopes. The rest of an agent's permissions is layered on top, and most of it is your MCP server's job.

| Layer | Who decides | With this package |
|---|---|---|
| Which agents may act for which users at which apps | The IdP: its connections, assignments and user status, checked at every exchange | Our issuer: your `authorize` policy, the registry and blocks. Okta: its resource connections (verified live, [docs/interop.md](docs/interop.md)) |
| Which scopes the agent gets | The IdP grants them (Okta 2026.45.1 issued any scope asked for: [docs/interop.md](docs/interop.md#re-run-after-the-server-moved-2026-11-16)); the receiver keeps only the scopes in all of: the ID-JAG, the request, the client's and the resource's | The access token is audience-bound to the resource and carries only those scopes |
| Which tools a scope unlocks | **Your MCP server**: check the token's `scope` on every tool call (for example `read` for listing, `write` for changes) | This package never sees tool calls |
| Different rights for different users | The IdP's policies (per group); your app's roles | JIT can add new users to an organization with a role (`organizationId`, `jitRole`) |
| Which records | **Your app** | Rich Authorization Requests (`authorization_details`) are refused for now |
| Who is acting | The ID-JAG's `act` claim names the agent (Okta sends it) | Carried into the access token: log it, or allow agents less than people |
| Calls that need a person's approval | **Your MCP server**, or a gateway in front of it | This package never sees tool calls. What it offers is approval at issuance: your `authorize` policy can require a step-up before granting a scope, and `scopeExpirations` keeps that scope short-lived |

**How to refuse a tool call.** Answer HTTP 403 with `insufficient_scope` only when the token lacks the scope the tool
needs: that tells the client to get a token with it. For any other refusal (an agent that needs a person's approval, a
policy that says no) return an MCP tool result with `isError: true`, a sentence for the person, and
`structuredContent: { status, retryable }`, with a status such as `approval_required` or `policy_denied`. A 403 that names
a scope the token already has made VS Code and Claude Code sign in again for it and fetch more ID-JAGs
([docs/interop.md](docs/interop.md)), and Okta counts every ID-JAG against a limit of 250 per user, per resource app,
per month ([Okta](https://help.okta.com/oie/en-us/Content/Topics/apps/apps-config-xaa-connection.htm)).

**How fast a cutoff takes effect.** When the IdP stops an agent (a connection removed, a user unassigned or deactivated), it stops issuing ID-JAGs at once. An ID-JAG already issued lives at most its lifetime (300 s by default, 900 s at most) and works once. But an **access token already issued lives until it expires**: the provider's `accessTokenExpiresIn`, **an hour by default**. No refresh token is issued, so the agent then needs a new ID-JAG. For agents, set a short `accessTokenExpiresIn` on `mcp()` or `oauthProvider()`, and `scopeExpirations` (for example `{ write: "5m" }`) for the sensitive scopes.

[The example's "Layered permissions"](examples/workers/README.md#layered-permissions) does all of this on the deployed demo: write for some users only, a scope per tool with `insufficient_scope`, agents (any token with `act`: Okta's agents there, and the example IdP's own agent) allowed some writes and needing a person's approval for others, and tokens of 2 and 5 minutes, measured.

## Conformance

Against [draft-ietf-oauth-identity-assertion-authz-grant-06](https://datatracker.ietf.org/doc/draft-ietf-oauth-identity-assertion-authz-grant/06/) and, where it concerns the authorization server, MCP's [Enterprise-Managed Authorization](https://github.com/modelcontextprotocol/ext-auth/blob/main/specification/stable/enterprise-managed-authorization/2026-07-28/enterprise-managed-authorization.mdx) (its 2026-07-28 revision, which still references draft -04). ✅ implemented and tested · ⚠️ implemented, with a deliberate choice or limit · ❌ not implemented; a request that needs it is refused by name, never silently ignored.

**Issuer** (`idJagIssuer()`, experimental)

| | Draft | |
|---|---|---|
| ✅ | Section 4.3 Token exchange, `requested_token_type` id-jag | Any other requested type is refused (`invalid_request`), or handed to your `otherTokenExchange` when you set one; `refresh_token` for a SAML assertion is served with `saml.refreshTokens` (section 4.5). |
| ✅ | Section 4.3.3 Subject token: an ID token | Only one this IdP issued, for the authenticated client (`aud`), unexpired and at most `maxIdTokenAgeSeconds` old. Its `iss` may be this IdP's issuer as configured (`jwt.issuer`, or the base URL) or as its metadata publishes it, which Better Auth 1.8 signs with; the two differ only when the configured one isn't in normal form, such as with a trailing slash. |
| ✅ | Section 4.3.3 The subject token is of the type named | An access token, an ID-JAG or a refresh token sent as `subject_token_type=id_token` is refused (`invalid_request`). |
| ⚠️ | Sections 4.3.3 and 9.2 Subject token: a refresh token (MAY) | Only one this IdP issued to the authenticated client, unrevoked. The exchange doesn't consume, rotate or sender-constrain it, which section 9.2 says it SHOULD: it is oauth-provider's refresh token, which the client also uses for its own refreshes. Revoke it, or the user's sessions, to contain a leak. |
| ✅ | Sections 4.3 and 4.5 Subject token: a SAML 2.0 assertion | Experimental; with better-auth-saml-idp ≥ 1.8.0. Directly to an ID-JAG, or to a refresh token (section 4.5, MCP's SAML path). |
| ⚠️ | Section 4.3 `audience`, `resource`, `scope` | One audience and **at most one resource per request**: a second `resource` is `invalid_request` (the draft allows several, granting some or answering `invalid_target`). Scopes only narrow. |
| ❌ | Section 4.3.3 `authorization_details` (RFC 9396) in the request | Refused (`invalid_request`): the draft says the IdP MUST process it, so it is never ignored. |
| ❌ | Section 4.3 `actor_token` | Refused (`invalid_request`). |
| ✅ | Section 3.1 Claims: `iss`, `sub`, `aud`, `client_id`, `jti`, `exp`, `iat`, `resource`, `scope`, `auth_time`, `acr`, `amr`, `tenant` | `iss` is exactly the metadata's `issuer`; `client_id` is the client's id **at the resource** (policy-mapped). |
| ✅ | Section 3.1 `email` | Only when the policy opts in and the email is verified. |
| ⚠️ | Section 3.1 `act` (minting) | Outside the draft's rules (section 4.3 and section 9.10 define none for minting it): when the `authorize` hook asks for it (`claims.act`), the actor is the authenticated client, `{ sub: <its client id at this IdP>, sub_profile? }`, marked as an agent by your policy. That is a deliberate departure: section 9.10 says "the authenticated client identity is also not a substitute for actor identity", and here it is the actor. No `actor_token` is processed (it is refused). `client_id` stays the client's id at the resource. See [Policy](#policy). |
| ❌ | Section 3.1 `aud_sub`, `sub_id` (minting), `authorization_details` | Not minted. (`sub_id` minting is deferred until a resource server needs it.) |
| ✅ | Section 4.3.4 Response: `issued_token_type`, `token_type: N_A`, `expires_in`, `scope` | |
| ✅ | Sections 4.3.3 and 4.3.4.3 Error codes | A subject token that fails validation, or more than one `audience`: `invalid_request`. An audience with no resource server, or a resource it doesn't govern (the registry, or the hook's `unknown_audience` / `unknown_resource`): `invalid_target`. The hook throwing: HTTP 500 `server_error`. A valid request the user or client isn't allowed: `access_denied`. See [Errors](#errors). |
| ⚠️ | Section 5.2 `sub` for the resource authorization server | Always the user's id here. A pairwise client is refused as a requester; a resource authorization server registered here as a pairwise relying party would expect a different `sub` (not detected). |
| ✅ | Section 7.1 Metadata `identity_chaining_requested_token_types_supported` | |
| ✅ | Section 7.1 Metadata `id_jag_signing_alg_values_supported` (OPTIONAL) | Published, as `["RS256"]`, only when the issuer signs RS256: if present, the list MUST include RS256, and we sign with one algorithm. |
| ⚠️ | Section 3 RS256 mandatory to implement | Implemented (`signingAlgorithm: "RS256"`), but not the default: the default is the `jwt()` plugin's key (EdDSA through Better Auth 1.7), so an existing host's keys don't change. |
| ⚠️ | Section 4.3.3 Client authentication (MUST) | Required by default. `allowPublicClients` lets a public client exchange, which is outside the draft; a startup warning says so. |
| ✅ | Short lifetimes (section 3.1's examples use 5 minutes) | 300 s by default, 900 s at most. |
| ✅ | Section 9.3 Step-up (`insufficient_user_authentication`) | When the `authorize` hook denies with `stepUp`: `max_age`, `acr_values`, `error_description`, `error_uri` (RFC 9470). See [Policy](#policy). |
| ❌ | Section 9.11 DPoP and mTLS (`cnf`) sender-constrained ID-JAGs | Not minted. An ID-JAG request carrying a DPoP proof is refused (`invalid_request`), never answered with an unbound ID-JAG (section 9.11.1.1). Note that oauth-provider's metadata advertises `dpop_signing_alg_values_supported` for its own tokens, so a DPoP-capable client may try. A SAML assertion exchanged for a refresh token (`saml.refreshTokens`) goes through oauth-provider, which validates a DPoP proof and binds the refresh token; such a bound refresh token can't then be a subject token here. |

**Receiver** (`idJagGrant()`)

| | Draft | |
|---|---|---|
| ✅ | Section 4.4 jwt-bearer grant (RFC 7523) for `typ: oauth-id-jag+jwt` | Other assertions are refused (`invalid_grant`). This plugin owns the jwt-bearer grant on its host, so a host can't also run a plain RFC 7523 grant beside it. |
| ✅ | Section 4.4.1 `typ`, signature, `iss` trusted, `aud` = our issuer exactly (a single-element array allowed), `client_id` = the authenticated client, `exp`/`iat`/`nbf` | In the order shown under [Receiver](#receiver-idjaggrant); refusals that depend on trust are indistinguishable to the caller. |
| ✅ | Section 4.4.4 Re-presenting an ID-JAG | **Refused: single use**, by tracking `jti`, which section 4.4.4 allows (`invalid_grant`). Get a fresh ID-JAG from the IdP. |
| ✅ | Section 4.4.4 No refresh token | Never issued (`offline_access` is stripped), and no ID token. |
| ✅ | Section 4.4.1 `resource`, `scope` | Every resource in the claim must be one of ours, compared exactly (`invalid_grant`); the one the request picks must be in the claim (`invalid_target`); one resource per access token. Scopes intersect the ID-JAG's, the client's and the resource's; an ID-JAG without `scope` carries no granted scope (section 4.3.3), so it is refused (D-067) unless `allowEmptyScope` allows a token with no scope. |
| ✅ | MCP: the access token is audience-restricted to the MCP server | `aud` = the resource. |
| ✅ | Section 3.1 `act` | Accepted (shape-checked, at most 4 nested actors) and carried into the access token. |
| ✅ | Section 3.2 `sub_id` (`saml-nameid`) | Resolves users by SAML NameID when the trust entry maps it; never a source of trust (section 9.8). One it can't use (absent when required, another format, transient, unmapped) is `invalid_grant`, as section 3.2.2 requires. |
| ⚠️ | Section 3.1 `email` | Used only with `emailFallback` for listed domains (a verified local user) or JIT; never by default. |
| ⚠️ | Sections 3.1, 4.4.1 and 6.3 `tenant` | Enforced **when a trust entry pins it**: an entry without `tenant` accepts every tenant of that issuer, so pin it for a multi-tenant IdP (the draft's MUST). Each tenant of one issuer resolves subjects in its own account namespace (`accountProviderId`): two entries for one issuer and different tenants can't share one. |
| ✅ | Section 4.4.3 Error codes | A failed check (trust, signature, `aud`, `client_id`, replay, a foreign resource): one generic `invalid_grant`. A valid ID-JAG whose subject isn't allowed here: `access_denied`. A resource the request picks outside the claim: `invalid_target`. |
| ⚠️ | Section 3.1 `aud_tenant`, `aud_sub` | Ignored. Safe for a single-tenant resource authorization server; a host serving several tenants behind one issuer identifier doesn't scope subject resolution by `aud_tenant` (section 4.4.1). |
| ❌ | Section 4.4.1 `authorization_details` (RFC 9396) | Refused (`unsupported_claim`): the draft says a receiver MUST process it. |
| ❌ | Section 9.11 DPoP and mTLS (`cnf`), `jwt-dpop` grant | An ID-JAG with `cnf` is refused (`unsupported_claim`, `invalid_grant`), as section 9.11 requires for a confirmation method the server doesn't support. A DPoP proof on the request itself is checked by oauth-provider when the access token is issued, after the single-use and subject steps (so just-in-time provisioning may already have created the user): an invalid proof is `invalid_dpop_proof` and spends the ID-JAG; a valid one binds the access token (`cnf.jkt`). A test pins both. |
| ✅ | Section 9.4 Not self-issued | An ID-JAG whose `iss` is this server is refused. |
| ⚠️ | Section 4.4 Client authentication (MUST, absent a sender-constrained ID-JAG) | Required by default; a CIMD client counts only with `private_key_jwt`. `allowPublicClients` turns it off, which is outside the draft; a startup warning says so. |
| ✅ | Section 3 RS256 (MUST), ES256 (SHOULD) | Both accepted, and EdDSA. |
| ✅ | Section 7.2 Metadata `authorization_grant_profiles_supported`, jwt-bearer in `grant_types_supported` | |

## Interoperability

| Our side | Other side | Status |
|---|---|---|
| Issuer | Our receiver | ✅ Verified, in every CI run, on Node and in workerd |
| Issuer | Keycloak 26.8.0 (`identity-assertion-jwt`, experimental) | ✅ Verified; ES256, RS256 and EdDSA. Keycloak ignores `scope` and `resource` |
| Issuer | node-oauth2-server ([PR #462](https://github.com/node-oauth/node-oauth2-server/pull/462), unreleased) | ✅ Verified; ES256 and RS256 (no EdDSA there) |
| Issuer | Cloudflare [workers-oauth-provider](https://github.com/cloudflare/workers-oauth-provider) 1.2.4 (`enterpriseManagedAuthorization`, experimental) | ✅ Verified by hand, locally, and with the receiver deployed on `workers.dev` and on a custom domain for the ES256 flow and key changes; RS256, and ES256 when the receiver lists it in `algorithms` (its default is RS256 only); no EdDSA there. By default it refuses an ID-JAG that lives over 360 s (our issuer's default: 300 s) |
| **Okta Cross App Access** | Receiver on Workers + D1 | ✅ **Verified live**, RS256, with Okta's `act` carried into the access token; refresh-token subjects; Okta's connection, assignment and deactivation controls; our replay and `client_id` checks. Setup: [docs/okta.md](docs/okta.md) |
| **xaa.dev** (Okta's playground), OIDC and SAML | Receiver on Workers + D1 | ✅ **Verified live** with its resource-app tester through to an MCP `tools/call`; SAML users resolved by NameID (`sub_id`) |
| **MCPJam** (its Cross App Access debugger), OIDC and SAML | Receiver | ✅ Verified weekly: the whole flow to an MCP `initialize`, and each of its ten attacks refused with the matching reason |
| **identity-provider.net** (a stub IdP on xaa.rocks) | Receiver | ✅ Verified live, weekly: ID token and refresh token subjects; replay, another client id and an ML-DSA signature refused |
| **PingFederate** 13.1.3 | Receiver | ✅ Verified live: Ping names its key by `x5t` only, never `kid` (accepted since 0.4.0); `client_id` and a 5-minute lifetime are two settings on Ping's connection |
| **Oracle OCI IAM** | Receiver | ❌ Refused, by design (checked 2026-10-14): Oracle's ID-JAG had no `aud`, which the draft requires |
| **VS Code** 1.145.0 (MCP client) with Okta | Receiver on Workers + D1 | ✅ Verified live through to MCP `tools/call`, with Okta's `act` in the access token. VS Code redeems with `client_secret_post` and asks for every advertised scope |
| **Claude Code** 2.1.319 (MCP client) with the example IdP | Receiver on Workers + D1 | ✅ Verified live through to MCP `tools/call`. Claude Code asks the IdP for no scope, so this works where the IdP's policy grants scopes unasked |
| **Claude Code** 2.1.319 with Okta | Receiver on Workers + D1 | ❌ Refused, correctly: Claude Code asks Okta for no scope, so Okta's ID-JAG has none, and an ID-JAG without `scope` grants nothing (draft -06 section 4.3.3) |
| better-auth-saml-idp 1.8.1 (SAML assertions) | Issuer → our receiver | ✅ Verified end to end: Assertion → refresh token → ID-JAG, and Assertion → ID-JAG |
| better-auth-scim-provisioning → `@better-auth/scim` (the versions in the lockfile) | Issuer → our receiver | ✅ Verified in every CI run (Node): users provisioned by the IdP resolve by SCIM; banned or deleted at the IdP, refused at the receiver, even with an earlier ID-JAG |
| Issuer / receiver | Authelia | ⏳ Not possible yet: no release ships ID-JAG (checked 2026-11-07: v4.39.28, the latest) |
| Receiver | Keycloak as issuer | ⏳ Not possible: Keycloak doesn't issue ID-JAGs |

Each row's date, version, how it was run (with the commands, for the tests in `test/interop/`) and the ways the other side differs are in [docs/interop.md](docs/interop.md). Nothing there is claimed from reading docs alone.

**Sign with ES256 or RS256** unless every receiver you target accepts EdDSA: Better Auth's `jwt()` defaults to EdDSA (1.7, and still in the 1.8 betas), and node-oauth2-server and Cloudflare's workers-oauth-provider, among others, refuse it. Setting `keyPairConfig.alg` makes the choice yours either way. Draft -06 makes RS256 the one algorithm every receiver must accept, so for a receiver you know nothing about, RS256 is the safe choice.

## Test your IdP

Building an ID-JAG issuer of your own? **[idjag-tester.infowall.net](https://idjag-tester.infowall.net)** is a public receiver running this package. Sign in with GitHub or GitLab, register your issuer, and paste an ID-JAG your IdP minted, or give the tester a client at your IdP and let it run the whole flow as the client: your sign-in there, the token exchange, and the redemption. It shows every rule the ID-JAG passed or failed, each with the section of draft -06 or the RFC it comes from, beside this receiver's own decision; in a run, also the rules for your IdP's answer and, if you ask, how it answers seven deliberately wrong requests. A registration, and everything personal, is deleted within a day; an anonymous abuse record of fingerprints lasts 7 days. The tester has its own help: [/help](https://idjag-tester.infowall.net/help) walks through each step with the deployment's own values, how to read a report and common problems, and the ⓘ beside each step links to its part; the same text is Markdown at [/help.md](https://idjag-tester.infowall.net/help.md), and [/llms.txt](https://idjag-tester.infowall.net/llms.txt) points an AI assistant at what to read. The rules, what it doesn't check, its limits and exactly what it keeps: [docs/test-your-idp.md](docs/test-your-idp.md). The tester is itself an example you can run: [examples/workers/tester](examples/workers/tester). To run the same rules in your IdP's CI, use the [id-jag-check](https://github.com/marketplace/actions/id-jag-check) GitHub Action.

## Examples

[examples/workers](examples/workers/README.md) has three Cloudflare Workers with D1. The first two are the whole flow: an **enterprise IdP** (`oauthProvider()` + `jwt()` + `idJagIssuer()`), an **MCP server** (`mcp()` + `jwt()` + `idJagGrant()`) with four tools (`whoami`, `list_notes`, `add_note`, `delete_note`), and `client.mjs`, which plays an AI agent or an app through every step and then shows a replay being refused. The IdP names the agent in `act`, and the MCP server lets an agent add a note but not delete one without a person's approval (refused as a tool error, not a 403), so the demo shows each layer of permissions. The MCP server checks tokens with `@better-auth/mcp`'s `requireMcpAuth`, so it needs Better Auth 1.7.25 or later (this package needs 1.7.16), and the IdP and the MCP server can each serve from one custom domain (`PUBLIC_ORIGIN`). It also covers the two Workers limits you'll meet (a Worker can't fetch another on the same account by URL, or itself), and how to point Okta Cross App Access at the MCP server. The third is the [public tester](#test-your-idp) (`examples/workers/tester`): the receiver behind GitHub and GitLab sign-in, with per-tester sandboxes, rate limits and a rule-by-rule report. The example IdP also issues ID-JAGs for the tester's run, only to clients registered for it, so you can try the whole flow against the tester.

## Runtimes and databases

The whole suite runs on Node.js (`node:sqlite`) and in workerd with D1, except the SCIM tests, which need a database with transactions (on D1, a test checks that the SCIM step is refused). CI runs it on Node 24 with Better Auth 1.7.16 and the latest 1.7.x, and on Node 22 with 1.7.16; a row on the newest Better Auth 1.8 (pre-releases included) fails when a 1.8 release breaks the suite, and isn't required for merging. CI also runs the database-sensitive behaviour on **PostgreSQL, MySQL, MongoDB, Drizzle (PostgreSQL and MySQL) and Prisma**: single use under concurrency, the sweeps, concurrent first use, and SCIM resolution (not MongoDB, which the matrix runs without transactions). The built package is checked as a strict TypeScript host would use it, under TypeScript 7 and 5.9, with publint and Are the Types Wrong. The receiver's single-use check relies on a UNIQUE constraint, so use a database adapter that enforces one (not Better Auth's memory adapter, which the plugin warns about at startup).

## Not yet

- **A later draft:** -06 expires on 2027-05-04. When a later one appears, [src/core/urns.ts](src/core/urns.ts) and this README will say which draft is implemented; a weekly CI job notices it.
- The rows marked ❌ in [Conformance](#conformance). A request that needs one is refused by name, not silently ignored.
- No admin API for trusted issuers yet: configure them in code, through `@better-auth/sso`, or in the table directly.
- SCIM-provisioned users on Cloudflare D1: the SCIM step needs a database with native transactions, and is refused without them.

## Security

- [docs/security.md](docs/security.md) has the threat model, what your app must configure, and the known limitations.
- [DECISIONS.md](DECISIONS.md) records every security-relevant decision, with its tests and mutation proofs.
- Each security check is mutation-tested: `scripts/mutate.py` removes it, and CI fails if no test notices. It runs weekly on `main`.
- All GitHub Actions are pinned by SHA, with least-privilege tokens, and the history is scanned with gitleaks. CodeQL runs on every push to main and every pull request, OpenSSF Scorecard on every push to main, and every dependency install in CI goes through Socket Firewall.
- Releases are published from CI with npm provenance, each with a CycloneDX SBOM on its GitHub release.

Please report vulnerabilities privately, as [SECURITY.md](SECURITY.md) describes, not in public issues. Versioning, the draft and Better Auth compatibility are in [docs/versioning.md](docs/versioning.md).

## Development

```bash
pnpm test            # Node + workerd (D1)
pnpm test:node       # one runtime only
pnpm test:workerd
pnpm typecheck
pnpm lint            # Biome
pnpm docs:check      # every relative link and #anchor in the Markdown docs
pnpm build           # dist + type declarations
pnpm pack:check      # the built package: strict host under TypeScript 7 and 5.9, publint, Are the Types Wrong
ADAPTER_DB=postgres ADAPTER_URL=postgres://… pnpm vitest run --project node test/adapters   # the adapter matrix
scripts/use-better-auth.sh latest-1.7   # run the suite against another Better Auth version
INTEROP_KEYCLOAK=1 pnpm vitest run test/interop/keycloak.test.ts   # needs Keycloak in Docker, see docs/interop.md
```

## Contributing

Contributions are welcome: bug reports, [interop reports](https://github.com/mmcintosh/better-auth-id-jag/issues/new?template=interop.yml) (especially "it works with X"), fixes and features. For anything significant, please open an issue first. See [CONTRIBUTING.md](CONTRIBUTING.md): security checks come with tests that fail without them, and are on the mutation lists. If the package is useful to you, a ⭐ on [GitHub](https://github.com/mmcintosh/better-auth-id-jag) helps others find it.

## License

MIT © Mark McIntosh

## Related

- [id-jag-check](https://github.com/mmcintosh/id-jag-check): a GitHub Action for your IdP's CI that checks the ID-JAGs it issues, rule by rule, with this package's `checkIdJag` and `checkIssuerMetadata`. On the [GitHub Marketplace](https://github.com/marketplace/actions/id-jag-check).
- [better-auth-saml-idp](https://github.com/mmcintosh/better-auth-saml-idp): your Better Auth server as a SAML 2.0 identity provider.
- [better-auth-scim-provisioning](https://github.com/mmcintosh/better-auth-scim-provisioning): provision users to the apps they sign in to, over SCIM 2.0, Google Workspace, Microsoft Entra ID and webhooks.
