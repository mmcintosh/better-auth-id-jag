# Interoperability

This page lists which other ID-JAG implementations our issuer (`idJagIssuer()`) and our receiver
(`idJagGrant()`) have been run against, and what happened. Each row is one of three things:

- **verified**: a test ran the whole flow against that implementation, with the date and version;
- **differs, because …**: the flow works, but the other side behaves differently in a way you should know;
- **not possible, because …**: there's nothing to test against yet, with the reason and links.

Nothing here is claimed from reading docs alone. Where a row says "verified", either the test is in
`test/interop/` and the commands to run it are below, or the row says it was run live or by hand and its section
says how.

Most dated rows were run against releases that implemented draft -04. Draft -06 (0.6.0) changes no claim or URN.
It changes some OAuth error codes (`access_denied`, `invalid_request`, `invalid_target` where `invalid_grant` was), adds
the IdP metadata field `id_jag_signing_alg_values_supported`, and makes the receiver refuse an ID-JAG whose `resource`
claim names anything that isn't ours (`foreign_resource`, D-060). So a row stays valid until a re-run says otherwise,
and these have been re-run on 0.6.0 or later: Okta and xaa.dev, by hand on 2026-11-06 and again on 2026-11-16 (on main at
`5b015e9`: 0.8.0 and the changes the CHANGELOG lists as unreleased); MCPJam, identity-provider.net, Keycloak
and node-oauth2-server, in the Interop workflow on 2026-11-07 against main at `8150f89` (0.6.0's code; run
42342544915), and weekly after against whatever main is then. VS Code was re-run on 0.6.0's code on 2026-11-07, and
the two Claude Code rows are new on 0.6.0; the PingFederate and Oracle rows predate 0.6.0.

## The matrix

| Our side | Other side | Status |
|---|---|---|
| Our issuer | Our receiver (`mcp()` host) | **Verified** 2026-10-06, this repository at `better-auth` 1.7.6, on Node 24.12 and in workerd. Runs in every CI build. |
| Our issuer | Keycloak receiver | **Verified** 2026-10-06, Keycloak 26.8.0 (`quay.io/keycloak/keycloak:26.8.0@sha256:b0f60d489d51c5d113390bdf5461d4c06e6051be026c05549f2e1e10ec352bcc`), feature `identity-assertion-jwt`. ES256, RS256 and EdDSA all accepted. **Differs:** Keycloak ignores the ID-JAG's `scope` and `resource` (see below). |
| Our issuer | Authelia receiver | **Not possible yet**, because no Authelia release or nightly includes ID-JAG support (see below). |
| Authelia issuer | Our receiver | **Not possible yet**, for the same reason. |
| Our issuer | node-oauth2-server receiver | **Verified** 2026-10-06 against the unreleased pull request [node-oauth/node-oauth2-server#462](https://github.com/node-oauth/node-oauth2-server/pull/462) at commit `0b7844f83f552d3acf50e13aca27f03c214fd825`. ES256 and RS256 accepted. **Differs:** EdDSA is refused (see below). |
| Our issuer | Cloudflare workers-oauth-provider receiver (`enterpriseManagedAuthorization`, experimental) | **Verified** 2026-11-12, by hand, against **1.2.4 from npm**, with this repository at `3dcae55` (0.7.1's `src/`): locally, and with the receiver deployed (on `workers.dev` and on a custom domain) for the ES256 flow and key changes. The example IdP's ID-JAG → Cloudflare's access token → its protected resource; replay and another client refused. RS256 and ES256 accepted. **Differs:** ES256 must be listed in the receiver's `algorithms` (its default is RS256 only), EdDSA is refused, by default an ID-JAG that lives over 360 s is refused, and its replay check is best effort across Cloudflare locations, by its own documentation (see below). |
| Microsoft Entra ID (issuer) | Our receiver | **Not possible yet**, because Entra doesn't issue ID-JAGs: its [release notes](https://learn.microsoft.com/en-us/entra/fundamentals/whats-new) don't mention them (checked 2026-10-10). `scripts/entra-watch.mjs` checks them weekly and fails at the first mention. Entra's on-behalf-of flow also uses the jwt-bearer grant but isn't ID-JAG: our receiver refuses its tokens (`typ`). |
| Our receiver | Keycloak issuer | **Not possible**, because Keycloak doesn't issue ID-JAGs. Its guide lists the issuer side as "Not Yet Implemented". |
| SAML IdP: better-auth-saml-idp (assertion exchange) → our issuer → our receiver | (both SAML paths) | **Verified** 2026-12-01 against **better-auth-saml-idp 1.8.1 from npm** on Better Auth 1.7.29: all 19 checks pass (`test/interop/saml-idp-e2e`). Before that 2026-11-29 against 1.8.0. First verified 2026-10-06 against 1.2.0 from npm (and before that its `feat/assertion-exchange` at `2d54cb4`). |
| better-auth-scim-provisioning 1.2.0 (IdP) → `@better-auth/scim` (this repository's version) + our receiver | (SCIM-provisioned users) | **Verified** 2026-10-10 in every CI run on Node (`test/interop/scim-provisioning.test.ts`): a user the IdP provisioned resolves by SCIM (`resolvedBy: "scim"`); banned or deleted at the IdP, the receiver refuses even an ID-JAG issued before. Also on Postgres, MySQL, Drizzle and Prisma (the adapter matrix). Not on D1: without native transactions the receiver refuses the SCIM step (and `@better-auth/scim` before 1.7.21 doesn't start). |
| Okta Cross App Access (issuer) | Our receiver (`mcp()` host on Workers) | **Verified live** 2026-10-06, an Okta Integrator Free Plan org (Okta 2026.09.1), our receiver deployed on Cloudflare Workers with D1. RS256 ID-JAG accepted; Okta's `act` claim (the AI agent) carried into the access token. **Found:** our receiver refused `act` until D-010 (see below). A second session the same day ran the lifecycle checks: a returning user, the refresh-token subject, replay, scope and audience refusals, the connection disabled, the user unassigned and deactivated (D-023, below). **Re-run** 2026-11-06 against the published **0.6.0** ([below](#re-run-on-the-published-060-2026-11-06)): ID token and refresh token as the subject, replay refused by our receiver, Okta's scope and audience refusals unchanged. **Re-run** 2026-11-16 (Okta 2026.45.1) after the server moved to a new address ([below](#re-run-after-the-server-moved-2026-11-16)): both subjects accepted. **Differs:** Okta issued an ID-JAG with whatever scope the agent asked for, whatever the connection allowed; only the receiver's own scope rule limited the access token. |
| VS Code 1.141.0, then 1.145.0 (MCP client) with Okta Cross App Access | Our receiver (`mcp()` host on Workers) | **Verified live** 2026-10-15, VS Code's enterprise-managed MCP authentication (preview): Okta sign-in → ID token → ID-JAG at Okta → our access token → MCP `initialize` and `tools/list` 200. **Differs:** VS Code redeems with `client_secret_post` and asks for every scope the server advertises (see below). **Re-run** 2026-11-07 on 0.6.0's code with VS Code 1.145.0 and Copilot Chat (agent mode): the access token had `read write` and Okta's `act`; MCP `tools/call` `whoami` and `list_notes` 200; `add_note` refused, as the demo then intended (agents only read; since #96 an agent may add notes and needs approval to delete one). |
| Claude Code 2.1.319 (MCP client) with Okta Cross App Access | Our receiver (`mcp()` host on Workers) | **Refused, correctly** (live 2026-11-06, on 0.6.0): Okta sign-in → ID token → ID-JAG at Okta → redeemed at our receiver, which refused it: `invalid_scope`, audit reason `no_scope`. Claude Code asks Okta for no scope, so Okta's ID-JAG has no `scope` claim, which means no scope was granted (draft -06 section 4.3.3; D-067). See below. |
| Claude Code 2.1.319 (MCP client) with the example IdP (`examples/workers/enterprise-idp`) | Our receiver (`mcp()` host on Workers) | **Verified live** 2026-11-07, on 0.6.0's code: sign-in at the IdP's page → ID token → ID-JAG with no `scope` requested, the IdP's policy granting `read write` → our access token → MCP `tools/call` `whoami` and `list_notes` 200; `add_note` refused (the demo then let agents only read; since #96 an agent may add notes). **Differs:** Claude Code asks for no scope and authenticates to the IdP two ways (see below). |
| xaa.dev playground IdP (Okta's), OIDC | Our receiver (`mcp()` host on Workers) | **Verified live** 2026-10-06 with xaa.dev's resource-app tester, "Use My Own Auth Server": sign-in → refresh token → ID-JAG at xaa.dev → our access token → MCP `tools/call` 200. **Differs:** the tester calls our token endpoint and MCP server from the browser (CORS) and authenticates with `client_secret_post` (see below). **Re-run** 2026-11-06 against the published **0.6.0**: 200 at every step, the returning user found by its link. **Re-run** 2026-11-16 after the server moved to a new address: the same. |
| xaa.dev playground IdP, SAML | Our receiver | **Verified live** 2026-10-06: SAML SSO → assertion → refresh token → ID-JAG with a SAML `sub_id` → our access token, the user resolved by NameID through `samlSubjects` → MCP `tools/call` 200 (see below). **Re-run** 2026-11-06 against the published **0.6.0**: the same, the same user. **Re-run** 2026-11-16 after the server moved to a new address: the same, the same user. |
| MCPJam's Cross App Access debugger (`@mcpjam/sdk` 9.3.0), OIDC and SAML | Our receiver (`mcp()` host over HTTP) | **Verified** 2026-10-14, weekly in the Interop workflow: MCPJam's ID-JAG → our access token → MCP `initialize`, and each of MCPJam's ten attacks refused with the matching reason, for an ID token and for a SAML `sub_id` (see below). |
| identity-provider.net ("ZipIdP", a stub IdP on xaa.rocks) | Our receiver | **Verified live** 2026-10-14, weekly in the Interop workflow: ID token and refresh token → ZipIdP's ID-JAG (RS256) → our access token; replay, another client id and an ML-DSA-signed ID-JAG refused (see below). |
| PingFederate 13.1.3 (issuer) | Our receiver | **Verified live** 2026-10-14, PingFederate in Docker (`pingidentity/pingfederate:13.1.3-latest`, a DevOps evaluation license), refresh-token subject: ID-JAG → our access token; replay refused. **Differs:** Ping names its signing key by `x5t` only, never `kid` (accepted since D-042); `client_id` and a 5-minute lifetime need two settings on the connection (see below). |
| Oracle OCI IAM identity domain (issuer) | Our receiver | **Refused, by design** (checked live 2026-10-14, a Free-type identity domain, Oracle's ID-JAG from 2026-10-09): Oracle's ID-JAG has **no `aud`**, which the draft requires, so our receiver refuses it (`missing_claim`). **Found:** Oracle's signing key lists `key_ops` `["wrapKey", "encrypt", "verify"]`, which WebCrypto won't import for RS256; our receiver returned a 500 until D-041 (see below). |

## Our issuer → our receiver

`test/interop/self.test.ts`, 5 tests, on both test runtimes. There are two separate Better Auth instances in one
process:

- **The IdP**, at `https://idp.example`: `oauthProvider()`, `jwt()` (ES256) and `idJagIssuer()`, with a code-hook policy.
- **The MCP server's authorization server**, at `https://mcp.example`: `mcp()`, `cimd()`, `jwt()` and `idJagGrant()`.
  It trusts the IdP through a static trusted issuer.

They talk only through `Request`s:

1. A user signs in at the IdP. The agent gets an ID token through `/oauth2/authorize` (PKCE) and the
   `authorization_code` grant.
2. The agent does a token exchange at the IdP, with `audience` = `https://mcp.example/api/auth` (the MCP
   authorization server's issuer) and `resource` = `https://mcp.example/mcp`.
3. The agent sends the jwt-bearer grant to the MCP authorization server. It authenticates with the client id
   *that server* issued it. The IdP's policy maps the agent's IdP client id to that id (`clientIdAtResource`).
4. The MCP authorization server fetches the IdP's `/jwks` through the receiver's `fetch` option, which is routed
   to the IdP's handler. That is the only outbound request.
5. `requireMcpAuth` accepts the access token for `https://mcp.example/mcp` and refuses it for another resource.

The tests also check what should be refused:

- the same ID-JAG redeemed twice (`replay`);
- an ID-JAG whose `client_id` is the agent's IdP client id (`client_mismatch`);
- `aud` set to the MCP resource, the bare origin, or the issuer with a trailing slash (`wrong_audience`);
- an ID-JAG signed by another instance at the same issuer URL (`bad_signature`);
- an audience the IdP's policy doesn't know (`unknown_audience`, `invalid_target`).

One more test covers JIT provisioning: a verified email, sent because the policy opted in, creates and links a
local user.

**Databases.** On Node, each host has its own in-memory SQLite. In workerd, a test file gets a single D1. Two hosts
sharing it would share the `user`, `jwks` and `oauthClient` tables, so the MCP server would sign with the IdP's key.
So in workerd the IdP runs on Better Auth's memory adapter, and the MCP host keeps the D1, because the receiver's
single-use check needs a database that enforces UNIQUE.

## Our issuer → Keycloak

`test/interop/keycloak.test.ts`, 9 tests, Node only. It is skipped unless `INTEROP_KEYCLOAK=1`.

Our IdP is served over real HTTP on `127.0.0.1` (Node's `http` module, `test/support/interop-http.ts`), so Keycloak
can fetch its JWKS. The test sets everything up through Keycloak's admin REST API, in a fresh realm per test:

- **The identity provider:** type `jwt-authorization-grant`, alias `better-auth`, with `config.issuer` = our issuer,
  `config.jwksUrl` = our `/api/auth/jwks`, `useJwksUrl`, `jwtAuthorizationGrantEnabled` and
  `jwtAuthorizationGrantMaxAllowedAssertionExpiration=300`. One test uses the guide's `oidc` broker type instead.
- **A confidential client** `agent-kc`, with the attributes `oauth2.jwt.authorization.grant.enabled=true` and
  `oauth2.jwt.authorization.grant.idp=better-auth`.
- **A user** with a federated identity link: `identityProvider=better-auth`, `userId` = our `sub`, which is our
  user id.

### Run it

```sh
docker run -d --name keycloak --network host \
  -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin \
  quay.io/keycloak/keycloak:26.8.0@sha256:b0f60d489d51c5d113390bdf5461d4c06e6051be026c05549f2e1e10ec352bcc \
  start-dev --http-port=18080 --features=identity-assertion-jwt
until curl -sf http://localhost:18080/realms/master >/dev/null; do sleep 2; done
INTEROP_KEYCLOAK=1 pnpm vitest run --project node test/interop/keycloak.test.ts
docker rm -f keycloak
```

`INTEROP_KEYCLOAK_URL` overrides `http://localhost:18080`. The container uses host networking because Keycloak has to
reach our IdP on loopback. Keycloak allows an `http` JWKS URL on loopback and private addresses under the default
`sslRequired=external`.

### Result (2026-10-06, Keycloak 26.8.0, Node 24.12.0, Docker 29.1.3)

All 9 passed. What Keycloak did:

| Case | Keycloak's answer |
|---|---|
| ID-JAG for a pre-linked subject (ES256) | 200, a Keycloak access token. `iss` = the realm, `sub` = the Keycloak user, `azp` = `agent-kc`, `aud` = `account`, `expires_in` 300, no refresh token. Keycloak fetched `GET /api/auth/jwks` from our IdP. |
| `aud` = the realm's token endpoint instead of its issuer | 200 |
| Identity provider configured as an `oidc` broker | 200 |
| RS256, EdDSA | 200 each |
| The same ID-JAG again | 400 `{"error":"invalid_grant","error_description":"Token reuse detected"}` |
| Subject not linked | 400 `{"error":"invalid_grant","error_description":"User not found"}` |
| `client_id` = the agent's id at the IdP | 400 `{"error":"invalid_grant","error_description":"client id in assertion : agent-at-the-idp and client id in request header/body : agent-kc"}` |
| `aud` = the realm issuer with a trailing slash | 400 `{"error":"invalid_grant","error_description":"Invalid token audience"}` |
| ID-JAG with `scope=read`, `resource=https://mcp.example/mcp`, plus `resource` on the request | 200, `scope` = `profile email`, `aud` = `account` |

### Where Keycloak differs

- **Keycloak ignores `scope` and `resource`.** Its token carries the client's default scopes, whatever the ID-JAG
  allowed. Its token endpoint reads only `assertion` and `scope` for this grant. A policy that narrows scopes at our
  issuer doesn't narrow Keycloak's token, so configure the Keycloak client's scopes to match.
- **`aud` has two accepted values:** the realm issuer, or the token endpoint. Our receiver accepts only its issuer
  identifier. Keycloak refuses an `aud` array with more than one value; our issuer always sends a single string.
- **Keycloak checks lifetime from `iat`.** It refuses an assertion older than
  `jwtAuthorizationGrantMaxAllowedAssertionExpiration` seconds (default 300), whatever `exp` says. Our issuer's
  default lifetime is 300 seconds. A policy that sets a longer one (up to 900) gets ID-JAGs that Keycloak refuses
  after 300.
- **Clock skew defaults to 0 on the OIDC broker type.** The setting is `allowedClockSkew`.
- **The subject must be pre-linked.** There is no JIT and no email matching for this grant. The user also needs no
  pending required actions, and either no consent requirement or consent already given.
- **`typ` must be exactly `oauth-id-jag+jwt`** for Keycloak's ID-JAG validator to run. Any other `typ` falls back to
  plain RFC 7523 validation, which doesn't check `client_id`. Our issuer always sends the exact value.
- **Error descriptions name the failing check** (as in the table above). Our receiver doesn't, by design (S8).
- **Our issuer's audiences are https only.** `allowLoopbackHttpAudiences: true` is what lets it mint for
  `http://localhost:18080/realms/…`. The test sets it.
- **Keycloak's guide is written against draft -01.** We implement -06 (0.5.x implemented -04). The claims Keycloak checks (`iss`, `sub`,
  `aud`, `client_id`, `jti`, `exp`, `iat`) are the same in both.

Keycloak's rules above are from its source at the 26.8.0 tag:
`services/src/main/java/org/keycloak/protocol/oidc/grants/JWTAuthorizationGrantType.java`,
`services/…/oidc/grants/IDJWTAuthorizationGrantValidator.java`,
`services/…/authentication/authenticators/client/AbstractBaseJWTValidator.java` and
`services/…/broker/jwtauthorizationgrant/JWTAuthorizationGrantConfig.java`. The feature is `IDENTITY_ASSERTION_JWT`
(experimental) in `common/src/main/java/org/keycloak/common/Profile.java`, first released in 26.7.0. Guide:
<https://www.keycloak.org/securing-apps/identity-assertion-jwt-authorization-grant>.

## Okta Cross App Access → our receiver

Live, by hand, against the example MCP server (`examples/workers/mcp-server`) deployed on Workers, with
`examples/workers/okta-agent.mjs` playing the AI agent:

1. The user signed in at Okta (authorization code + PKCE) to the agent's Okta app: an ID token.
2. The agent exchanged it at Okta's token endpoint (RFC 8693, `requested_token_type` id-jag,
   `audience` = our receiver's issuer, `resource` = our `/mcp`, `scope=read`). Okta checked the agent's
   resource connection and returned `issued_token_type` id-jag, `token_type` `N_A`, `expires_in` 300.
3. The agent redeemed the ID-JAG at our receiver with the client id and secret **our receiver issued**
   (Okta's model, D-004): an access token for `/mcp`.
4. The agent called the MCP server's tool with it: 200.

What Okta's ID-JAG carries:

| Header / claim | Value |
|---|---|
| `typ`, `alg`, `kid` | `oauth-id-jag+jwt`, `RS256`, a key from the org's `/oauth2/v1/keys` |
| `iss` | the Okta org itself (`https://<org>.okta.com`), not a custom authorization server |
| `aud` | exactly the issuer URL entered on the resource app's XAA settings (our `…/api/auth`) |
| `client_id` | the agent's client id **at our receiver**, as entered in Okta's resource connection |
| `sub`, `sub_profile` | the Okta user id, `user` |
| `resource`, `scope` | as configured on the connection (`…/mcp`, `read`), in that run |
| `email` | the user's email |
| `act` | `{ "sub": "<the agent's Okta client id>", "sub_profile": "ai_agent web_app" }` |
| `exp - iat` | 300 s; `jti` prefixed `IDAAG.` |

**Found:** the first attempt was refused by our receiver with `unsupported_claim`: after the core review
(D-007) the core refused any ID-JAG with `act`, and Okta always sends it for an AI agent. `act` records who
acts for the user (RFC 8693 delegation) and widens nothing, so it is now accepted, shape-checked (an object
with `sub`, at most 4 nested actors) and carried into the access token (D-010). `authorization_details`
stays refused. Without the live test the receiver would have refused every Okta ID-JAG.

### The lifecycle checks (2026-10-06, second session, D-023)

The same org and deployment, `okta-agent.mjs` with `--subject=refresh`, `--negative` and `--refresh-file`/`--reuse`:

| Check | Result |
|---|---|
| A returning user | The same local user, through the linked Okta account; no user or link created |
| Okta's **refresh token** as the subject token | Accepted by Okta; our receiver's result as for an ID token |
| The same ID-JAG redeemed twice | Our receiver refused the second (`invalid_grant`; audit `replay`) |
| `scope=read admin` | **Okta** refused: `invalid_scope` ("scopes are not allowed for this request: [admin]") |
| An audience with no connection | **Okta** refused: `invalid_target` |
| Cross-app access disabled on the resource app | **Okta** refused the exchange of both an ID token and a refresh token: `invalid_target` |
| The connection re-created with the issuer URL in the client-id field | Okta minted an ID-JAG whose `client_id` was that URL; **our receiver** refused it (`client_mismatch`: not the client that authenticated) |
| The user unassigned from the resource app (with a saved refresh token) | **Okta** refused: `access_denied`, "User is not assigned to the client application."; reassigned, the same refresh token worked again |
| A new user, first use | Provisioned just in time from the verified `email` and linked |
| That user deactivated (with a saved refresh token) | **Okta** refused: `invalid_request`, "'subject_token' is invalid." |

So the enterprise controls work as the specification intends: Okta enforces the connection, its scopes (not
on 2026-11-16: see [below](#re-run-after-the-server-moved-2026-11-16)), assignment and the user's status at every
exchange, and our receiver enforces the ID-JAG's audience, client and
single use. Deactivating a user doesn't remove the local user our receiver provisioned (with SCIM provisioning and `scim`
on the trust entry it does stop them: see the better-auth-scim-provisioning row), and
an access token already issued lives until it expires.

Setting it up in Okta, step by step, with the values for your own server: [docs/okta.md](okta.md).

### Re-run on the published 0.6.0 (2026-11-06)

The same org, agent and connection, against the example MCP server built from the 0.6.0 release commit (`a76ece9`, the code
published to npm as 0.6.0; deployed 2026-11-05 UTC), with `okta-agent.mjs --subject=id --negative` and then `--subject=refresh` (#23):

| Check | Result |
|---|---|
| ID token as the subject | Okta's ID-JAG (RS256, `typ` `oauth-id-jag+jwt`, `act` `{ sub: <agent>, sub_profile: "ai_agent web_app" }`) → our access token, `act` carried → MCP `tools/call` 200; the returning user, by its link |
| Refresh token as the subject | The same, the same user |
| The same ID-JAG twice | **Our receiver** refused: `invalid_grant`; audit reason `replay` |
| `scope=read admin` | **Okta** refused: `invalid_scope` |
| An audience with no connection | **Okta** refused: `invalid_target` |

The lifecycle checks (connection disabled, user unassigned or deactivated) weren't repeated: they are Okta's
refusals, before our receiver is reached.

### Re-run after the server moved (2026-11-16)

The same org and agent, after the example MCP server moved from its `workers.dev` address to a custom domain
(`PUBLIC_ORIGIN`), so its issuer and its resource changed: in Okta, the resource app's issuer URL and the connection's
resource identifier. The server ran main at `5b015e9` (0.8.0 and the changes the CHANGELOG lists as unreleased); Okta
2026.45.1. `okta-agent.mjs --subject=id --negative`, then `--subject=refresh`, and a short script that asked Okta for
ID-JAGs with other audiences, resources and scopes and decoded what came back:

| Check | Result |
|---|---|
| ID token as the subject | Okta's ID-JAG (`aud` the new issuer, `resource` the new `/mcp`, `act` the agent) → our access token, `act` carried → MCP `tools/call` 200; the same local user as before the move, by its link (Okta's issuer didn't change, so neither did the link) |
| Refresh token as the subject | The same, the same user |
| The same ID-JAG twice | **Our receiver** refused: `invalid_grant`; audit reason `replay` |
| An audience with no connection | **Okta** refused: `invalid_target` |
| The old address, or `/mcp` as the audience | **Okta** refused: `invalid_target` |
| `scope` = `read admin`, `read write` or `admin`, with the resource app's scopes set to `read` and `write`, and the connection's set to `read` and `write`, then to `read`; those and `read` and `write` alone, with the connection's set to `write` | **Okta issued every one**, its `scope` exactly as asked: `admin`, which nothing in Okta named, and `read` with the connection set to `write` only. **Our receiver** granted `read`, the client's only scope, whenever the ID-JAG carried it, and refused `write` and `admin` alone: `invalid_scope`, audit reason `no_scope` |

So in this org, on Okta 2026.45.1, the connection's scopes didn't limit the ID-JAG; on 2026-10-06 and 2026-11-06 the
same org refused `read admin` with `invalid_scope`. A receiver can't take an ID-JAG's `scope` as the IdP's decision,
and it never sees the connection. Ours grants only the scopes in all of: the ID-JAG, the request, the client's
registered scopes and the resource's. So with Okta, what limits an agent is its client's registered scopes at your
server ([docs/okta.md](okta.md#4-what-oktas-id-jag-carries-and-what-the-receiver-does-with-it)).

What the move ran into in Okta:
- **The issuer URL wasn't editable while cross-app access was on.** Turning it off and on again to change it removed
  the AI agent's resource connection and emptied the resource app's scope list. Until the connection was added again,
  Okta refused every exchange with `invalid_target`, whatever the audience and resource.
- **`invalid_target` doesn't say which value is wrong.** Without a `resource`, an unknown audience answers "Token
  Exchange requests must include a valid audience of the authorization server"; with one, any mismatch answers "The
  token request contains an invalid target". Asking for an ID-JAG with each candidate audience and resource, and
  decoding what Okta issues, shows what it has stored.

## VS Code with Okta → our receiver

A real MCP client, live, 2026-10-15: VS Code 1.141.0 (Linux), its
[enterprise-managed MCP authentication](https://code.visualstudio.com/updates/v1_123#_enterprise-managed-mcp-authentication-preview)
(preview), Okta as the IdP, and `examples/workers/mcp-server` on Workers as the MCP server.

Setup:
- **VS Code:** the user setting `mcp.enterpriseManagedAuth.idp` names Okta's issuer and the AI agent's Okta client
  (user settings or policy only; not a workspace setting). The server's entry in `mcp.json` has
  `"oauth": { "enterpriseManaged": true, "clientId": "<the client id our receiver issued>" }`; VS Code asks for that
  client's secret once and keeps it.
- **Okta:** as in [docs/okta.md](okta.md), plus the redirect URI `http://127.0.0.1:33418/` on the agent's app (below),
  and the agent's resource connection allowing both of the server's scopes, `read write`.
- **Our receiver:** the client registered with `client_secret_post` and the scopes `read write` (the example's
  `/setup` with `"tokenEndpointAuthMethod": "client_secret_post"`).

VS Code read the 401's `resource_metadata`, the protected-resource metadata and our authorization server's metadata,
signed the user in at Okta, exchanged the ID token for an ID-JAG at Okta, redeemed it at our receiver (200; audit
`id-jag.accepted`), then sent the authenticated `initialize` and `tools/list`: the three tools listed. No step was
specific to Okta or to us. No tool was called (VS Code calls tools from its chat, which wasn't used).

**Re-run with tool calls, 2026-11-07** (VS Code 1.145.0, Copilot Chat in agent mode, the demo on 0.6.0's code, the same
Okta connection pointed at a new `client_secret_post` client): Copilot called `whoami` (the token: `read write`, `act`
`{ sub: <the agent's Okta client id>, sub_profile: "ai_agent web_app" }`, `idjag.iss` the Okta org) and `list_notes`,
both 200, and `add_note`, which the demo then refused for an agent (since #96 an agent may add notes). The receiver's audit: every ID-JAG accepted, none refused.

What a server needs to know:

| What VS Code does | So |
|---|---|
| Redeems the ID-JAG at the resource with `client_id` and `client_secret` in the body (`client_secret_post`), never HTTP Basic | Register its client at the receiver for `client_secret_post`. Better Auth holds a client to its registered method: the first run was refused, `invalid_client`, "client registered for client_secret_basic cannot use client_secret_post" |
| Asks for the scopes in the 401's `scope`, else every scope in the protected-resource metadata's `scopes_supported`, at the IdP and at the receiver | The receiver's client must allow all of them, or the redemption fails; so must the IdP's connection where the IdP enforces it, or the exchange fails (Okta didn't on 2026-11-16: [below](#re-run-after-the-server-moved-2026-11-16)) |
| Desktop VS Code signs in through a loopback redirect, `http://127.0.0.1:33418/` (trailing slash; another port only if that one is taken), and offers `https://vscode.dev/redirect` only after that fails | Register the loopback URI at the IdP exactly. Okta refused the sign-in until it was added |
| Shows a consent dialog ("… wants to authenticate to <IdP>") **after** the ID-JAG was minted and redeemed | A token minted and never used is normal: the dialog can be cancelled |
| Mints again silently while the IdP session lasts (three ID-JAGs in three minutes) | Expect that volume; each was single-use and recorded |
| On a `403` with `insufficient_scope` and `scope="write"`, when the token already had `write` (VS Code 1.145.0, 2026-11-07, before the demo's fix in #95): replaced its scopes with `["write"]`, signed in again for a new ID-JAG, got the same `403`, and put the server in an error state | Answer `insufficient_scope` only for a scope the token lacks. A refusal for any other reason (here: an AI agent may only read) belongs in an MCP tool error (`isError`). After #95, the same refusal came back as a tool error, and VS Code used one ID-JAG for all three calls |
| Opens `GET /mcp` for server messages | A server without that stream answers 405 (MCP's Streamable HTTP). The example answered 200, so VS Code polled it every few seconds; it answers 405 now |

## Claude Code with Okta → our receiver

A second real MCP client, live, 2026-11-06, against the demo receiver on the published 0.6.0: Claude Code 2.1.319 with
Cross App Access turned on (`CLAUDE_CODE_ENABLE_XAA=1`), `claude mcp xaa setup` naming Okta's issuer and the AI agent's
Okta client, `claude mcp xaa login` for the Okta sign-in, and the server added with
`claude mcp add --transport http --xaa --client-id <the client id our receiver issued> --client-secret`. Okta and our
receiver were set up as in [docs/okta.md](okta.md).

After the Okta sign-in in the browser, Claude Code exchanged the ID token for an ID-JAG at Okta and redeemed it at our
receiver on its own, when it connected to the server. Our receiver refused it: `invalid_scope`, audit `id-jag.refused`, reason `no_scope`, detail
`(none)`, so the ID-JAG carried no `scope` claim at all. Claude Code asks Okta for no scope, and Okta then mints the
ID-JAG without one; Claude Code 2.1.319 has no command-line option to ask for scopes.

Under draft -06 section 4.3.3 the IdP "MUST include the granted values, if any" in `scope`, so an ID-JAG without `scope` grants
no scope, and refusing it is right. A receiver option to grant the client's registered scopes instead was drafted and
not adopted (D-067). With `allowEmptyScope: true` the redemption would succeed with an access token that has no scope,
which `requireMcpAuth()` then refuses (`401 invalid_token`), so Claude Code would still not reach the MCP server.
A client works with this receiver once it asks the IdP for scopes, as VS Code does (the scopes in the 401 or in
`scopes_supported`).

## Claude Code with the example IdP → our receiver

The same Claude Code 2.1.319, live on 2026-11-07, with `examples/workers/enterprise-idp` as the IdP instead of Okta
(after PR #93: a sign-in page, loopback redirects, `client_secret_post` clients). The IdP's policy grants the user's
scopes when the client asks for none. Draft -06 says nothing about an omitted `scope`; RFC 6749 section 3.3 lets an
authorization server apply a pre-defined default, which is what this IdP does. So the ID-JAG carried
`read write` and our receiver accepted it: 9 `id-jag.accepted` audit rows for Claude Code's client, none refused. Claude
then called `whoami` (the token: `scope` `read write`, `act` `{ sub: <its IdP client>, sub_profile: "ai_agent" }`,
`idjag.iss` the example IdP) and `list_notes`, both 200. `add_note` was refused, as the demo then intended: an agent (a token
with `act`) could only read there. Since #96 an agent may add notes, and deleting one needs a person's approval.

What a server needs to know (read from Claude Code's bundled code, then seen live):

| What Claude Code does | So |
|---|---|
| Signs in with `scope=openid` and a loopback redirect, `http://localhost:<port>/callback` (`--callback-port` fixes the port) | Register that redirect at the IdP exactly; a Better Auth IdP needs the client registered as `native` for an `http` redirect |
| Asks the IdP for the ID-JAG with no `scope` | The ID-JAG has scopes only if the IdP's policy grants some unasked. Okta doesn't; the example IdP does |
| Authenticates the code exchange with HTTP Basic if the IdP's metadata lists it (or lists no method), else `client_secret_post`, but always sends the secret in the body for the ID-JAG request | An IdP that holds a client to one method (Better Auth does) must list only `client_secret_post`, or one of the two steps fails. Okta accepts both |
| Redeems the ID-JAG at the receiver with Basic, unless the receiver's metadata lists `client_secret_post` but not `client_secret_basic` | Register Claude Code's client at the receiver for Basic (the default) |
| Fetched 9 ID-JAGs in about 10 seconds for three tool calls, four of them after the token that served `whoami` | Expect bursts; each is single-use and recorded. The demo answered the agent's write with `insufficient_scope` `write`, and Claude Code reported it as "needs additional permissions (scope: \"write\"), run /mcp to re-authenticate", although the token had `write`; signing in again can't change the answer. Whether the later ID-JAGs were Claude Code retrying for `write` is inferred, not shown |

## xaa.dev → our receiver

[xaa.dev](https://xaa.dev) is Okta's Cross App Access playground. Its **resource-app tester** (Resource App →
Register it with xaa.dev's IdP, OIDC or SAML, with your own authorization server: "Own Auth") has the playground IdP
(`https://idp.xaa.dev`, RS256, JWKS at `/jwks`) issue ID-JAGs to our receiver, redeems them at our token endpoint, and calls our MCP server.
Live, 2026-10-06, against `examples/workers/mcp-server` with `XAA_ISSUER` and `CORS_ORIGINS` set, and again on
2026-11-06 against the published 0.6.0, and on 2026-11-16 after the server moved to a custom domain (both variants,
200 at every step, the same user each time):

| Variant | Flow | Result |
|---|---|---|
| OIDC | Sign-in → refresh token → ID-JAG → jwt-bearer at our receiver → MCP `initialize`, `notifications/initialized`, `tools/call` | ✅ 200 at every step; the user provisioned just in time; a returning user found by its link |
| SAML | SAML SSO → assertion exchanged for a refresh token (draft section 4.5) → ID-JAG → jwt-bearer → MCP | ✅ 200 at every step, the user resolved by the SAML NameID in `sub_id` |

What the tester needs from a receiver, and what it found:

- **The browser calls the receiver.** The token endpoint and the MCP endpoint need CORS for `https://xaa.dev`
  (the example's opt-in `CORS_ORIGINS`). Without it the tester reports "Failed to fetch".
- **`client_secret_post`.** It sends the receiver-issued client id and secret in the body, so register that
  client with `token_endpoint_auth_method: client_secret_post`. Otherwise our receiver refuses
  (`invalid_client`, "client registered for client_secret_basic cannot use client_secret_post").
- **Real MCP.** Its last step is MCP's Streamable HTTP (`initialize` with capabilities, then the initialized
  notification, then `tools/call`).
- **The audience.** The ID-JAG's `aud` is the auth-server URL entered in the tester, `client_id` the target client
  id, `resource` the resource identifier. The tester asks its own IdP for `resource=…/mcp/` with a trailing
  slash, but the ID-JAG carries `…/mcp` as registered.
- **An email that's already ours.** The first OIDC run asserted an email already linked to the Okta user. Our
  receiver refused it (`unknown_subject`, "JIT: email belongs to an existing user"), because the xaa.dev trust
  entry has no email fallback. That's the account-takeover protection working against a real third-party IdP.
  A user new to our receiver was provisioned.
- **SAML subjects.** The SAML variant's ID-JAG has `sub` = the email and
  `sub_id = { format: "saml-nameid", issuer: "https://idp.xaa.dev/saml", nameid: <email>, nameid_format:
  "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress" }`. Without a mapping, our receiver resolved it by
  `sub`, a new identity, and refused the colliding email as above. With `samlSubjects: [{ issuer:
  "https://idp.xaa.dev/saml", nameIdFormats: [emailAddress], accountProviderId: "xaa-saml" }]` on the trust entry,
  and that NameID linked to the existing user, the ID-JAG resolved to that user **through `sub_id` alone** (its
  `sub` is linked to nothing).
- **Moving the server.** Each variant is its own registration in the tester, and each needs the new addresses. One
  left on the old address fails at our token endpoint with "Failed to fetch": the old address answers with a
  redirect that carries no CORS headers, so the browser stops there.
- The tester offers no conformance export; the evidence is its step results and our audit log.

## Authelia: not possible yet

Authelia's OAuth library merged ID-JAG support for both roles, draft -04:
[authelia/oauth2-provider#815](https://github.com/authelia/oauth2-provider/pull/815), merged 2026-10-01 as
`59208d3d3eaeefae2ca04b156a4f275385ec70ca`. But:

- **No library release contains it.** The latest tag, `v0.3.3` (`db7e7df6`, 2026-09-19), predates the merge.
- **Authelia itself pins `v0.3.3`.** That is its `go.mod` on `master` as of 2026-10-05, with no `replace` for the
  library. The latest release is v4.39.28 (2026-09-17), and the `master` image is built on the same library version.
- **Nothing in Authelia wires the grant up.** There is no configuration key, and no pull request or issue mentions
  ID-JAG. The nearest pull request is token exchange, [authelia/authelia#13122](https://github.com/authelia/authelia/pull/13122).
  It is open, and its docs list jwt-bearer as "planned".

Building Authelia from source against the library's `master` wouldn't help, since the server has no configuration to
turn the handlers on. We'll test both directions when an Authelia release or nightly ships it.

## Our issuer → node-oauth2-server

`test/interop/node-oauth2-server.test.ts`, 5 tests, Node only. It is skipped unless `INTEROP_NODE_OAUTH2=1` and
`INTEROP_NODE_OAUTH2_DIR` are set.

The grant is [node-oauth/node-oauth2-server#462](https://github.com/node-oauth/node-oauth2-server/pull/462).
It is open and unreleased: npm's latest `@node-oauth/oauth2-server` is 5.3.1 (2026-10-13), which doesn't have it, and the
maintainer would rather merge generic RFC 7523 support (#453) first. So it isn't a dependency of this package. The
test loads it from a directory you install it into, at the PR's head commit:

```sh
mkdir -p /tmp/noas && cd /tmp/noas && echo '{"name":"noas-interop","private":true}' > package.json
npm install --ignore-scripts --no-audit --no-fund \
  https://codeload.github.com/manmohan-shaw-okta/node-oauth2-server/tar.gz/0b7844f83f552d3acf50e13aca27f03c214fd825
cd -   # back to this repository
INTEROP_NODE_OAUTH2=1 INTEROP_NODE_OAUTH2_DIR=/tmp/noas pnpm vitest run --project node test/interop/node-oauth2-server.test.ts
```

node-oauth2-server doesn't fetch JWKS. The host's model resolves the key (`getRequestingIssuerKey(iss, kid)`), and
the test's model reads our IdP's `/jwks` in process. Its issuer identifier (`tokenEndpointUri`) is
`https://as.node-oauth2.example`.

### Result (2026-10-06, PR #462 at `0b7844f8`, Node 24.12.0)

All 5 passed:

| Case | node-oauth2-server's answer |
|---|---|
| ES256 and RS256 ID-JAGs for a known subject | Token issued with the ID-JAG's scope, no refresh token |
| The same ID-JAG again | `invalid_grant` "Invalid grant: `assertion` is invalid" |
| EdDSA ID-JAG | `invalid_grant` (the same text) |
| `scope=read` on the request, ID-JAG `read write` | Token with `read` |
| `scope=read write` on the request, ID-JAG `read` | `invalid_scope` "Invalid scope: requested scope exceeds the scope granted by the assertion" |
| `client_id` = the agent's id at the IdP; an unknown subject | `invalid_grant` (the same text) |

### Where node-oauth2-server differs

- **No EdDSA.** Its verifier knows RS256, PS256 and ES256 only. Better Auth's `jwt()` plugin defaults to EdDSA, so
  an issuer left on the default doesn't interoperate. Sign ID-JAGs with ES256 or RS256: set the `jwt()`
  `keyPairConfig`, or the issuer's `signingAlgorithm` with a matching `keyPairConfigs` entry.
- **A request `scope` wider than the ID-JAG's is an error** (`invalid_scope`). Our receiver narrows it silently, to
  the intersection.
- **It doesn't read `resource`.**
- **It has no maximum lifetime check** (ours: 900 s).
- **Every assertion failure gives the same `invalid_grant` text**, as ours does (S8).
- **`aud` must equal `tokenEndpointUri` exactly.** The option's name notwithstanding, its comment says that value is
  the issuer identifier.
- **The PR targets draft -03.** Its claim checks are the ones -06 still requires.

## Our issuer → Cloudflare workers-oauth-provider

[workers-oauth-provider](https://github.com/cloudflare/workers-oauth-provider) is Cloudflare's OAuth 2.1 provider
library for Workers. Its documentation for 1.2.4
([Enterprise-managed authorization](https://github.com/cloudflare/workers-oauth-provider/blob/v1.2.4/docs/advanced-configuration.md#enterprise-managed-authorization),
read 2026-11-12) says its token endpoint "accepts a validated ID-JAG assertion using the JWT bearer grant and returns
an opaque, resource-bound access token". The same page marks the `enterpriseManagedAuthorization` option experimental
and "exempt from 1.x semver: they may change in a minor release". So these results are for 1.2.4.

The runs were by hand; they aren't part of `test/interop/`. The issuer was `examples/workers/enterprise-idp` from this
repository at `3dcae55`, where the package's `src/` is the same as in the 0.7.1 release, with Better Auth 1.7.18. Its
configuration named the receiver as the audience. For the algorithm and lifetime cases, the run changed one line of
the example's `auth.ts` and added one, to set its `jwt()` key algorithm and `idJagIssuer`'s `defaultLifetimeSeconds`.
The receiver was a Worker using `OAuthProvider` from @cloudflare/workers-oauth-provider 1.2.4 (npm), trusting one
issuer, our IdP, with `algorithms: ["ES256"]` in every case that doesn't name another value. It had a confidential
client registered with `client_secret_basic`, whose id the IdP put in the ID-JAG's `client_id`, and a `mapClaims` that
passed `sub`, `email` and `act` to the resource handler. The client steps ran on Node 24.12.0.

They ran two ways. Locally, both Workers ran in `wrangler dev` (wrangler 4.158.0). The receiver trusts an issuer and a
JWKS URL only if they use `https:`, with no exception for localhost
([`isWellFormedTrustedIssuer`](https://github.com/cloudflare/workers-oauth-provider/blob/v1.2.4/src/ema/validators.ts)),
so each Worker ran with `--local-upstream <host name> --upstream-protocol https`, which gives it an `https://` origin,
and the receiver Worker replaced `fetch` so that its requests to the IdP's `https://` origin went to the IdP's local
port over plain HTTP. The receiver's checks ran unchanged on what came back; TLS and Cloudflare's cache were not part
of the local runs. Deployed, only the receiver ran on Cloudflare, once on `workers.dev` and once on a custom domain,
with `fetch` left as it is (a wrapper only logged each JWKS response's status and headers). The IdP still ran in
`wrangler dev` on the test machine, reachable over `https:` through a Cloudflare quick tunnel (`cloudflared`). The
deployed runs covered the ES256 flow as the AI agent, replay, another client and key changes; every other case ran
locally.

### Result (2026-11-12, workers-oauth-provider 1.2.4)

Every refusal in this table reached the client as `invalid_grant` "Invalid assertion". The reason in the table is the
one the receiver passed to its `onError` hook. A case ran locally unless it says deployed.

| Case | Cloudflare's answer |
|---|---|
| ES256 ID-JAG, AI agent (`act`), `read write`; local and deployed | Access token (opaque, 3600 s, its default; no refresh token) with `read write`; `sub`, `email` and `act` reach the resource handler |
| ES256 ID-JAG, an app, a user the IdP grants `read` | Access token with `read`, no `act` |
| RS256 ID-JAG, receiver `algorithms` unset or `["RS256"]` | Access token |
| The same ID-JAG again, re-sent at once from the same place; local and deployed | Refused: `replayed` |
| A fresh ID-JAG presented by another client registered at the receiver; local and deployed | Refused: `client_id_mismatch` |
| ES256 ID-JAG, receiver `algorithms` unset | Refused: `invalid_alg` |
| EdDSA ID-JAG, receiver `algorithms` `["RS256", "ES256"]` or `["EdDSA"]` | Refused: `invalid_alg` |
| ID-JAG lifetime 300, 301 and 360 s | Access token |
| ID-JAG lifetime 361 and 600 s | Refused: `lifetime_too_long` |
| The IdP's signing key replaced, then an ID-JAG with the new key, within 30 s of the receiver's last JWKS fetch | Refused: `no_matching_key` |
| The same, more than 30 s after that fetch | The receiver fetched the JWKS again; access token |
| The IdP's signing key replaced, then an ID-JAG with the new key; deployed, seven times (two on `workers.dev`, five on the custom domain) | Access token each time, within seconds of the change; every JWKS fetch the receiver logged reached the IdP (see the JWKS paragraphs below for why) |

### Where workers-oauth-provider differs

A trusted issuer's `algorithms` defaults to `["RS256"]`, and the receiver supports RS256 and ES256 only
(`EMA_DEFAULT_JWT_ALGORITHM` and `EMA_SUPPORTED_JWT_ALGORITHMS` in
[`src/ema/constants.ts`](https://github.com/cloudflare/workers-oauth-provider/blob/v1.2.4/src/ema/constants.ts)). So
for an issuer that signs ES256, as our example does, the receiver must list `"ES256"`; RS256 works with the default.
EdDSA, the default of Better Auth's `jwt()`, can't be used with this receiver, as with node-oauth2-server. Our receiver
accepts RS256, ES256 and EdDSA, by either name `EdDSA` or `Ed25519` (`ALLOWED_ALGORITHMS` in
[`src/core/urns.ts`](../src/core/urns.ts)).

It refuses an ID-JAG whose `exp` minus `iat` is more than its maximum lifetime plus its clock skew, 300 s and 60 s by
default (`EMA_DEFAULT_MAX_ASSERTION_LIFETIME_SECONDS` and `EMA_DEFAULT_CLOCK_SKEW_SECONDS` in `src/ema/constants.ts`;
the check is in `src/ema/validators.ts`), unless the receiver sets `maxAssertionLifetimeSeconds` or
`clockSkewSeconds`. Our issuer's ID-JAGs live 300 s by default and up to 900 s if configured
(`DEFAULT_LIFETIME_SECONDS` and `MAX_LIFETIME_SECONDS` in [`src/core/urns.ts`](../src/core/urns.ts)), so above 360 s
this receiver needs its limit raised.

Its documentation says its replay check is best effort: "The default replay marker uses KV and is best effort across
Cloudflare locations because KV is eventually consistent." The replay case in the table was a re-send at once from
the same place. Ours inserts a hash that includes the issuer and `jti` under a unique database key, and a duplicate is
a replay, on a database that enforces unique keys ([`src/core/replay.ts`](../src/core/replay.ts), index
`id_jag_jti_key_unique`; the same file names the adapter that doesn't).

Both receivers cache an issuer's JWKS in memory, one cache per instance, and fetch it again when an ID-JAG names a
`kid` they don't have, but not straight after a fetch. workers-oauth-provider caches for 5 minutes by default
(`jwksCacheTtlSeconds`), one cache per `OAuthProvider` instance (`createDefaultJwksProvider` in
[`src/ema/jwks.ts`](https://github.com/cloudflare/workers-oauth-provider/blob/v1.2.4/src/ema/jwks.ts)), and doesn't
fetch again within 30 s of its last fetch, a fixed value (`EMA_JWKS_FORCE_REFRESH_COOLDOWN_SECONDS` in
`src/ema/constants.ts`, used in `src/ema/jwks.ts`; the refetch is in `verifyAssertionSignature`,
[`src/oauth-provider.ts`](https://github.com/cloudflare/workers-oauth-provider/blob/v1.2.4/src/oauth-provider.ts)).
Ours caches for 10 minutes and doesn't fetch again within 60 s, both by default and both settable
(`jwks.cacheTtlSeconds` and `jwks.minRefetchIntervalSeconds` in [`src/receiver/options.ts`](../src/receiver/options.ts);
the rule is in [`src/receiver/jwks.ts`](../src/receiver/jwks.ts)). So with either receiver, an ID-JAG signed with a
new key is refused if it reaches an instance that fetched the JWKS within that interval, as in the local rows. In the
deployed runs the receiver's JWKS fetches came 8 to 9 s apart at times, which one instance doesn't do, so requests
were reaching different instances, and each new key was accepted. Those runs were from one location over about 10
minutes; which instance a request reaches isn't up to the client.

Its JWKS request also asks Cloudflare's cache to store the response (`cf: { cacheEverything: true }` in
`src/ema/jwks.ts`), and Better Auth's JWKS response has no `Cache-Control` header (the `jwt()` plugin's `/jwks`
handler returns the keys with `ctx.json` and sets none). In the deployed runs, on `workers.dev` and on a custom domain
with that zone's cache settings, the IdP received every JWKS fetch the receiver logged, so that cache didn't answer in
their place.

For most failed validation checks it answers `invalid_grant` "Invalid assertion" and gives the reason only to its
`onError` hook; a resource problem is `invalid_target`, a refusal by the deployer's `mapClaims` has its own
description, and a missing assertion or a malformed `scope` is `invalid_request` (`emaErrorToWire` in
[`src/ema/result.ts`](https://github.com/cloudflare/workers-oauth-provider/blob/v1.2.4/src/ema/result.ts)). Ours names
the defect when it is in the assertion as sent, for example "The assertion's signature algorithm is not accepted." or
"The assertion's lifetime is too long.", and answers "The grant is invalid." for trust and binding failures: an
untrusted issuer, a bad signature, another client, a replay. The reason code goes to the audit event (`REASONS` in
[`src/core/errors.ts`](../src/core/errors.ts)).

Like ours (`assertHttps` in [`src/receiver/jwks.ts`](../src/receiver/jwks.ts)), it needs `https:` for the issuer and
the JWKS URL, even when testing locally, as described above.

These weren't run: `OAuthAuthorizationServer` with `OAuthResourceServer` (the runs used `OAuthProvider`), and public
clients (`allowPublicClients`).

## MCPJam → our receiver

`test/interop/mcpjam.test.ts`, 24 tests, Node only. It is skipped unless `INTEROP_MCPJAM=1` and
`INTEROP_MCPJAM_DIR` are set.

[MCPJam](https://github.com/MCPJam/inspector)'s Cross App Access debugger plays the enterprise IdP (it mints and
signs the ID-JAG) and the AI agent (it redeems the ID-JAG at our receiver and calls the MCP server with the access
token). It isn't a dependency of this package. The test loads its engine, `@mcpjam/sdk` (the `mcpjam xaa run` CLI
is a wrapper over it), from a directory you install it into:

```sh
mkdir -p /tmp/mcpjam && cd /tmp/mcpjam && echo '{"name":"mcpjam-interop","private":true}' > package.json
npm install --ignore-scripts --no-audit --no-fund @mcpjam/sdk@9.3.0
cd -   # back to this repository
DO_NOT_TRACK=1 INTEROP_MCPJAM=1 INTEROP_MCPJAM_DIR=/tmp/mcpjam pnpm vitest run --project node test/interop/mcpjam.test.ts
```

Everything runs on one machine. Our receiver and a minimal MCP endpoint are served over HTTP on 127.0.0.1, and so
are MCPJam's issuer metadata and JWKS: MCPJam checks that its issuer publishes its signing key before it sends
anything. Our receiver only takes an https `jwksUri`, so the trust entry names one and the receiver's `fetch`
answers it with the same key. MCPJam sends usage telemetry unless `DO_NOT_TRACK=1`; the test sets it.

### Result (2026-10-14, `@mcpjam/sdk` 9.3.0, Node 24.12.0)

All 24 passed. The whole flow (protected-resource and authorization-server discovery, the ID-JAG, our access
token, an MCP `initialize` with it) for an OIDC ID token and for a SAML assertion, whose ID-JAG carries a
`saml-nameid` `sub_id` that our receiver resolves through `samlSubjects`. MCPJam also records that our authorization
server advertises the jwt-bearer grant and the ID-JAG profile. Each of its attacks, with our receiver's reason:

| MCPJam's attack | Refused as |
|---|---|
| `bad_signature` | `bad_signature` |
| `wrong_audience` | `wrong_audience` |
| `expired` | `lifetime_too_long`: its expired ID-JAG also lives 3600 s, and the lifetime cap (900 s) comes first. The `exp` check has its own tests. |
| `missing_claims` | `missing_claim` |
| `invalid_type_header` | `wrong_typ` |
| `wrong_issuer` | `untrusted_issuer` |
| `resource_mismatch` | `foreign_resource` (was `unknown_resource` before 0.6.0, D-060) |
| `client_id_mismatch` | `client_mismatch` |
| `unknown_kid` | `bad_signature` (no key in the issuer's JWKS) |
| `scope_denial` | `no_scope` |
| `unknown_sub` | Policy, not an attack: with `jitProvisioning`, a new user (with SAML, under its own NameID, not linked to the known user); without it, `unknown_subject`. |

MCPJam reports "unknown" for the MCP Enterprise-Managed Authorization extension because the test's MCP endpoint
doesn't advertise it. That's the MCP server's part, not the receiver's.

## identity-provider.net → our receiver

`test/interop/zipidp.test.ts`, 4 tests, Node only, live on the internet. It is skipped unless `INTEROP_ZIPIDP=1`:

```sh
INTEROP_ZIPIDP=1 pnpm vitest run --project node test/interop/zipidp.test.ts
```

[identity-provider.net](https://identity-provider.net) ("ZipIdP") is a stub IdP for testing Cross App Access, one
of the [xaa.rocks](https://xaa.rocks) tools. Anyone can make a sandbox (no account: a cookie), and sign-in is
simulated (the consent page takes any username). The test makes a sandbox, registers our receiver's authorization
server (its issuer as the audience), the MCP resource and an agent client with a connection to our receiver, signs a
user in, and exchanges the ID token, then the refresh token, for ID-JAGs. Our receiver runs in-process and fetches
only ZipIdP's real JWKS. The test deletes every record it made (a sandbox itself can't be deleted).

### Result (2026-10-14)

All 4 passed. ZipIdP's ID-JAG: `typ` `oauth-id-jag+jwt`, RS256 with a key from `/jwks`, `iss`
`https://identity-provider.net`, `aud` our issuer, `client_id` the agent's id at our receiver, an opaque `sub`,
`email`, `auth_time`, `resource`, `scope`, `jti`, 300 s. No `act`.

| Check | Result |
|---|---|
| ID token → ID-JAG → our access token | Accepted; the user provisioned just in time and linked by `sub` |
| The same ID-JAG again | Refused: `replay` |
| Refresh token as the subject token | Accepted; the same local user |
| The connection re-pointed at another client id | Refused: `client_mismatch` |
| ZipIdP set to sign ID-JAGs with ML-DSA-65 | Refused: `disallowed_alg`, a normal refusal, not an error |

ZipIdP's JWKS mixes its RS256 key with ML-DSA keys (`kty: "AKP"`); that doesn't affect picking the RS256 key.
It puts a `sub_id` in the ID-JAG only for users who signed in through an upstream IdP, so SAML subjects aren't
tested here (MCPJam and xaa.dev cover them).

### Re-run after ZipIdP changed its forms (2026-12-07)

The scheduled run failed on 2026-12-07 because ZipIdP's pages had changed in three ways. A client's redirect URIs are
now rows, each with its own ID token algorithm (`redirect_uris[0][uri]`, `redirect_uris[0][alg]`). An audience can
belong to only one Resource AS across all sandboxes (ZipIdP answers "Another Resource AS already uses that audience.").
And there is no separate sign-in page: the consent page asks which username to send. The test now sends the redirect
URI as a row, gives our receiver a new host name on each run, fills in the username on the consent page, and deletes
what it made even when its setup fails partway. All 4 passed again (Better Auth 1.7.29, Node 24.12.0).

## PingFederate → our receiver

Run live on 2026-10-14 (issue #24) against PingFederate 13.1.3 in Docker on a developer machine, with a Ping DevOps
evaluation license. Configured through the admin API: a token-exchange processor policy over the OAuth Refresh Token
Token Processor, an **OAuth Token Exchange SP connection** for our receiver with `idJagEnabled`, and a client allowed
the password, refresh-token and token-exchange grants. The subject was a refresh token (PingFederate also takes an ID
token, through the JWT Token Processor 2.0).

| Header / claim | Out of the box | Setting that changes it |
|---|---|---|
| `typ`, `alg` | `oauth-id-jag+jwt`, RS256 | |
| `kid` | **none**: the key is named by `x5t` (its certificate's SHA-1 thumbprint) | none; the receiver matches `x5t` (D-042) |
| signing key | the SP connection's own key pair, **not in `/pf/JWKS`** | publish that key pair as the static RSA key (OAuth/OpenID Connect keys, static keys on, "publish x5c"), so `/pf/JWKS` carries it with `x5t` |
| `iss` | the engine's base URL | |
| `aud` | the connection's Partner's Entity ID (our receiver's issuer), or the request's `audience` | |
| `client_id` | **none** | an extended attribute `client_id` on the connection, fulfilled with the agent's client id **at our receiver** (Okta's model, D-004) |
| `sub` | the refresh token's user (here the user name) | |
| `scope`, `resource` | the request's; the connection is chosen by `resource`, and an unknown one is `invalid_target` | |
| lifetime | **30 minutes** (`exp` − `iat` = 1800), with `nbf` = `iat` − 300 | the connection's "minutes after" (5) |

**Result:** with those settings, the ID-JAG is accepted: our access token, the user found by the account linked under
PingFederate's subject, and the same ID-JAG again refused (`replay`). Before D-042 our receiver refused every
PingFederate ID-JAG (`missing_kid`); out of the box it also lacks `client_id` (`missing_claim`) and lives longer than our
300-second cap (`lifetime_too_long`).

A trust entry for it: `{ issuer: "<the engine's base URL>", jwksUri: "<engine>/pf/JWKS" }`.

## Oracle OCI IAM → our receiver

Checked live on 2026-10-14 (issue #24) with a Free-type OCI IAM identity domain, a week after Oracle added ID-JAG
issuance. Set up with the OCI CLI: a confidential app (the agent), a test user, and an outbound Identity Propagation
Trust with `idJagEnabled`, naming the agent and the permitted scopes and resources. The subject was an ID token from an
authorization-code sign-in (Oracle refuses `openid` with the password grant).

| Header / claim | Value |
|---|---|
| `typ`, `alg`, `kid` | `oauth-id-jag+jwt`, `RS256`, `SIGNING_KEY` (also `x5t`, `x5t#S256`) |
| `iss` | `https://identity.oraclecloud.com/`, **the same for every Oracle tenant**; the domain's own URL is only in the ID token's `tenant_iss` |
| `aud` | **none** |
| `client_id` | the agent's client id **at Oracle** |
| `sub` | the user's user name (here an email address) |
| `resource`, `scope` | the request's ∩ the trust's (one resource is a string) |
| lifetime | 300 s; `iat`, `exp`, `jti` present |

Oracle requires `resource` (`audience` alone is refused: "resource is required for ID-JAG") and refuses a resource the
trust doesn't list. Its AS metadata lists `urn:ietf:params:oauth:token-type:id-jag` in
`identity_chaining_requested_token_types_supported`, but `grant_types_supported` doesn't list token exchange.

**Our receiver refuses it:** `missing_claim` (`aud`). The draft requires `aud` (the resource authorization server's
issuer); it is what keeps an ID-JAG for one app from being redeemed at another, so the receiver doesn't relax it.

**Found, and fixed (D-041):** Oracle's JWKS publishes its RSA key with `key_ops` `["wrapKey", "encrypt", "verify"]`.
WebCrypto refuses to import an RSASSA key for any usage but `verify`, so jose (and any WebCrypto verifier) throws; the
signature itself is valid once `key_ops` is ignored. Our receiver now keeps a key whose `key_ops` includes `verify`
and imports it for `verify` only. The error had also been a 500: a `DOMException`'s numeric `code` reached the log
sanitiser. Now any key WebCrypto won't import is `jwks_unavailable`.

If Oracle adds `aud`, a trust entry would be `{ issuer: "https://identity.oraclecloud.com/", jwksUri:
"https://idcs-<id>.identity.oraclecloud.com/admin/v1/SigningCert/jwk" }` (the domain's "Access signing certificate"
setting on), with `allowedClientIds`, since every Oracle tenant shares that `iss` and only the keys tell them apart.

## CI

`.github/workflows/interop.yml` runs the Keycloak, node-oauth2-server, MCPJam and identity-provider.net jobs by hand
and every Monday:

- the Keycloak image is pinned by digest, node-oauth2-server by commit, and `@mcpjam/sdk` by version;
- the identity-provider.net job is live: it fails if that service is down or has changed;
- actions are pinned by SHA, as in `ci.yml`;
- the only permission is `contents: read`.

`self.test.ts` needs neither and runs in `ci.yml` with the rest of the suite.
