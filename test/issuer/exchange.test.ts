// The issuer's token exchange, the allowed paths (ES256 hosts; one key algorithm per file, since
// the hosts of a workerd test file share one D1 and its jwks table). Refusals: refusals.test.ts.
import { decodeJwt, decodeProtectedHeader } from "jose";
import { describe, expect, it } from "vitest";
import { ID_JAG_TOKEN_TYPE, ISSUER_METADATA_FIELD, ISSUER_SIGNING_ALG_METADATA_FIELD, JTI_MODEL, hasJti, TOKEN_EXCHANGE_GRANT } from "../../src/core";
import type { AuthorizeInput } from "../../src/issuer";
import { BETTER_AUTH_1_8 } from "../support/better-auth-version";
import { AUDIENCE, BASE, createIssuerHost, exchange, ISSUER, RESOURCE, setup, takeReasons, verifyWithHostJwks } from "../support/issuer-host";

const allowRead = () => ({ decision: "allow" as const, scopes: ["read", "write"] });

describe("token exchange: an ID token from this IdP becomes an ID-JAG", () => {
  it("exit criterion: a confidential client's ID token yields an ID-JAG that core verifyIdJag accepts against the host's /jwks, with the policy's scopes and the mapped client_id", async () => {
    const host = await createIssuerHost({ issuer: { authorize: () => ({ decision: "allow", scopes: ["read"], clientIdAtResource: "agent-at-rs" }) } });
    const { client, idToken, user } = await setup(host);
    const r = await exchange(host, client, idToken, { scope: "read write", resource: RESOURCE });
    expect(r.status, JSON.stringify(r.body)).toBe(200);
    const parsed = await verifyWithHostJwks(host, r.body.access_token as string);
    expect(parsed.header).toMatchObject({ typ: "oauth-id-jag+jwt", alg: "ES256" });
    expect(parsed.header.kid).toBeTypeOf("string");
    expect(parsed.claims).toMatchObject({ iss: ISSUER, sub: user.id, aud: AUDIENCE, client_id: "agent-at-rs", scope: "read", resource: RESOURCE });
    expect(parsed.claims.exp - parsed.claims.iat).toBe(300);
    expect(parsed.claims.jti).toMatch(/^[A-Za-z0-9_-]{22}$/);
  });

  it("answers per RFC 8693 section 2.2.1, with no-store caching headers", async () => {
    const host = await createIssuerHost({ issuer: { authorize: allowRead } });
    const { client, idToken } = await setup(host);
    const r = await exchange(host, client, idToken, { scope: "read" });
    expect(Object.keys(r.body).sort()).toEqual(["access_token", "expires_in", "issued_token_type", "scope", "token_type"]);
    expect(r.body).toMatchObject({ issued_token_type: ID_JAG_TOKEN_TYPE, token_type: "N_A", scope: "read", expires_in: 300 });
    expect(r.headers.get("cache-control")).toBe("no-store");
    expect(r.headers.get("pragma")).toBe("no-cache");
    expect(r.headers.get("content-type")).toMatch(/application\/json/);
  });

  it("carries auth_time, acr and amr from the ID token; sub is the user id", async () => {
    const host = await createIssuerHost({ issuer: { authorize: allowRead } });
    const { client, idToken, user } = await setup(host);
    const idClaims = decodeJwt(idToken);
    const claims = decodeJwt((await exchange(host, client, idToken)).body.access_token as string);
    expect(claims.sub).toBe(user.id);
    expect(claims.auth_time).toBe(idClaims.auth_time);
    expect(claims.acr).toBe(idClaims.acr);
    expect(claims.amr).toEqual(idClaims.amr);
    expect(claims.email).toBeUndefined();
  });

  it("customIdTokenClaims can't claim MFA: oauth-provider writes acr \"0\" and strips a host's acr/amr, so the ID-JAG says acr \"0\" and has no amr (on 1.8, only authenticationContext can: below)", async () => {
    const host = await createIssuerHost({
      issuer: { authorize: allowRead },
      provider: { customIdTokenClaims: () => ({ acr: "http://schemas.microsoft.com/claims/multipleauthn", amr: ["pwd", "mfa"] }) },
    });
    const { client, idToken } = await setup(host);
    expect(decodeJwt(idToken)).toMatchObject({ acr: "0" });
    expect(decodeJwt(idToken)).not.toHaveProperty("amr");
    const claims = decodeJwt((await exchange(host, client, idToken)).body.access_token as string);
    expect(claims.acr).toBe("0");
    expect(claims).not.toHaveProperty("amr");
  });

  it("client_id defaults to the client's own id here (D-004)", async () => {
    const host = await createIssuerHost({ issuer: { authorize: allowRead } });
    const { client, idToken } = await setup(host);
    const claims = decodeJwt((await exchange(host, client, idToken)).body.access_token as string);
    expect(claims.client_id).toBe(client.client_id);
    expect(host.recorded.issued[0]).toMatchObject({ clientId: client.client_id, clientIdAtResource: client.client_id });
  });

  it("the authorize hook's scopes must be scope tokens (RFC 6749 section 3.3): \"read write\" as one scope is a malformed verdict", async () => {
    const host = await createIssuerHost({ issuer: { authorize: () => ({ decision: "allow", scopes: ["read write"] }) } });
    const { client, idToken } = await setup(host);
    takeReasons(host);
    const r = await exchange(host, client, idToken, { scope: undefined });
    expect(r.status).toBe(400);
    expect(host.recorded.refused.at(-1)).toMatchObject({ reason: "policy_denied", detail: "authorize returned a malformed verdict" });
  });

  it("a grant longer than the scope claim holds (4096 characters) is refused, not an empty server error", async () => {
    const scopes = Array.from({ length: 20 }, (_, i) => `${i}`.padEnd(256, "x"));
    const host = await createIssuerHost({ issuer: { authorize: () => ({ decision: "allow", scopes }) } });
    const { client, idToken } = await setup(host);
    takeReasons(host);
    const r = await exchange(host, client, idToken, { scope: undefined });
    expect(r.status).toBe(400);
    expect(host.recorded.refused.at(-1)).toMatchObject({ reason: "policy_denied", detail: "the granted scopes are longer than 4096 characters" });
  });

  it("the authorize hook sees the request, and the ID-JAG's scopes only narrow (requested ∩ allowed)", async () => {
    const seen: AuthorizeInput[] = [];
    const host = await createIssuerHost({
      issuer: {
        authorize: (input) => {
          seen.push(input);
          return { decision: "allow", scopes: ["read", "write"] };
        },
      },
    });
    const { client, idToken, user } = await setup(host);
    const narrowed = await exchange(host, client, idToken, { scope: "write admin", resource: RESOURCE });
    expect(narrowed.body.scope).toBe("write");
    expect(seen[0]).toMatchObject({ audience: AUDIENCE, resource: RESOURCE, requestedScopes: ["write", "admin"], client: { clientId: client.client_id }, user: { id: user.id } });
    expect(seen[0]?.subjectToken.sub).toBe(user.id);
    // No scope requested: the policy's.
    expect((await exchange(host, client, idToken)).body.scope).toBe("read write");
  });

  it("lifetime: default 300 s, the policy's when shorter, capped at 900 s (S7)", async () => {
    let lifetime: number | undefined;
    const host = await createIssuerHost({ issuer: { authorize: () => ({ decision: "allow", scopes: ["read"], ...(lifetime !== undefined ? { lifetimeSeconds: lifetime } : {}) }) } });
    const { client, idToken } = await setup(host);
    const life = async () => {
      const r = await exchange(host, client, idToken);
      const c = decodeJwt(r.body.access_token as string);
      return [r.body.expires_in, (c.exp ?? 0) - (c.iat ?? 0)];
    };
    expect(await life()).toEqual([300, 300]);
    lifetime = 60;
    expect(await life()).toEqual([60, 60]);
    lifetime = 3600;
    expect(await life()).toEqual([900, 900]);
  });

  it("defaultLifetimeSeconds applies when no source sets one", async () => {
    const host = await createIssuerHost({ issuer: { authorize: allowRead, defaultLifetimeSeconds: 120 } });
    const { client, idToken } = await setup(host);
    expect((await exchange(host, client, idToken)).body.expires_in).toBe(120);
  });

  it("email only when the policy opts in, and only a verified one; tenant when the policy names one", async () => {
    let email = false;
    const host = await createIssuerHost({ issuer: { authorize: () => ({ decision: "allow", scopes: ["read"], claims: { email, tenant: "org-1" } }) } });
    const { client, idToken, user } = await setup(host);
    const claims = async () => decodeJwt((await exchange(host, client, idToken)).body.access_token as string);
    expect((await claims()).email).toBeUndefined();
    email = true;
    expect((await claims()).email).toBeUndefined(); // not verified yet
    await host.ctx.adapter.update({ model: "user", where: [{ field: "id", value: user.id }], update: { emailVerified: true } });
    const c = await claims();
    expect(c.email).toBe(user.email);
    expect(c.tenant).toBe("org-1");
    expect(host.recorded.issued.at(-1)?.organizationId).toBe("org-1");
  });

  it("act (D-036): none by default; `act: true` names the requesting client by its id here, an object adds sub_profile", async () => {
    let act: unknown;
    const host = await createIssuerHost({ issuer: { authorize: () => ({ decision: "allow", scopes: ["read"], clientIdAtResource: "agent-at-resource", ...(act !== undefined ? { claims: { act } } : {}) }) as never } });
    const { client, idToken } = await setup(host);
    const claims = async () => decodeJwt((await exchange(host, client, idToken)).body.access_token as string);
    expect(await claims()).not.toHaveProperty("act");
    act = false;
    expect(await claims()).not.toHaveProperty("act");
    act = true;
    const c = await claims();
    // The actor is the agent as this IdP knows it; client_id stays its id at the resource (as Okta's ID-JAGs).
    expect(c.act).toEqual({ sub: client.client_id });
    expect(c.client_id).toBe("agent-at-resource");
    act = { sub_profile: "ai_agent web_app" };
    expect((await claims()).act).toEqual({ sub: client.client_id, sub_profile: "ai_agent web_app" });
    // The issued event records the act it signed; none when there was none.
    await host.settle();
    expect(host.recorded.issued.map((e) => e.act)).toEqual([undefined, undefined, { sub: client.client_id }, { sub: client.client_id, sub_profile: "ai_agent web_app" }]);
    // The audit records exactly what was signed, even at the cap in astral characters (256 code points, 512 units).
    act = { sub_profile: "🤖".repeat(256) };
    expect((await claims()).act).toEqual({ sub: client.client_id, sub_profile: "🤖".repeat(256) });
    await host.settle();
    expect(host.recorded.issued.at(-1)?.act).toEqual({ sub: client.client_id, sub_profile: "🤖".repeat(256) });
  });

  it("a resource the hook names is used when the client sent none", async () => {
    const host = await createIssuerHost({ issuer: { authorize: () => ({ decision: "allow", scopes: [], resource: RESOURCE }) } });
    const { client, idToken } = await setup(host);
    const r = await exchange(host, client, idToken);
    const c = decodeJwt(r.body.access_token as string);
    expect(c.resource).toBe(RESOURCE);
    // No scopes allowed and none requested: no scope claim, no scope in the response.
    expect(c.scope).toBeUndefined();
    expect(r.body.scope).toBeUndefined();
  });

  it("normalises the audience (scheme and host case, default port) without touching the path", async () => {
    const host = await createIssuerHost({ issuer: { authorize: allowRead } });
    const { client, idToken } = await setup(host);
    const aud = async (a: string) => decodeJwt((await exchange(host, client, idToken, { audience: a })).body.access_token as string).aud;
    expect(await aud("HTTPS://RS.Example:443/api/auth")).toBe(AUDIENCE);
    expect(await aud("https://rs.example")).toBe("https://rs.example");
    expect(await aud("https://rs.example/")).toBe("https://rs.example/");
  });

  it("records the jti (side issued) and emits id-jag.issued", async () => {
    const host = await createIssuerHost({ issuer: { authorize: allowRead } });
    const { client, idToken, user } = await setup(host);
    const r = await exchange(host, client, idToken, { scope: "read" });
    const jti = decodeJwt(r.body.access_token as string).jti as string;
    expect(await hasJti(host.ctx.adapter, "issued", ISSUER, jti)).toBe(true);
    const row = await host.ctx.adapter.findOne<Record<string, unknown>>({ model: JTI_MODEL, where: [{ field: "jti", value: jti }] });
    expect(row).toMatchObject({ side: "issued", sub: user.id, clientId: client.client_id, aud: AUDIENCE });
    expect(host.recorded.issued).toHaveLength(1);
    expect(host.recorded.issued[0]).toMatchObject({ type: "id-jag.issued", userId: user.id, audience: AUDIENCE, scopes: ["read"], jti });
  });

  it("the audit table stores issued events with their columns", async () => {
    const host = await createIssuerHost({ issuer: { authorize: allowRead, auditLog: { retentionDays: 7 } } });
    const { client, idToken, user } = await setup(host);
    const jti = decodeJwt((await exchange(host, client, idToken)).body.access_token as string).jti as string;
    const row = await host.ctx.adapter.findOne<Record<string, unknown>>({ model: "idJagAudit", where: [{ field: "jti", value: jti }] });
    expect(row).toMatchObject({ type: "id-jag.issued", userId: user.id, clientId: client.client_id, audience: AUDIENCE });
  });

  it("jwt.issuer, when set, is the ID-JAG's iss (as it is the ID token's)", async () => {
    const iss = "https://idp.example";
    const host = await createIssuerHost({ jwt: { jwt: { issuer: iss } }, issuer: { authorize: allowRead } });
    const { client, idToken } = await setup(host);
    expect(decodeJwt(idToken).iss).toBe(iss);
    const r = await exchange(host, client, idToken);
    expect(r.status, JSON.stringify(r.body)).toBe(200);
    expect((await verifyWithHostJwks(host, r.body.access_token as string, { issuer: iss })).claims.iss).toBe(iss);
  });

  it("S10: the exchange makes no outbound request at all", async () => {
    const host = await createIssuerHost({ issuer: { authorize: allowRead } });
    const { client, idToken } = await setup(host);
    const original = globalThis.fetch;
    const calls: string[] = [];
    globalThis.fetch = (async (input: RequestInfo | URL) => {
      calls.push(String(input instanceof Request ? input.url : input));
      throw new Error("no outbound requests");
    }) as typeof fetch;
    try {
      const r = await exchange(host, client, idToken, { scope: "read", resource: RESOURCE });
      expect(r.status, JSON.stringify(r.body)).toBe(200);
      // A refused one too: a token that fails verification is never "checked" elsewhere.
      expect((await exchange(host, client, `${idToken.slice(0, idToken.lastIndexOf("."))}.AAAA`)).status).toBe(400);
    } finally {
      globalThis.fetch = original;
    }
    expect(calls).toEqual([]);
  });
});

// Better Auth 1.8's authenticationContext (better-auth#11787): the host's resolver states acr/amr, oauth-provider puts
// them in the ID token, and we copy them unchanged (D-033, D-056). Not in 1.7.
describe.skipIf(!BETTER_AUTH_1_8)("on Better Auth 1.8, how the person signed in comes from authenticationContext (D-056)", () => {
  const hostWith = (resolve: () => unknown, acrValuesSupported = ["0", "urn:mfa"]) =>
    createIssuerHost({ issuer: { authorize: allowRead }, provider: { authenticationContext: { acrValuesSupported, resolve } } });

  it("the resolver's acr and amr are in the ID token and, unchanged, in the ID-JAG", async () => {
    const host = await hostWith(() => ({ acr: "urn:mfa", amr: ["pwd", "otp"] }));
    const { client, idToken } = await setup(host);
    expect(decodeJwt(idToken)).toMatchObject({ acr: "urn:mfa", amr: ["pwd", "otp"] });
    const r = await exchange(host, client, idToken);
    expect(r.status, JSON.stringify(r.body)).toBe(200);
    expect(decodeJwt(r.body.access_token as string)).toMatchObject({ acr: "urn:mfa", amr: ["pwd", "otp"] });
  });

  it("a resolver that says nothing: acr \"0\" and no amr when \"0\" is supported; no ID token at all when it isn't", async () => {
    const host = await hostWith(() => undefined);
    const { client, idToken } = await setup(host);
    const claims = decodeJwt((await exchange(host, client, idToken)).body.access_token as string);
    expect(claims.acr).toBe("0");
    expect(claims).not.toHaveProperty("amr");
    // oauth-provider refuses at authorize (server_error: acr "0" isn't in acrValuesSupported).
    await expect(setup(await hostWith(() => undefined, ["urn:mfa"]))).rejects.toThrow();
  });

  it("a value the ID-JAG can't carry is invalid_subject_token, never a 500: a control character, an empty or a 33rd amr", async () => {
    const cases: [() => unknown, string[]][] = [
      [() => ({ acr: "urn:x\u0001" }), ["urn:x\u0001"]],
      [() => ({ acr: "0", amr: ["pwd\u0007"] }), ["0"]],
      [() => ({ acr: "0", amr: [""] }), ["0"]],
      [() => ({ acr: "0", amr: Array.from({ length: 33 }, (_, i) => `m${i}`) }), ["0"]],
    ];
    for (const [resolve, supported] of cases) {
      const host = await hostWith(resolve, supported);
      const { client, idToken } = await setup(host);
      const r = await exchange(host, client, idToken);
      expect(r.status, JSON.stringify(r.body)).toBe(400);
      // invalid_subject_token is invalid_request (draft -06: a subject token that fails validation).
      expect(r.body.error).toBe("invalid_request");
      expect(takeReasons(host)).toEqual(["invalid_subject_token"]);
    }
  });
});

describe("discovery metadata", () => {
  it("advertises identity_chaining_requested_token_types_supported and the grant; no id_jag_signing_alg_values_supported for an ES256 issuer (draft -06 section 7.1: it MUST include RS256)", async () => {
    const host = await createIssuerHost({ issuer: { authorize: allowRead } });
    for (const path of ["/.well-known/oauth-authorization-server/api/auth", "/api/auth/.well-known/openid-configuration"]) {
      const res = await host.auth.handler(new Request(`${BASE}${path}`));
      expect(res.status, path).toBe(200);
      const doc = (await res.json()) as Record<string, unknown>;
      expect(doc[ISSUER_METADATA_FIELD], path).toEqual([ID_JAG_TOKEN_TYPE]);
      expect(doc.grant_types_supported, path).toContain(TOKEN_EXCHANGE_GRANT);
      expect(doc, path).not.toHaveProperty(ISSUER_SIGNING_ALG_METADATA_FIELD);
    }
  });
});

describe("the ID-JAG header", () => {
  it("is typ oauth-id-jag+jwt with a kid that the host's JWKS publishes", async () => {
    const host = await createIssuerHost({ issuer: { authorize: allowRead } });
    const { client, idToken } = await setup(host);
    const token = (await exchange(host, client, idToken)).body.access_token as string;
    const header = decodeProtectedHeader(token);
    const jwks = (await (await host.auth.handler(new Request(`${ISSUER}/jwks`))).json()) as { keys: { kid: string }[] };
    expect(header.typ).toBe("oauth-id-jag+jwt");
    expect(jwks.keys.map((k) => k.kid)).toContain(header.kid);
  });
});

describe("the ID-JAG's iss (D-012)", () => {
  it("is exactly the issuer the provider's metadata publishes", async () => {
    const { createIssuerHost, setup, exchange } = await import("../support/issuer-host");
    const { decodeJwt } = await import("jose");
    const host = await createIssuerHost({ issuer: { authorize: () => ({ decision: "allow", scopes: ["read"] }) } });
    const { client, idToken } = await setup(host);
    const r = await exchange(host, client, idToken);
    expect(r.status, JSON.stringify(r.body)).toBe(200);
    const meta = (await (await host.auth.handler(new Request(`${host.base}/.well-known/oauth-authorization-server/api/auth`))).json()) as { issuer: string };
    expect(decodeJwt((r.body as { access_token: string }).access_token).iss).toBe(meta.issuer);
  });
});

describe("the ID-JAG's iss when the jwt issuer isn't in normal form (D-012)", () => {
  it("ID tokens with the raw issuer still verify; the ID-JAG carries the metadata's normal form", async () => {
    const { createIssuerHost, setup, exchange, ISSUER } = await import("../support/issuer-host");
    const { decodeJwt } = await import("jose");
    // A trailing slash: on 1.7 the provider signs ID tokens with it, and publishes the issuer without it. From
    // 1.8.0-beta.11 its tokens carry the published issuer (better-auth/better-auth#12714), so there the ID token
    // already has the normal form; the ID-JAG has it either way.
    const host = await createIssuerHost({ jwt: { jwt: { issuer: `${ISSUER}/` } }, issuer: { authorize: () => ({ decision: "allow", scopes: ["read"] }) } } as never);
    const { client, idToken } = await setup(host);
    expect(decodeJwt(idToken).iss).toBe(BETTER_AUTH_1_8 ? ISSUER : `${ISSUER}/`);
    const r = await exchange(host, client, idToken);
    expect(r.status, JSON.stringify(r.body)).toBe(200);
    const meta = (await (await host.auth.handler(new Request(`${host.base}/.well-known/oauth-authorization-server/api/auth`))).json()) as { issuer: string };
    expect(meta.issuer).toBe(ISSUER);
    expect(decodeJwt((r.body as { access_token: string }).access_token).iss).toBe(ISSUER);
  });
});
