// The receiver on other hosts and under concurrency: two auth instances on one database (S3),
// a CIMD client with private_key_jwt (S5), and oauthProvider() instead of mcp().
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { describe, expect, it } from "vitest";
import { JWT_BEARER_GRANT } from "../../src/core";
import {
  createClient,
  database,
  decodePayload,
  ISSUER,
  linkedUser,
  MCP_RESOURCE,
  network,
  OTHER_RESOURCE,
  receiverHost,
  recorder,
  redeem,
  testIdp,
  tokenRequest,
} from "../support/receiver-host";
import { BETTER_AUTH_1_8 } from "../support/better-auth-version";

// A client assertion's aud: Better Auth 1.7 wants the token endpoint; 1.8, by default, the issuer alone (RFC 10070).
const ASSERTION_AUD = BETTER_AUTH_1_8 ? ISSUER : `${ISSUER}/oauth2/token`;

describe("replay under concurrency (S3)", () => {
  it("10 concurrent redemptions of one ID-JAG across two instances on one database: exactly one succeeds", async () => {
    const idp = await testIdp();
    const db = await database();
    const recs = [recorder(), recorder()];
    const receiver = { trustedIssuers: [{ issuer: idp.issuer, jwksUri: idp.jwksUri }], fetch: network(idp).fetch };
    const a = await receiverHost("mcp", { receiver, database: db, recorder: recs[0]! });
    const b = await receiverHost("mcp", { receiver: { ...receiver, fetch: network(idp).fetch }, database: db, recorder: recs[1]! });
    const client = await createClient(a);
    const sub = crypto.randomUUID();
    await linkedUser(a, `id-jag:${idp.issuer}`, sub);
    const token = await idp.mint(idp.claims({ sub, client_id: client.client_id }));
    const results = await Promise.all(Array.from({ length: 10 }, (_, i) => redeem(i % 2 ? a : b, client, token)));
    expect(results.filter((r) => r.status === 200)).toHaveLength(1);
    const refused = results.filter((r) => r.status !== 200);
    expect(new Set(refused.map((r) => r.text)).size).toBe(1);
    for (const r of recs) await r.settle();
    const reasons = recs.flatMap((r) => r.refused.map((e) => e.reason));
    expect(reasons).toEqual(Array(9).fill("replay"));
  });
});

describe("a CIMD client (URL client id) authenticating with private_key_jwt", () => {
  it("redeems an ID-JAG whose client_id is its URL; without the assertion it's refused", async () => {
    const idp = await testIdp();
    const { publicKey, privateKey } = await generateKeyPair("ES256");
    const clientId = `https://agent-${crypto.randomUUID().slice(0, 8)}.example/oauth/metadata.json`;
    const doc = {
      client_id: clientId,
      client_name: "CIMD agent",
      redirect_uris: ["https://agent.example/cb"],
      grant_types: [JWT_BEARER_GRANT],
      response_types: [],
      token_endpoint_auth_method: "private_key_jwt",
      jwks: { keys: [{ ...(await exportJWK(publicKey)), kid: "c1", alg: "ES256", use: "sig" }] },
      scope: "read",
    };
    const rec = recorder();
    const h = await receiverHost("mcp", {
      receiver: { trustedIssuers: [{ issuer: idp.issuer, jwksUri: idp.jwksUri }], fetch: network(idp).fetch },
      recorder: rec,
      fetchClientMetadata: async () => new Response(JSON.stringify(doc), { headers: { "content-type": "application/json", "cache-control": "max-age=60" } }),
    });
    const sub = crypto.randomUUID();
    const user = await linkedUser(h, `id-jag:${idp.issuer}`, sub);
    const clientAssertion = () =>
      new SignJWT({}).setProtectedHeader({ alg: "ES256", kid: "c1" }).setIssuer(clientId).setSubject(clientId).setAudience(ASSERTION_AUD).setJti(crypto.randomUUID()).setIssuedAt().setExpirationTime("2m").sign(privateKey);
    const idJag = await idp.mint(idp.claims({ sub, client_id: clientId }));
    const form = async (withAssertion: boolean) => ({
      grant_type: JWT_BEARER_GRANT,
      assertion: idJag,
      client_id: clientId,
      ...(withAssertion ? { client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", client_assertion: await clientAssertion() } : {}),
    });
    const bare = await h.auth.handler(tokenRequest(await form(false)));
    expect(((await bare.json()) as { error: string }).error).toBe("invalid_client");
    const res = await h.auth.handler(tokenRequest(await form(true)));
    const body = (await res.json()) as Record<string, unknown>;
    expect(res.status, JSON.stringify(body)).toBe(200);
    expect(decodePayload(body.access_token as string)).toMatchObject({ aud: MCP_RESOURCE, sub: user.id, client_id: clientId });
    await rec.settle();
    expect(rec.accepted.at(-1)?.clientId).toBe(clientId);
  });
});

describe("on oauthProvider() instead of mcp()", () => {
  it("issues for a configured resource; refuses one that isn't; advertises the grant profile", async () => {
    const idp = await testIdp();
    const rec = recorder();
    const h = await receiverHost("oauth-provider", {
      receiver: { trustedIssuers: [{ issuer: idp.issuer, jwksUri: idp.jwksUri }], fetch: network(idp).fetch, defaultResource: MCP_RESOURCE },
      recorder: rec,
      resources: [MCP_RESOURCE, OTHER_RESOURCE],
    });
    const client = await createClient(h);
    const sub = crypto.randomUUID();
    await linkedUser(h, `id-jag:${idp.issuer}`, sub);
    const mint = (over: Record<string, unknown>) => idp.mint(idp.claims({ sub, client_id: client.client_id, ...over }));
    const r = await redeem(h, client, await mint({ resource: OTHER_RESOURCE }));
    expect(r.status, r.text).toBe(200);
    expect(decodePayload(r.body.access_token as string).aud).toBe(OTHER_RESOURCE);
    expect(r.body).not.toHaveProperty("refresh_token");
    // No resource claim, two registered resources: the defaultResource.
    const d = await redeem(h, client, await mint({ resource: undefined }));
    expect(d.status, d.text).toBe(200);
    expect(decodePayload(d.body.access_token as string).aud).toBe(MCP_RESOURCE);
    const bad = await redeem(h, client, await mint({ resource: "https://unregistered.example/api" }));
    expect(bad.body.error).toBe("invalid_grant");
    await rec.settle();
    expect(rec.refused.at(-1)?.reason).toBe("foreign_resource");
    // Two registered resources, both in the claim: the request picks one.
    const both = await redeem(h, client, await mint({ resource: [MCP_RESOURCE, OTHER_RESOURCE] }), { resource: OTHER_RESOURCE });
    expect(both.status, both.text).toBe(200);
    expect(decodePayload(both.body.access_token as string).aud).toBe(OTHER_RESOURCE);
    // Both in the claim and the request picks none: refused rather than guessed (one resource per token), even though
    // a defaultResource is set; the request's fault, so invalid_target.
    const unpicked = await redeem(h, client, await mint({ resource: [MCP_RESOURCE, OTHER_RESOURCE] }));
    expect(unpicked.body.error, unpicked.text).toBe("invalid_target");
    await rec.settle();
    expect(rec.refused.at(-1)).toMatchObject({ reason: "unknown_resource", detail: "the ID-JAG names several resources; request one" });
    const doc = (await (await h.auth.handler(new Request("http://localhost:3000/.well-known/oauth-authorization-server/api/auth"))).json()) as Record<string, unknown>;
    expect(doc.authorization_grant_profiles_supported).toEqual(["urn:ietf:params:oauth:grant-profile:id-jag"]);
    expect(doc.grant_types_supported).toContain(JWT_BEARER_GRANT);
  });

  // Its own resource per test: on Workers these tests share one database, and a row that exists is never re-seeded.
  const ownResource = () => `https://api-${crypto.randomUUID()}.example/mcp`;

  // oauth-provider issues no token without a scope for a resource that has `allowedScopes`, and would say so only after
  // the ID-JAG was spent and a user created. The list comes from the options, or from an edit of the resource's row.
  it.each([
    ["when-absent", "the options"],
    ["when-absent", "the resource's row"],
    [true, "the options"],
    [true, "the resource's row"],
  ] as const)("allowEmptyScope %j, a resource with allowedScopes (from %s): no_scope before the ID-JAG is spent or a user created", async (allowEmptyScope, from) => {
    const idp = await testIdp();
    const resource = ownResource();
    const rec = recorder();
    const h = await receiverHost("oauth-provider", {
      receiver: { trustedIssuers: [{ issuer: idp.issuer, jwksUri: idp.jwksUri, jitProvisioning: { trustEmailVerified: true } }], fetch: network(idp).fetch, allowEmptyScope },
      recorder: rec,
      resources: [from === "the options" ? { identifier: resource, allowedScopes: ["read"] } : resource],
    });
    const client = await createClient(h);
    const count = (model: string) => h.ctx.adapter.count({ model });
    const mint = (scope: string | undefined, sub: string) => idp.mint(idp.claims({ sub, client_id: client.client_id, resource, scope, email: `${sub}@acme.com`, email_verified: true }));
    // The same host with a scope: a token, and a user created. (This also makes sure the resource's row exists.)
    const ok = await redeem(h, client, await mint("read", crypto.randomUUID()));
    expect(ok.status, ok.text).toBe(200);
    if (from !== "the options") await h.ctx.adapter.update({ model: "oauthResource", where: [{ field: "identifier", value: resource }], update: { allowedScopes: ["read"] } });
    const before = [await count("user"), await count("idJagJti")];
    const r = await redeem(h, client, await mint(undefined, crypto.randomUUID()));
    await rec.settle();
    expect(r.status, r.text).toBe(400);
    expect(r.body.error).toBe("invalid_scope");
    expect(rec.refused.at(-1)).toMatchObject({ reason: "no_scope", detail: "the resource has allowedScopes" });
    expect([await count("user"), await count("idJagJti")]).toEqual(before);
    // No row yet (the seed at startup failed, and oauth-provider retries it when it issues): the options decide.
    if (from === "the options") {
      await h.ctx.adapter.delete({ model: "oauthResource", where: [{ field: "identifier", value: resource }] });
      await redeem(h, client, await mint(undefined, crypto.randomUUID()));
      await rec.settle();
      expect(rec.refused.at(-1)).toMatchObject({ reason: "no_scope", detail: "the resource has allowedScopes" });
      expect([await count("user"), await count("idJagJti")]).toEqual(before);
    }
  });

  it("allowEmptyScope: the resource's row decides, as in oauth-provider, when the options list allowedScopes and the row doesn't", async () => {
    const idp = await testIdp();
    const resource = ownResource();
    const h = await receiverHost("oauth-provider", {
      receiver: { trustedIssuers: [{ issuer: idp.issuer, jwksUri: idp.jwksUri }], fetch: network(idp).fetch, allowEmptyScope: "when-absent" },
      resources: [{ identifier: resource, allowedScopes: ["read"] }],
    });
    const client = await createClient(h);
    const sub = crypto.randomUUID();
    await linkedUser(h, `id-jag:${idp.issuer}`, sub);
    const mint = (scope: string | undefined) => idp.mint(idp.claims({ sub, client_id: client.client_id, resource, scope }));
    expect((await redeem(h, client, await mint("read"))).status).toBe(200);
    // A row seeded before the options had the list looks like this: the seed never changes a row that exists.
    await h.ctx.adapter.update({ model: "oauthResource", where: [{ field: "identifier", value: resource }], update: { allowedScopes: null } });
    const r = await redeem(h, client, await mint(undefined));
    expect(r.status, r.text).toBe(200);
    expect(r.body.scope).toBe("");
  });

  it("the request may only pick a resource the ID-JAG names, even a registered one", async () => {
    const idp = await testIdp();
    const rec = recorder();
    const h = await receiverHost("oauth-provider", { receiver: { trustedIssuers: [{ issuer: idp.issuer, jwksUri: idp.jwksUri }], fetch: network(idp).fetch }, recorder: rec, resources: [MCP_RESOURCE, OTHER_RESOURCE] });
    const client = await createClient(h);
    const sub = crypto.randomUUID();
    await linkedUser(h, `id-jag:${idp.issuer}`, sub);
    const r = await redeem(h, client, await idp.mint(idp.claims({ sub, client_id: client.client_id, resource: MCP_RESOURCE })), { resource: OTHER_RESOURCE });
    expect(r.body.error).toBe("invalid_target");
    await rec.settle();
    expect(rec.refused.at(-1)?.reason).toBe("unknown_resource");
  });

  it("a client with no registered scope list still only gets the resource's scopes", async () => {
    const idp = await testIdp();
    const h = await receiverHost("oauth-provider", { receiver: { trustedIssuers: [{ issuer: idp.issuer, jwksUri: idp.jwksUri }], fetch: network(idp).fetch } });
    const client = await createClient(h, { scope: null });
    const sub = crypto.randomUUID();
    await linkedUser(h, `id-jag:${idp.issuer}`, sub);
    const r = await redeem(h, client, await idp.mint(idp.claims({ sub, client_id: client.client_id, scope: "read banana" })));
    expect(r.status, r.text).toBe(200);
    expect(r.body.scope).toBe("read");
  });

  it("two registered resources, no claim, no default: refused rather than guessed", async () => {
    const idp = await testIdp();
    const rec = recorder();
    const h = await receiverHost("oauth-provider", { receiver: { trustedIssuers: [{ issuer: idp.issuer, jwksUri: idp.jwksUri }], fetch: network(idp).fetch }, recorder: rec, resources: [MCP_RESOURCE, OTHER_RESOURCE] });
    const client = await createClient(h);
    const r = await redeem(h, client, await idp.mint(idp.claims({ client_id: client.client_id, resource: undefined })));
    expect(r.body.error).toBe("invalid_target");
    await rec.settle();
    expect(rec.refused.at(-1)?.reason).toBe("unknown_resource");
  });
});
