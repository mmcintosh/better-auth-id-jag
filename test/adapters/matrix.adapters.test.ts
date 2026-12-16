// The database-sensitive behaviour on real databases (CI's `adapters` job): the jti unique key under
// concurrency (single use, S3), the date comparisons of the sweeps, and concurrent first use
// converging on one link (D-A24). SQLite and D1 run the whole suite already; these are the ones that
// differ between databases: unique keys (MongoDB builds them only from named table-level indexes,
// D-033 in better-auth-saml-idp), transactions, date and boolean round trips, collations.
// ADAPTER_DB: postgres, mysql, mongodb (Kysely and MongoDB adapters), drizzle-postgres, drizzle-mysql,
// prisma-postgres. ADAPTER_URL: a server where the test may create databases. Skipped without them.
import { afterEach, describe, expect, it } from "vitest";
import { hasJti, recordJti, sweepAudit, sweepJtis, AUDIT_MODEL } from "../../src/core";
import { coreHost } from "../support/core-host";
import { acquireActiveSCIMUserLink } from "@better-auth/scim";
import { BASE, createClient, linkedUser, network, receiverHost, recorder, redeem, testIdp, uniqueEmail } from "../support/receiver-host";

const KIND = process.env.ADAPTER_DB;
const URL_ = process.env.ADAPTER_URL ?? "";
const enabled = !!KIND && !!URL_ && typeof navigator !== "undefined" && navigator.userAgent !== "Cloudflare-Workers";
if (process.env.ADAPTER_REQUIRED && !enabled) throw new Error("ADAPTER_REQUIRED is set, but ADAPTER_DB or ADAPTER_URL is empty");

const fresh = () => `idjag_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 6)}`;
type Raw = { database: unknown; url?: string; kysely: boolean; close(): Promise<void> };
const open: { close(): Promise<void> }[] = [];
afterEach(async () => {
  for (const d of open.splice(0).reverse()) await d.close();
});

async function connect(): Promise<Raw> {
  const kind = KIND as string;
  if (kind.endsWith("postgres")) {
    const { Pool } = await import("pg");
    const name = fresh();
    const admin = new Pool({ connectionString: URL_ });
    await admin.query(`CREATE DATABASE ${name}`);
    const url = new URL(URL_);
    url.pathname = `/${name}`;
    const pool = new Pool({ connectionString: url.toString(), max: 20 });
    pool.on("error", () => {});
    return { database: pool, url: url.toString(), kysely: true, async close() { await pool.end(); await admin.query(`DROP DATABASE IF EXISTS ${name} WITH (FORCE)`); await admin.end(); } };
  }
  if (kind.endsWith("mysql")) {
    const mysql = await import("mysql2/promise");
    const name = fresh();
    // MySQL 8.4 signs in with caching_sha2_password, which needs TLS or the server's public key; from 3.26.0 mysql2 asks
    // for that key only when told to. This server is a throwaway one on this machine, so nobody is on the path.
    const allowPublicKeyRetrieval = true;
    const admin = await mysql.createConnection({ uri: URL_, allowPublicKeyRetrieval });
    await admin.query(`CREATE DATABASE ${name}`);
    const url = new URL(URL_);
    url.pathname = `/${name}`;
    const pool = mysql.createPool({ uri: url.toString(), connectionLimit: 20, timezone: "Z", allowPublicKeyRetrieval });
    return { database: pool, kysely: true, async close() { await pool.end(); await admin.query(`DROP DATABASE IF EXISTS ${name}`); await admin.end(); } };
  }
  if (kind === "mongodb") {
    const { MongoClient } = await import("mongodb");
    const { mongodbAdapter } = await import("better-auth/adapters/mongodb");
    const client = new MongoClient(URL_);
    await client.connect();
    const db = client.db(fresh());
    // Better Auth's oauth-provider client creation inside a MongoDB transaction fails at commit on
    // an empty database, and hangs once the collections exist (D-019, upstream; no ID-JAG code is
    // involved). The adapter's transactions are off here: our code uses none, and the unique keys
    // under test are MongoDB's own indexes. Collections are created first, as a host's setup would.
    const { getAuthTables } = await import("better-auth/db");
    const { jwt } = await import("better-auth/plugins");
    const { mcp } = await import("@better-auth/mcp");
    const { auditSchema, jtiSchema } = await import("../../src/core");
    const tables = getAuthTables({ plugins: [jwt(), mcp({ loginPage: "/l", consentPage: "/c", resource: "https://x.test/mcp" }) as never, { id: "core", schema: { ...jtiSchema(), ...auditSchema() } }] } as never);
    for (const t of Object.values(tables)) await db.createCollection((t as { modelName: string }).modelName).catch(() => {});
    return { database: mongodbAdapter(db, { client, transaction: false }), kysely: false, async close() { await db.dropDatabase(); await client.close(); } };
  }
  throw new Error(`unknown ADAPTER_DB ${kind}`);
}

/**
 * The database the hosts use, prepared for `build(database, migrate)`: Kysely kinds migrate
 * themselves; MongoDB needs no migrations; Drizzle and Prisma get their tables from Better Auth's
 * migrator on the raw connection first (via a bootstrap host with the same plugins), then an ORM
 * adapter whose schema is built from those same options.
 */
async function prepare<T extends { ctx: { options: unknown } }>(build: (database: unknown, migrate: boolean) => Promise<T>, o: { transaction?: boolean } = {}): Promise<(migrateHint?: boolean) => Promise<T>> {
  const raw = await connect();
  open.push(raw);
  const kind = KIND as string;
  if (!kind.startsWith("drizzle") && !kind.startsWith("prisma")) return () => build(raw.database, raw.kysely);
  const bootstrap = await build(raw.database, true);
  const options = bootstrap.ctx.options as never;
  const schemas = await import("./orm-schemas");
  if (kind.startsWith("drizzle")) {
    const { drizzleAdapter } = await import("better-auth/adapters/drizzle");
    const pg = kind === "drizzle-postgres";
    const db = pg ? (await import("drizzle-orm/node-postgres")).drizzle(raw.database as never) : (await import("drizzle-orm/mysql2")).drizzle(raw.database as never);
    const schema = pg ? await schemas.drizzlePgSchema(options) : await schemas.drizzleMysqlSchema(options);
    const adapter = drizzleAdapter(db as never, { provider: pg ? "pg" : "mysql", schema: schema as never, ...(o.transaction ? { transaction: true } : {}) });
    return () => build(adapter, false);
  }
  const { mkdirSync, mkdtempSync, writeFileSync, rmSync } = await import("node:fs");
  const { join } = await import("node:path");
  const { execFileSync } = await import("node:child_process");
  const { pathToFileURL } = await import("node:url");
  const cache = join(process.cwd(), "node_modules/.cache");
  mkdirSync(cache, { recursive: true });
  const dir = mkdtempSync(join(cache, "idjag-prisma-"));
  writeFileSync(join(dir, "schema.prisma"), schemas.prismaSchema(options, join(dir, "client")));
  execFileSync(join(process.cwd(), "node_modules/.bin/prisma"), ["generate", "--schema", join(dir, "schema.prisma")], { stdio: "pipe" });
  const { PrismaClient } = (await import(pathToFileURL(join(dir, "client/client.ts")).href)) as { PrismaClient: new (o: unknown) => { $disconnect(): Promise<void> } };
  const { PrismaPg } = await import("@prisma/adapter-pg");
  const prisma = new PrismaClient({ adapter: new PrismaPg({ connectionString: raw.url as string }) });
  open.push({ async close() { await prisma.$disconnect(); rmSync(dir, { recursive: true, force: true }); } });
  const { prismaAdapter } = await import("better-auth/adapters/prisma");
  const adapter = prismaAdapter(prisma as never, { provider: "postgresql", ...(o.transaction ? { transaction: true } : {}) });
  return () => build(adapter, false);
}

const jti = (j: string, o: Partial<Parameters<typeof recordJti>[1]> = {}) => ({ side: "accepted" as const, jti: j, iss: "https://idp.example", aud: "https://as.example", sub: "u1", clientId: "c1", exp: Math.floor(Date.now() / 1000) + 300, clockSkewSeconds: 60, ...o });

describe.skipIf(!enabled)(`adapter matrix: ${KIND}`, () => {
  it("the jti unique key: 10 concurrent records across two instances, exactly one wins; then a replay", async () => {
    const make = await prepare((database, migrate) => coreHost(database, { migrate }));
    const [a, b] = [await make(), await make()];
    const j = crypto.randomUUID();
    const results = await Promise.all(Array.from({ length: 10 }, (_, i) => recordJti((i % 2 ? a : b).ctx.adapter, jti(j))));
    expect(results.filter(Boolean)).toHaveLength(1);
    expect(await recordJti(a.ctx.adapter, jti(j))).toBe(false);
    expect(await hasJti(b.ctx.adapter, "accepted", "https://idp.example", j)).toBe(true);
  });

  it("the sweeps compare dates correctly: expired jti and audit rows go, live ones stay", async () => {
    const make = await prepare((database, migrate) => coreHost(database, { migrate }));
    const h = await make();
    const old = crypto.randomUUID();
    const live = crypto.randomUUID();
    await recordJti(h.ctx.adapter, jti(old, { exp: Math.floor(Date.now() / 1000) - 10_000 }));
    await recordJti(h.ctx.adapter, jti(live));
    await sweepJtis(h.ctx.adapter);
    expect(await hasJti(h.ctx.adapter, "accepted", "https://idp.example", old)).toBe(false);
    expect(await hasJti(h.ctx.adapter, "accepted", "https://idp.example", live)).toBe(true);
    const at = new Date();
    for (const [id, days] of [["gone", -1], ["kept", 30]] as const)
      await h.ctx.adapter.create({ model: AUDIT_MODEL, data: { type: "id-jag.accepted", at, details: JSON.stringify({ id }), jti: id, expiresAt: new Date(at.getTime() + days * 86_400_000) } });
    await sweepAudit(h.ctx.adapter);
    const left = (await h.ctx.adapter.findMany<{ jti: string }>({ model: AUDIT_MODEL })).map((r) => r.jti);
    expect(left).toContain("kept");
    expect(left).not.toContain("gone");
  });

  for (const path of ["jit", "email-fallback"] as const) {
    it(`concurrent first use (${path}) across two instances converges on one user and one link, never a 500`, async () => {
      const idp = await testIdp();
      const providerId = `id-jag:${idp.issuer}`;
      const trust = path === "jit" ? { jitProvisioning: { trustEmailVerified: true } } : { emailFallback: { domains: ["corp.example"] } };
      const recs = [recorder(), recorder()] as const;
      let n = 0;
      const make = await prepare((database, migrate) => receiverHost("mcp", { receiver: { trustedIssuers: [{ issuer: idp.issuer, jwksUri: idp.jwksUri, ...trust }], fetch: network(idp).fetch }, database, migrate, recorder: recs[n++ % 2] as never }));
      const a = await make();
      const b = await make();
      const client = await createClient(a);
      const email = uniqueEmail("corp.example");
      if (path === "email-fallback") await a.ctx.internalAdapter.createUser({ email, name: "V", emailVerified: true }, { method: "admin" });
      const sub = crypto.randomUUID();
      const tokens = await Promise.all(Array.from({ length: Number(process.env.MATRIX_N ?? 6) }, () => idp.mint(idp.claims({ client_id: client.client_id, sub, email, email_verified: true }))));
      const results = await Promise.all(tokens.map((t, i) => redeem(i % 2 ? a : b, client, t)));
      for (const r of recs) await r.settle();
      for (const r of results) {
        expect(r.status, r.text).not.toBe(500);
        // A lost race is subject_unavailable (invalid_grant); a loser that finds the winner's user by email first is
        // unknown_subject (access_denied). Either way its code's generic body (D-059).
        if (r.status !== 200) expect([{ error: "invalid_grant", error_description: "The grant is invalid." }, { error: "access_denied", error_description: "The subject or client is not authorized for this request." }]).toContainEqual(r.body);
      }
      const accounts = await a.ctx.adapter.findMany<{ userId: string }>({ model: "account", where: [{ field: "providerId", value: providerId }, { field: "accountId", value: sub }] });
      expect(accounts).toHaveLength(1);
      const users = await a.ctx.adapter.findMany({ model: "user", where: [{ field: "email", value: email }] });
      expect(users).toHaveLength(1);
      const later = await redeem(a, client, await idp.mint(idp.claims({ client_id: client.client_id, sub, email })));
      expect(later.status, later.text).toBe(200);
    });
  }

  it("the email fallback never links a look-alike: an ID-JAG for josé@ doesn't take the verified jose@ (D-064)", async () => {
    const idp = await testIdp();
    const providerId = `id-jag:${idp.issuer}`;
    const rec = recorder();
    const make = await prepare((database, migrate) => receiverHost("mcp", { receiver: { trustedIssuers: [{ issuer: idp.issuer, jwksUri: idp.jwksUri, emailFallback: { domains: ["corp.example"] } }], fetch: network(idp).fetch }, database, migrate, recorder: rec as never }));
    const h = await make();
    const client = await createClient(h);
    const local = `jose-${crypto.randomUUID().slice(0, 8)}@corp.example`;
    const u = await h.ctx.internalAdapter.createUser({ email: local, name: "Jose", emailVerified: true }, { method: "admin" });
    const lookAlike = local.replace("jose", "josé");
    // The hazard is real here: MySQL's default collation ignores accents, so the database itself matches the two.
    const matched = await h.ctx.adapter.findOne<{ id: string }>({ model: "user", where: [{ field: "email", value: lookAlike }] });
    if (KIND?.endsWith("mysql")) expect(matched?.id).toBe(u.id);
    const sub = crypto.randomUUID();
    const r = await redeem(h, client, await idp.mint(idp.claims({ client_id: client.client_id, sub, email: lookAlike })));
    await rec.settle();
    expect(r.status, r.text).toBe(400);
    expect(r.body).toEqual({ error: "access_denied", error_description: "The subject or client is not authorized for this request." });
    expect(await h.ctx.adapter.findMany({ model: "account", where: [{ field: "providerId", value: providerId }] })).toEqual([]);
    // The real address still links.
    const ok = await redeem(h, client, await idp.mint(idp.claims({ client_id: client.client_id, sub: crypto.randomUUID(), email: local })));
    expect(ok.status, ok.text).toBe(200);
    expect(await h.ctx.adapter.findMany<{ userId: string }>({ model: "account", where: [{ field: "providerId", value: providerId }] })).toMatchObject([{ userId: u.id }]);
  });

  it("an ID-JAG for José never gets jose's user: the account key is compared exactly (RFC 7519 section 4.1.2)", async () => {
    const idp = await testIdp();
    const providerId = `id-jag:${idp.issuer}`;
    const rec = recorder();
    const make = await prepare((database, migrate) => receiverHost("mcp", { receiver: { trustedIssuers: [{ issuer: idp.issuer, jwksUri: idp.jwksUri }], fetch: network(idp).fetch }, database, migrate, recorder: rec as never }));
    const h = await make();
    const client = await createClient(h);
    const tag = crypto.randomUUID().slice(0, 8);
    const jose = await linkedUser(h, providerId, `jose-${tag}`);
    // The hazard is real here: MySQL's default collation ignores case and accents, so the database matches the two.
    const matched = await h.ctx.adapter.findMany<{ userId: string }>({ model: "account", where: [{ field: "providerId", value: providerId }, { field: "accountId", value: `JOSÉ-${tag}` }] });
    if (KIND?.endsWith("mysql")) expect(matched).toMatchObject([{ userId: jose.id }]);
    const r = await redeem(h, client, await idp.mint(idp.claims({ client_id: client.client_id, sub: `JOSÉ-${tag}` })));
    await rec.settle();
    expect(r.status, r.text).toBe(400);
    expect(r.body).toEqual({ error: "access_denied", error_description: "The subject or client is not authorized for this request." });
    const ok = await redeem(h, client, await idp.mint(idp.claims({ client_id: client.client_id, sub: `jose-${tag}` })));
    expect(ok.status, ok.text).toBe(200);
  });

  // @better-auth/scim needs native transactions; the MongoDB rows run without them (D-019).
  it.skipIf(KIND === "mongodb")("SCIM (D-027): a provisioned user resolves by sub, inside the adapter's transaction; deactivated, refused", async () => {
    const idp = await testIdp();
    const refusals: { reason: string; detail?: string | undefined }[] = [];
    const token = "scim-bearer-token-that-is-long-enough-for-the-plugin";
    const make = await prepare((database, migrate) =>
      receiverHost("mcp", {
        receiver: { trustedIssuers: [{ issuer: idp.issuer, jwksUri: idp.jwksUri, scim: { connectionId: "acme" } }], scim: { acquireActiveSCIMUserLink: acquireActiveSCIMUserLink as never }, fetch: network(idp).fetch, events: { onRefused: (e) => void refusals.push(e) } },
        scim: { connections: [{ id: "acme", credentials: [{ type: "bearer", id: "acme-token", token }] }] },
        database,
        migrate,
      }),
      // Drizzle and Prisma adapters have transactions off by default; @better-auth/scim needs them.
      { transaction: true },
    );
    const h = await make();
    const client = await createClient(h);
    const scimCall = (method: string, path: string, body: unknown) =>
      h.auth.handler(new Request(`${BASE}/api/auth/scim/v2${path}`, { method, headers: { authorization: `Bearer ${token}`, "content-type": "application/scim+json" }, body: JSON.stringify(body) }));
    const sub = crypto.randomUUID();
    const email = uniqueEmail();
    const created = await scimCall("POST", "/Users", { schemas: ["urn:ietf:params:scim:schemas:core:2.0:User"], userName: email, externalId: sub, emails: [{ value: email, primary: true }], active: true });
    expect(created.status, await created.clone().text()).toBe(201);
    const scimId = ((await created.json()) as { id: string }).id;
    const ok = await redeem(h, client, await idp.mint(idp.claims({ client_id: client.client_id, sub })));
    expect(ok.status, ok.text).toBe(200);
    // D-029: parallel redemptions for ONE user all succeed (16 by default, SCIM_PARALLEL to change) (each lookup bumps the SCIM revision, so they
    // conflict with each other; the retries with backoff must absorb that on a database that runs them
    // concurrently).
    const parallel = await Promise.all(Array.from({ length: Number(process.env.SCIM_PARALLEL ?? 16) }, async () => redeem(h, client, await idp.mint(idp.claims({ client_id: client.client_id, sub })))));
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(parallel.map((r) => r.status), JSON.stringify(refusals.map((e) => [e.reason, e.detail]))).toEqual(Array(Number(process.env.SCIM_PARALLEL ?? 16)).fill(200));
    const off = await scimCall("PATCH", `/Users/${scimId}`, { schemas: ["urn:ietf:params:scim:api:messages:2.0:PatchOp"], Operations: [{ op: "replace", path: "active", value: false }] });
    expect(off.status).toBe(200);
    const refused = await redeem(h, client, await idp.mint(idp.claims({ client_id: client.client_id, sub })));
    expect(refused.status).toBe(400);
  });
});
