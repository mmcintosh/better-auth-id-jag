// What the public tester looks for when it hides a run's secrets (examples/workers/tester/src/secrets.ts). The whole
// run, with an IdP that repeats them, is in tester-flow.test.ts.
import { encodeBasicCredentials } from "@better-auth/core/oauth2";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { describe, expect, it } from "vitest";
import { checkExchange, type ExchangeCheckInput, ID_JAG_TOKEN_TYPE } from "../../src";
import { gradeProbe, PROBES } from "../../examples/workers/tester/src/probes";
import { checkExchangeHiding, hideSecret, secretFinder, secretInIdJag } from "../../examples/workers/tester/src/secrets";

// With characters that URL encoding, form encoding and base64 each write differently.
// biome-ignore lint/security/noSecrets: made up for this test.
const SECRET = "q7Zt+4/vK:mW2%xR9pLs8dYh";
const client = { name: "the client's secret", value: SECRET, base64: true };
const b64url = (v: unknown) => btoa(typeof v === "string" ? v : JSON.stringify(v)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const unsigned = (claims: Record<string, unknown>, header: Record<string, unknown> = {}) => `${b64url(header)}.${b64url(claims)}.AAAA`;

describe("tester: finding a run's secrets", () => {
  it("finds a secret as it is, in any case, URL-encoded, in base64 at any place, and a piece of 16 characters", () => {
    const find = secretFinder([client]);
    for (const text of [SECRET, `Bad client_secret ${SECRET}.`, SECRET.toUpperCase(), encodeURIComponent(SECRET), [...SECRET].map((c) => `%${c.charCodeAt(0).toString(16)}`).join(""), new URLSearchParams({ s: SECRET }).toString(), SECRET.slice(3, 19), btoa(SECRET), btoa(`a${SECRET}`), btoa(`ab${SECRET}`), b64url(`abc${SECRET}z`)]) expect(find(text), text).toBe(client.name);
    // HTTP Basic form-encodes the secret first, and puts the client id before it, whatever its length.
    for (const id of ["a", "ab", "abc", "idp-client"]) expect(find(encodeBasicCredentials(id, SECRET)), id).toBe(client.name);
    expect(find(SECRET.slice(0, 15))).toBeNull();
  });

  it("searches the longest answer the tester reads without a long wait", () => {
    const find = secretFinder([{ name: "t", value: `${"ab".repeat(40)}c`, token: true }], ["ab".repeat(10)]);
    const started = Date.now();
    expect(find("x1".repeat(32_768))).toBeNull();
    expect(find("ab".repeat(32_768))).toBeNull();
    expect(Date.now() - started).toBeLessThan(3_000);
  });

  it("leaves other text alone: ordinary messages, and the client id in base64", () => {
    const find = secretFinder([client, { name: "the ID token", value: undefined }]);
    for (const text of ["", "The client secret is invalid", "User jane@example.com is not assigned to this app", btoa("idp-client-with-a-long-id:"), "100% sure %zz"]) expect(find(text), text).toBeNull();
  });

  it("a secret of 8 characters is found whole; a shorter one isn't looked for", () => {
    expect(secretFinder([{ name: "s", value: "hunter22" }])("wrong: hunter22!")).toBe("s");
    expect(secretFinder([{ name: "s", value: "hunter22" }])("wrong: hunter2")).toBeNull();
    expect(secretFinder([{ name: "s", value: "test", base64: true }])("test-user@example.com")).toBeNull();
  });

  it("a known value isn't a secret where it stands alone, and a secret that begins with it is still found", () => {
    const find = secretFinder([{ name: "the client's secret", value: "my-company-app-prod-secret" }], ["my-company-app-prod"]);
    expect(find("Client my-company-app-prod may not use token exchange")).toBeNull();
    expect(find("Client my-company-app-prod sent my-company-app-prod-secret")).toBe("the client's secret");
    const short = secretFinder([{ name: "s", value: "tester-app" }], ["my-tester-app"]);
    expect(short("Client my-tester-app isn't allowed")).toBeNull();
    expect(short("Client my-tester-app sent tester-app")).toBe("s");
  });

  it("a token made from the user's id: the id isn't a secret, the token is", () => {
    const sub = "8f14e45f-ceea-467f-9575-1d2f3a4b5c6d";
    const opaque = `${sub}.kT93hXv0LqPz-kT93hXv0LqPz`;
    const token = { name: "the access token", value: opaque, token: true };
    const find = secretFinder([client, token], [], unsigned({ sub }));
    expect(secretInIdJag(unsigned({ sub }), find)).toBeNull();
    expect(find(`User ${sub} is not assigned to this app`)).toBeNull();
    expect(secretInIdJag(unsigned({ sub: opaque }), find)).toEqual({ where: "its sub claim", name: "the access token" });
    // The client's secret is one wherever it is, even if the ID token holds it too; so is a token in a claim.
    expect(secretFinder([client], [], unsigned({ sub: SECRET }))(SECRET)).toBe(client.name);
    expect(secretFinder([token], [], unsigned({ note: opaque }))(opaque)).toBe("the access token");
  });

  it("a token made from a user claim only the ID-JAG has: the claim isn't a secret, the token and its other parts are", () => {
    const email = "jane.doe@example.org";
    const random = "abcabcabcabdabdabdab";
    const opaque = `${email}.${random}`;
    const find = secretFinder([{ name: "the refresh token", value: opaque, token: true }], [], unsigned({ sub: "u1" }));
    for (const claims of [{ email }, { sub: email.toUpperCase() }, { act: { sub: email } }, { sub_id: { format: "email", email } }, { preferred_username: email }]) expect(secretInIdJag(unsigned(claims), find), JSON.stringify(claims)).toBeNull();
    for (const claims of [{ email: opaque }, { email, jti: random }, { email: opaque.slice(0, -4) }, { email, act: { sub: opaque } }, { sub: random.slice(2) }]) expect(secretInIdJag(unsigned(claims), find)?.name, JSON.stringify(claims)).toBe("the refresh token");
  });

  it("a user's id that is nearly all of a token is still that token, whichever claims it is in", () => {
    const random = "abcabcabcabdabdabdababcabcabcabdabdabdab";
    const token = (value: string) => ({ name: "the refresh token", value, token: true });
    expect(secretInIdJag(unsigned({ sub: random }), secretFinder([token(`r.${random}`)]))?.name).toBe("the refresh token");
    const two = [random.slice(0, 20), "xyzxyzxyzxywxywxywxy"];
    expect(secretInIdJag(unsigned({ sub: two[0], email: two[1] }), secretFinder([token(two.join("."))]))?.name).toBe("the refresh token");
    // The same for a claim of the ID token: with 15 characters more, too little of the token is unknown; with 16, enough.
    for (const [more, found] of [["-1234567890abcd", "the refresh token"], ["-1234567890abcde", null]] as const) {
      const find = secretFinder([token(random + more)], [], unsigned({ sid: random }));
      expect(find(`Session ${random} has ended`)).toBe(found);
      expect(find(random + more)).toBe("the refresh token");
    }
  });

  it("a token inside text that looks like a JWT is found, and one with two dots isn't taken for a JWT", () => {
    const value = "abcabcabcabdabdabdab";
    const find = secretFinder([{ name: "the access token", value, token: true }]);
    for (const text of [`${value}.expired1.0123456789abcdef0`, `prefix12.${value}.0123456789abcdef0`]) expect(find(text)).toBe("the access token");
    expect(secretFinder([{ name: "the access token", value: `${value}.12345678.x`, token: true }])(value)).toBe("the access token");
  });

  it("a JWT's signature or claims used as the user's id are still part of a token", () => {
    const access = unsigned({ jti: "0123456789abcdef0123456789" }, { alg: "RS256" }).replace("AAAA", "Zx9".repeat(12));
    const find = secretFinder([{ name: "the access token", value: access, token: true }]);
    for (const piece of access.split(".").slice(1)) expect(secretInIdJag(unsigned({ sub: piece }), find)?.name).toBe("the access token");
  });

  it("an ID token's claim that holds another token without its header, in other letters, or only its signature, doesn't make it known", () => {
    const access = unsigned({ jti: "0123456789abcdef0123456789" }, { alg: "RS256" }).replace("AAAA", "Zx9".repeat(12));
    for (const note of [access.slice(access.indexOf(".") + 1), access.toUpperCase(), access.slice(access.lastIndexOf(".") + 1)]) expect(secretFinder([{ name: "the access token", value: access, token: true }], [], unsigned({ note }))(note)).toBe("the access token");
  });

  it("standard sign-in methods in amr and acr aren't secrets", () => {
    const find = secretFinder([{ name: "s", value: "password" }]);
    expect(secretInIdJag(unsigned({ amr: ["password"], acr: "password" }), find)).toBeNull();
    expect(secretInIdJag(unsigned({ jti: "password" }), find)?.where).toBe("its jti claim");
  });

  it("looks in every value and member name of an object, however deep", () => {
    const find = secretFinder([client]);
    expect(hideSecret({ a: [1, { b: SECRET }] }, find)).toContain("hidden");
    expect(hideSecret({ [SECRET]: 1 }, find)).toContain("hidden");
    expect(hideSecret(1234567890123, secretFinder([{ name: "s", value: "1234567890123" }]))).toContain("hidden");
    const fine = { a: [1, null, true, { b: "x" }] };
    expect(hideSecret(fine, find)).toBe(fine);
    let deep: unknown = SECRET;
    for (let i = 0; i < 50_000; i++) deep = [deep];
    expect(hideSecret(deep, find)).toContain("hidden");
  });

  it("two real tokens from one IdP: the ID-JAG isn't taken for the ID token, even when it is the ID token", async () => {
    const { privateKey, publicKey } = await generateKeyPair("RS256", { extractable: true });
    expect((await exportJWK(publicKey)).kty).toBe("RSA");
    const shared = { iss: "https://idp.example.org", sub: "8f14e45f-ceea-467f-9575-1d2f3a4b5c6d", email: "jane.doe@example.org", sid: "session-0123456789abcdef", jti: "0123456789abcdef0123456789abcdef", iat: 1_800_000_000, exp: 1_800_000_300 };
    const sign = (claims: Record<string, unknown>, typ?: string) => new SignJWT({ ...shared, ...claims }).setProtectedHeader({ alg: "RS256", kid: "key-2026-12", ...(typ ? { typ } : {}) }).sign(privateKey);
    const idToken = await sign({ aud: "idp-client", nonce: "n-0S6_WzA2Mj" });
    const idJag = await sign({ aud: "https://rs.example.org", client_id: "c1", scope: "read" }, "oauth-id-jag+jwt");
    const accessToken = await sign({ aud: "https://api.example.org" });
    const find = secretFinder([client, { name: "the ID token", value: idToken, token: true }, { name: "the access token", value: accessToken, token: true }], [], idToken);
    expect(secretInIdJag(idJag, find)).toBeNull();
    expect(secretInIdJag(idToken, find)).toBeNull();
    // Each is named for what it is, whole or cut short, though they begin the same.
    for (const [name, token] of [["the ID token", idToken], ["the access token", accessToken]] as const) for (const text of [token, `bad token ${token}.`, token.slice(0, -5), token.slice(-60)]) expect(find(text), name).toBe(name);
    expect(find(idToken.slice(0, idToken.indexOf(".") + 60))).not.toBeNull();
    // A third token, with the same key and the same first claims, isn't one of them; nor is a header alone.
    const other = await sign({ aud: "another" });
    expect(other.slice(0, 200)).toBe(idToken.slice(0, 200));
    expect(find(`unexpected ${other}`)).toBeNull();
    expect(secretInIdJag(await sign({ act: { sub: other } }), find)).toBeNull();
    expect(find(idToken.slice(0, idToken.indexOf(".")))).toBeNull();
    // The client's secret inside another token's claims is still found.
    expect(find(unsigned({ note: SECRET }).replace("AAAA", "A".repeat(43)))).toBe(client.name);
    expect(secretInIdJag(await sign({ act: { sub: idToken } }), find)).toEqual({ where: "its act claim", name: "the ID token" });
  });

  it("says where an ID-JAG holds a secret, never in the IdP's own words", () => {
    const find = secretFinder([client]);
    expect(secretInIdJag(unsigned({ jti: SECRET }), find)?.where).toBe("its jti claim");
    expect(secretInIdJag(unsigned({}, { kid: SECRET }), find)?.where).toBe("its kid header parameter");
    expect(secretInIdJag(unsigned({ [SECRET]: 1 }), find)?.where).toBe("a claim of its own");
    expect(secretInIdJag(unsigned({}, { [SECRET]: 1 }), find)?.where).toBe("a header parameter of its own");
    // Standard base64, which jose refuses and the checker reads (and would quote).
    const standard = `${btoa("{}")}.${btoa(JSON.stringify({ scope: `${SECRET}>>>???` }))}.AAAA`;
    expect(standard).toMatch(/[+/]/);
    expect(secretInIdJag(standard, find)?.where).toBe("its scope claim");
    expect(secretInIdJag("not a token", find)).toBeNull();
    expect(secretInIdJag("a.b.c", find)).toBeNull();
  });
});

describe("tester: the exchange's report with secrets hidden", () => {
  const find = secretFinder([client]);
  const idJag = (claims: Record<string, unknown> = {}) => unsigned({ scope: "read", resource: "https://rs.example.org/mcp", iat: 1_800_000_000, exp: 1_800_000_300, ...claims });
  const answer = (body: Record<string, unknown> = {}, o: Partial<ExchangeCheckInput> = {}): ExchangeCheckInput => ({ status: 200, contentType: "application/json", cacheControl: "no-store", body: { issued_token_type: ID_JAG_TOKEN_TYPE, token_type: "N_A", access_token: idJag(), expires_in: 300, ...body }, requestedScope: "read", requestedResources: ["https://rs.example.org/mcp"], ...o });

  it("an answer without a secret is reported as checkExchange reports it", () => {
    for (const a of [answer(), answer({ scope: "write", token_type: "Bearer" }), answer({}, { status: 400, body: { error: "access_denied", error_description: "not assigned" } }), answer({}, { body: null }), answer({}, { body: [] })]) expect(checkExchangeHiding(a, find)).toEqual({ report: checkExchange(a), held: null });
  });

  it("every value a rule quotes is hidden, and every outcome is the real answer's", () => {
    const cases: ExchangeCheckInput[] = [
      answer({}, { status: 400, body: { error: SECRET, error_description: "no" } }),
      answer({}, { status: 400, body: { error: "invalid_client", error_description: `Bad secret ${SECRET}` } }),
      // The description is cut at about 120 characters: the secret starts before the cut and ends after it.
      answer({}, { status: 400, body: { error: "invalid_client", error_description: `${"x".repeat(105)}${SECRET}` } }),
      answer({}, { body: { error: "invalid_client", error_description: SECRET } }),
      ...["issued_token_type", "token_type", "scope", "expires_in"].map((k) => answer({ [k]: SECRET })),
      answer({ issued_token_type: { nested: SECRET } }),
      answer({ expires_in: [SECRET] }),
      answer({}, { contentType: `text/${SECRET}` }),
      answer({}, { cacheControl: SECRET }),
      // Passes, and a hidden Content-Type or Cache-Control wouldn't.
      answer({}, { contentType: `application/json; x=${SECRET}`, cacheControl: `no-store, x=${SECRET}` }),
      answer({ access_token: idJag({ scope: `read ${SECRET}` }) }),
      answer({ access_token: idJag({ resource: ["https://rs.example.org/mcp", SECRET] }) }),
    ];
    for (const c of cases) {
      const { report } = checkExchangeHiding(c, find);
      const real = checkExchange(c);
      expect(report.results.map((r) => [r.id, r.outcome, r.level, r.cite])).toEqual(real.results.map((r) => [r.id, r.outcome, r.level, r.cite]));
      expect(report.idJag).toBe(real.idJag);
      const text = JSON.stringify({ results: report.results, error: report.error });
      for (const piece of [SECRET, SECRET.slice(0, 10)]) expect(text).not.toContain(piece);
    }
    // A member of the wrong type is a failure of its own: the report still says that one.
    for (const wrong of [answer({ scope: ["read", SECRET] }), answer({}, { status: 400, body: { error: { detail: SECRET } } }), answer({ error: { detail: SECRET }, access_token: undefined }), answer({}, { status: 400, body: { error: "invalid_client", error_description: [SECRET] } })]) {
      expect(JSON.stringify(checkExchange(wrong))).not.toContain(SECRET);
      expect(checkExchangeHiding(wrong, find).report).toEqual(checkExchange(wrong));
    }
    // A rule that passes doesn't get the message of the copy, where it fails.
    const passing = checkExchangeHiding(answer({}, { contentType: `application/json; x=${SECRET}` }), find).report.results.find((r) => r.id === "exchange.status");
    expect(passing).toMatchObject({ outcome: "pass", message: "The details are hidden: the answer repeats a secret from this run." });
    expect(checkExchangeHiding(cases[1] as ExchangeCheckInput, find).report.results[0]?.message).toContain("error \"invalid_client\", \"(hidden: it repeats the client's secret)\"");
  });

  it("a probe's grade is the real answer's, and its message hides the secret", () => {
    const probe = PROBES.find((p) => !p.codeRequired);
    if (!probe) throw new Error("no probe");
    const hide = (v: string) => String(hideSecret(v, find));
    const graded = gradeProbe(probe, { ok: true, status: 400, json: { error: `${"x".repeat(50)}${SECRET}` } }, hide);
    expect(graded.outcome).toBe("warn");
    expect(graded.message).toContain("hidden");
    expect(graded.message).not.toContain(SECRET.slice(0, 10));
    // The expected code still passes when the client's secret is that word.
    const word = secretFinder([{ name: "s", value: probe.expected }]);
    expect(gradeProbe(probe, { ok: true, status: 400, json: { error: probe.expected } }, (v) => String(hideSecret(v, word))).outcome).toBe("pass");
  });
});
