// Keeps a run's secrets out of what "Run the whole flow" shows and saves. The report quotes what the IdP answers, and
// an IdP can repeat what it was sent: the client's secret or the ID token in an error description, or in a claim of
// the ID-JAG. A quoted value that holds one is hidden. An ID-JAG that holds one isn't redeemed (index.ts), because the
// receiver keeps parts of each ID-JAG in its own records. Pure: no network, no database.
import { checkExchange, type ExchangeCheckInput, type ExchangeReport } from "better-auth-id-jag";

/** Text holds a secret when it has this many characters in a row from it, or all of a shorter one. */
const RUN = 16;
/** A shorter secret isn't looked for: it can't be told from ordinary text ("test" is in many addresses). */
export const MIN_SECRET_CHARS = 8;

export interface RunSecret {
  /** What the report calls it: the value itself is never shown. */
  name: string;
  value: unknown;
  /** Also look for it in base64, which is how an HTTP Basic header holds the client's secret. */
  base64?: boolean;
  /** One of the sign-in's tokens. */
  token?: boolean;
}

/** The name of the secret that text holds, or null. `userIds`: values that say who the user is (`userIdsIn`). */
export type FindSecret = (text: string, userIds?: readonly string[]) => string | null;

/** RFC 6749 section 2.3.1: how a client id and secret are encoded before HTTP Basic. */
const formEncoded = (s: string) => new URLSearchParams({ s }).toString().slice(2);

/**
 * How text looks inside base64 and base64url wherever it starts in the encoded data: at each place in a group of three
 * bytes, without the characters at the ends, which also depend on the bytes next to them.
 */
function base64Forms(text: string): string[] {
  const bytes = new TextEncoder().encode(text);
  return [0, 1, 2].flatMap((before) => {
    const all = new Uint8Array(before + bytes.length);
    all.set(bytes, before);
    const encoded = btoa(Array.from(all, (b) => String.fromCharCode(b)).join("")).replace(/=+$/, "");
    const own = encoded.slice([0, 2, 3][before], all.length % 3 === 0 ? undefined : -1);
    return [own, own.replace(/\+/g, "-").replace(/\//g, "_")];
  });
}

/** Every %XX run that is valid UTF-8, decoded; anything else is left as it is. */
const urlDecoded = (text: string) =>
  text.replace(/(?:%[0-9a-f]{2})+/gi, (run) => {
    try {
      return decodeURIComponent(run);
    } catch {
      return run;
    }
  });

/** A whole JWT in text: its three parts. It starts only where a run of these characters does, or long text takes seconds. */
const JWT = /(?<![\w-])[\w-]{8,}\.([\w-]{8,})\.([\w-]{16,})/g;

/** Whether a token is a JWT, signed (three parts) or encrypted (five), and not text that only has as many dots. */
function isJwt(token: string): boolean {
  const parts = token.split(".");
  return (parts.length === 3 || parts.length === 5) && typeof decodePart(parts[0] ?? "").alg === "string";
}

/**
 * What identifies a token. Of a JWT, all but its header, which is the same in every token signed with that key. Of any
 * other token, all of it.
 */
const ownPart = (token: string) => (isJwt(token) ? token.slice(token.indexOf(".") + 1) : token);

/** The text values of a token's claims, such as the user's id: a token may be made from one, and it is no secret. */
function claimValues(token: unknown): string[] {
  return typeof token === "string" ? Object.values(decodePart(token.split(".")[1] ?? "")).filter((v): v is string => typeof v === "string") : [];
}

/** Whether value is a whole piece of token, between its ends or punctuation, as an id it was made from is. */
function isPieceOf(token: string, value: string): boolean {
  const wordAt = (i: number) => /[a-z0-9]/i.test(token.charAt(i));
  for (let at = token.indexOf(value); at !== -1; at = token.indexOf(value, at + 1)) if (!wordAt(at - 1) && !wordAt(at + value.length)) return true;
  return false;
}

type Runs = Map<number, Map<string, string[]>>;

function indexRuns(secrets: readonly RunSecret[]): Runs {
  const bySize: Runs = new Map();
  for (const { name, value, base64, token } of secrets) {
    if (typeof value !== "string" || value.trim().length < MIN_SECRET_CHARS) continue;
    const own = token ? ownPart(value) : value;
    const plain = [own, formEncoded(own)];
    for (const form of new Set([...plain, ...(base64 ? plain.flatMap(base64Forms) : [])].map((f) => f.toLowerCase()))) {
      const size = Math.min(RUN, form.length);
      const runs = bySize.get(size) ?? new Map<string, string[]>();
      for (let i = 0; i + size <= form.length; i++) {
        const run = form.slice(i, i + size);
        const names = runs.get(run);
        if (!names) runs.set(run, [name]);
        else if (!names.includes(name)) names.push(name);
      }
      bySize.set(size, runs);
    }
  }
  return bySize;
}

/** For each position in text, how far a known value that starts there or before it reaches. */
function knownReach(text: string, known: readonly string[]): Uint32Array {
  const reach = new Uint32Array(text.length);
  for (const v of known) for (let at = text.indexOf(v); at !== -1; at = text.indexOf(v, at + 1)) reach[at] = Math.max(reach[at] ?? 0, at + v.length);
  for (let i = 1; i < reach.length; i++) reach[i] = Math.max(reach[i] ?? 0, reach[i - 1] ?? 0);
  return reach;
}

/** Counts, for each secret, the runs of it in text that aren't inside one of the known values. */
function countRuns(text: string, runs: Runs, known: readonly string[], hits: Map<string, number>): void {
  let reach: Uint32Array | undefined;
  for (const [size, names] of runs) {
    for (let i = 0; i + size <= text.length; i++) {
      const found = names.get(text.slice(i, i + size));
      if (!found) continue;
      reach ??= knownReach(text, known);
      if ((reach[i] ?? 0) < i + size) for (const name of found) hits.set(name, (hits.get(name) ?? 0) + 1);
    }
  }
}

/**
 * The values that may be left out of a search for tokens, because what they share with a token is no secret: it can be
 * made from the user's id. Not when that would leave under RUN characters of the token unknown, and never a part of a JWT.
 */
function harmless(values: readonly string[], tokens: readonly RunSecret[]): string[] {
  let left = [...values];
  for (const { value } of tokens) {
    if (typeof value !== "string") continue;
    const own = value.toLowerCase();
    if (own.length < MIN_SECRET_CHARS) continue;
    const size = Math.min(RUN, own.length);
    const runsOf = (text: string) => Array.from({ length: Math.max(0, text.length - size + 1) }, (_, i) => text.slice(i, i + size));
    const ownRuns = new Set(runsOf(own));
    const sharing = new Set(left.filter((v) => runsOf(v).some((run) => ownRuns.has(run))));
    if (sharing.size === 0) continue;
    const shared = new Set([...sharing].flatMap(runsOf));
    let unknown = 0;
    let end = 0;
    for (let i = 0; i < own.length; i++) {
      if (shared.has(own.slice(i, i + size))) end = i + size;
      if (i >= end) unknown++;
    }
    if (isJwt(value) || unknown < RUN) left = left.filter((v) => !sharing.has(v));
  }
  return left;
}

/**
 * Finds the run's secrets in text: a whole one or a long part of one, in any letter case, as it is, URL-encoded, or
 * (where asked) in base64. Of several, the one that most of the text is from. What stands inside a known value isn't a
 * secret: `expected`, what the tester itself asked for, and for a token, who the user is (`harmless`), from the claims
 * of the ID token (`idToken`) and of the ID-JAG that is searched (`userIds`).
 */
export function secretFinder(secrets: readonly RunSecret[], expected: readonly string[] = [], idToken?: unknown): FindSecret {
  const tokens = secrets.filter((s) => s.token);
  const jwt = (s: RunSecret) => typeof s.value === "string" && isJwt(s.value);
  const jwtRuns = indexRuns(tokens.filter(jwt));
  const opaqueRuns = indexRuns(tokens.filter((s) => !jwt(s)));
  const otherRuns = indexRuns(secrets.filter((s) => !s.token));
  const lower = (values: readonly string[]) => [...new Set(values.map((v) => v.toLowerCase()))].filter((v) => v.length >= MIN_SECRET_CHARS);
  const asked = lower(expected);
  const claims = lower(claimValues(idToken));
  const knownWith = (userIds: readonly string[]) => [...asked, ...harmless([...claims, ...lower(userIds).filter((v) => tokens.some((t) => typeof t.value === "string" && isPieceOf(t.value.toLowerCase(), v)))], tokens)];
  const knownFor = new WeakMap<readonly string[], string[]>();
  const noUserIds: readonly string[] = [];
  const signedByRun = (signature: string) => {
    const hits = new Map<string, number>();
    countRuns(signature.toLowerCase(), jwtRuns, [], hits);
    return hits.size > 0;
  };
  return (text, userIds = noUserIds) => {
    const known = knownFor.get(userIds) ?? knownWith(userIds);
    knownFor.set(userIds, known);
    const hits = new Map<string, number>();
    for (const form of new Set([text, urlDecoded(text), urlDecoded(text.replace(/\+/g, " "))])) {
      countRuns(form.toLowerCase(), otherRuns, asked, hits);
      countRuns(form.toLowerCase(), opaqueRuns, known, hits);
      // Another whole JWT from the same IdP can begin its claims as the run's do: its signature says it isn't one.
      countRuns(form.replace(JWT, (whole: string, _claims: string, signature: string) => (signedByRun(signature) ? whole : " ")).toLowerCase(), jwtRuns, known, hits);
    }
    return [...hits].reduce<[string, number] | null>((most, hit) => (most && most[1] >= hit[1] ? most : hit), null)?.[0] ?? null;
  };
}

/** The secret in a JSON value: in any string, number or member name, however deep. A loop, so depth can't stop it. */
function secretIn(value: unknown, find: FindSecret, userIds?: readonly string[]): string | null {
  const left = [value];
  while (left.length > 0) {
    const v = left.pop();
    if (typeof v === "string" || typeof v === "number") {
      const name = find(String(v), userIds);
      if (name !== null) return name;
    } else if (Array.isArray(v)) for (const x of v) left.push(x);
    else if (typeof v === "object" && v !== null) for (const [k, x] of Object.entries(v)) left.push(k, x);
  }
  return null;
}

const hiddenText = (name: string) => `(hidden: it repeats ${name})`;

/** The value as a report may quote it: itself, or what says it is hidden. Before it is cut short, never after. */
export function hideSecret(value: unknown, find: FindSecret): unknown {
  const name = secretIn(value, find);
  return name === null ? value : hiddenText(name);
}

/** The header parameters and claims a report may name; any other name is the IdP's own text. */
const NAMED = new Set(["typ", "alg", "kid", "x5t", "x5t#S256", "crit", "iss", "sub", "aud", "client_id", "jti", "exp", "iat", "nbf", "resource", "scope", "act", "sub_id", "aud_sub", "email", "tenant", "cnf", "authorization_details", "auth_time", "acr", "amr"]);

/** Claims with a few standard values, which no rule quotes and the receiver doesn't keep: "password" is one of them. */
const NEVER_KEPT = new Set(["acr", "amr"]);

/** The claims that say who the user is. An IdP can make an opaque token from one, such as "<email>.<random text>". */
const USER_IDS = ["sub", "email", "aud_sub", "tenant", "sub_id", "act", "preferred_username", "upn", "unique_name", "name", "nickname", "phone_number", "oid", "tid", "sid"];
/** Where sub_id (RFC 9493) and act hold theirs. */
const USER_ID_MEMBERS = ["sub", "email", "id", "uri"];

function userIdsIn(claims: Record<string, unknown>): string[] {
  const values = USER_IDS.flatMap((k) => {
    const v = claims[k];
    return typeof v === "object" && v !== null ? USER_ID_MEMBERS.map((m) => (v as Record<string, unknown>)[m]) : [v];
  });
  return values.filter((v): v is string => typeof v === "string");
}

/** A part of a JWT, read as leniently as the checker reads it (decodePart in src/core/check.ts). */
function decodePart(part: string): Record<string, unknown> {
  try {
    const bin = atob(part.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(part.length / 4) * 4, "="));
    const json: unknown = JSON.parse(new TextDecoder().decode(Uint8Array.from(bin, (c) => c.charCodeAt(0))));
    return typeof json === "object" && json !== null && !Array.isArray(json) ? (json as Record<string, unknown>) : {};
  } catch {
    return {};
  }
}

/**
 * Where an ID-JAG holds one of the run's secrets, and which, or null. Its decoded header and claims are searched, not
 * the token: two tokens from one IdP often begin with the same characters, so the token itself would seem to hold
 * part of the ID token. An IdP that answers with the ID token itself gets the ID-JAG's own rules, which say what is wrong.
 */
export function secretInIdJag(idJag: string, find: FindSecret): { where: string; name: string } | null {
  const parts = idJag.split(".");
  if (parts.length !== 3) return null;
  const userIds = userIdsIn(decodePart(parts[1] ?? ""));
  for (const [kind, part] of [["header parameter", parts[0]], ["claim", parts[1]]] as const) {
    for (const [member, value] of Object.entries(decodePart(part ?? ""))) {
      if (NEVER_KEPT.has(member)) continue;
      const name = (NAMED.has(member) ? null : find(member)) ?? secretIn(value, find, userIds);
      if (name !== null) return { where: NAMED.has(member) ? `its ${member} ${kind}` : `a ${kind} of its own`, name };
    }
  }
  return null;
}

/**
 * The answer's members a rule quotes: these whatever their type, and these only when they are text (another type is a
 * failure of its own, reported without the value). Never the tokens: they are read, and not quoted.
 */
const QUOTED = ["issued_token_type", "token_type", "expires_in"];
const QUOTED_TEXT = ["error", "error_description", "scope"];
/** The rules that quote the ID-JAG's own claims beside the answer. */
const QUOTES_ID_JAG = ["exchange.scope", "exchange.resource_echo"];

/**
 * checkExchange, with the run's secrets hidden. Every outcome is the real answer's; only messages change. They are the
 * checker's own, for a copy of the answer in which the quoted values that hold a secret are hidden.
 */
export function checkExchangeHiding(input: ExchangeCheckInput, find: FindSecret): { report: ExchangeReport; held: { where: string; name: string } | null } {
  const real = checkExchange(input);
  const held = real.idJag === null ? null : secretInIdJag(real.idJag, find);
  const hide = (v: unknown) => hideSecret(v, find);
  const body = typeof input.body === "object" && input.body !== null && !Array.isArray(input.body) ? { ...(input.body as Record<string, unknown>) } : input.body;
  if (typeof body === "object" && body !== null) {
    const members = body as Record<string, unknown>;
    for (const k of [...QUOTED, ...QUOTED_TEXT.filter((t) => typeof members[t] === "string")]) if (Object.hasOwn(members, k)) members[k] = hide(members[k]);
  }
  const copy = checkExchange({ ...input, contentType: hide(input.contentType) as string | null, cacheControl: hide(input.cacheControl) as string | null, body });
  const results = real.results.map((r) => {
    if (held && QUOTES_ID_JAG.includes(r.id)) return { ...r, message: `The details are hidden: the ID-JAG repeats ${held.name}.` };
    const same = copy.results.find((c) => c.id === r.id);
    // The copy can fail where the answer passes (a media type with a secret after it): its message is then wrong.
    return same?.outcome === r.outcome ? { ...r, message: same.message } : { ...r, message: "The details are hidden: the answer repeats a secret from this run." };
  });
  return { report: { results, idJag: real.idJag, error: copy.error }, held };
}
