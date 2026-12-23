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
}

/** The name of the secret that text holds, or null. */
export type FindSecret = (text: string) => string | null;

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

/**
 * Finds the run's secrets in text: a whole one or a long part of one, in any letter case, as it is, URL-encoded, or
 * (where asked) in base64. Text that is exactly one of `expected`, the values the tester itself asked for, holds none.
 */
export function secretFinder(secrets: readonly RunSecret[], expected: readonly string[] = []): FindSecret {
  const bySize = new Map<number, Map<string, string>>();
  for (const { name, value, base64 } of secrets) {
    if (typeof value !== "string" || value.trim().length < MIN_SECRET_CHARS) continue;
    const plain = [value, formEncoded(value)];
    for (const form of new Set([...plain, ...(base64 ? plain.flatMap(base64Forms) : [])].map((f) => f.toLowerCase()))) {
      const size = Math.min(RUN, form.length);
      const runs = bySize.get(size) ?? new Map<string, string>();
      for (let i = 0; i + size <= form.length; i++) if (!runs.has(form.slice(i, i + size))) runs.set(form.slice(i, i + size), name);
      bySize.set(size, runs);
    }
  }
  return (text) => {
    if (expected.includes(text)) return null;
    for (const form of new Set([text, urlDecoded(text), urlDecoded(text.replace(/\+/g, " "))].map((t) => t.toLowerCase()))) {
      for (const [size, runs] of bySize) {
        for (let i = 0; i + size <= form.length; i++) {
          const name = runs.get(form.slice(i, i + size));
          if (name !== undefined) return name;
        }
      }
    }
    return null;
  };
}

/** The secret in a JSON value: in any string, number or member name, however deep. A loop, so depth can't stop it. */
function secretIn(value: unknown, find: FindSecret): string | null {
  const left = [value];
  while (left.length > 0) {
    const v = left.pop();
    if (typeof v === "string" || typeof v === "number") {
      const name = find(String(v));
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
 * part of the ID token.
 */
export function secretInIdJag(idJag: string, find: FindSecret): { where: string; name: string } | null {
  const parts = idJag.split(".");
  if (parts.length !== 3) return null;
  for (const [kind, part] of [["header parameter", parts[0]], ["claim", parts[1]]] as const) {
    for (const [member, value] of Object.entries(decodePart(part ?? ""))) {
      const name = secretIn(value, find);
      if (name !== null) return { where: NAMED.has(member) ? `its ${member} ${kind}` : `a ${kind} of its own`, name };
    }
  }
  return null;
}

/** The answer's members a rule quotes. Never the tokens: they are read, and not quoted. */
const QUOTED = ["error", "error_description", "issued_token_type", "token_type", "scope", "expires_in"] as const;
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
  if (typeof body === "object" && body !== null) for (const k of QUOTED) if (Object.hasOwn(body, k)) (body as Record<string, unknown>)[k] = hide((body as Record<string, unknown>)[k]);
  const copy = checkExchange({ ...input, contentType: hide(input.contentType) as string | null, cacheControl: hide(input.cacheControl) as string | null, body });
  const results = real.results.map((r) => {
    if (held && QUOTES_ID_JAG.includes(r.id)) return { ...r, message: `The details are hidden: the ID-JAG repeats ${held.name}.` };
    const same = copy.results.find((c) => c.id === r.id);
    // The copy can fail where the answer passes (a media type with a secret after it): its message is then wrong.
    return same?.outcome === r.outcome ? { ...r, message: same.message } : { ...r, message: "The details are hidden: the answer repeats a secret from this run." };
  });
  return { report: { results, idJag: real.idJag, error: copy.error }, held };
}
