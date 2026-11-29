// Routes: Better Auth under /api/auth (and the /.well-known documents), POST /setup (registers a
// client, an AI agent or an app, as a confidential client here; with "link" links an existing client to this
// server's /mcp, with "rotate" gives one a new secret; x-setup-key), and /mcp: four tools
// (`whoami`, `list_notes`, `add_note`, `delete_note`), for an access token audience-bound to this server's /mcp.
//
// /mcp checks the access token with requireMcpAuth (@better-auth/mcp): signature with this server's own keys, `iss` =
// this authorization server, `aud` = this /mcp, unexpired; a 401 carries the RFC 9728 challenge. Since Better Auth
// 1.7.25 it reads the keys in process (better-auth#12501): before, it fetched them by URL, and a Worker can't fetch
// its own address, so this example checked tokens itself.
import { requireMcpAuth } from "@better-auth/mcp";
import { withExecutionContext } from "../../background";
import { createAuth, type Env } from "./auth";

const cache = new Map<string, ReturnType<typeof createAuth>>();
const authFor = (env: Env, origin: string) => {
  let auth = cache.get(origin);
  if (!auth) {
    auth = createAuth(env, origin);
    cache.set(origin, auth);
  }
  return auth;
};

async function setup(request: Request, env: Env, origin: string): Promise<Response> {
  if (!env.SETUP_KEY || request.headers.get("x-setup-key") !== env.SETUP_KEY) return new Response("forbidden", { status: 403 });
  const { email, password, name, tokenEndpointAuthMethod = "client_secret_basic", link, rotate } = (await request.json()) as { email: string; password: string; name?: string; tokenEndpointAuthMethod?: string; link?: string; rotate?: string };
  // VS Code and xaa.dev's tester send the secret in the body (client_secret_post); Better Auth holds a
  // client to the method it was registered with.
  if (tokenEndpointAuthMethod !== "client_secret_basic" && tokenEndpointAuthMethod !== "client_secret_post") return new Response("tokenEndpointAuthMethod: client_secret_basic or client_secret_post", { status: 400 });
  const auth = authFor(env, origin);
  const ctx = await auth.$context;
  // A local operator account owns the client registration (creating a client needs a session).
  let operator = (await ctx.internalAdapter.findUserByEmail(email, { includeAccounts: false }))?.user;
  if (!operator) {
    operator = await ctx.internalAdapter.createUser({ email, name: "operator", emailVerified: true }, { method: "example-setup" });
    await ctx.internalAdapter.linkAccount({ userId: operator.id, providerId: "credential", accountId: operator.id, password: await ctx.password.hash(password) });
  }
  const signIn = await auth.api.signInEmail({ body: { email, password }, returnHeaders: true });
  const headers = new Headers({ cookie: (signIn.headers.get("set-cookie") ?? "").split(";")[0] ?? "", "x-setup-key": env.SETUP_KEY });
  // A client registers for the resource at the address it was registered through, and the token endpoint refuses an
  // ID-JAG for any other (invalid_target). After a move to a new address (PUBLIC_ORIGIN), "link" adds this address's
  // /mcp to an existing client, keeping its id and secret, so what's configured elsewhere needs only the new address.
  if (typeof link === "string" && link) {
    const resource = `${origin}/mcp`;
    const linker = auth.api as unknown as { adminLinkClientResource(o: { headers: Headers; params: { identifier: string; client_id: string } }): Promise<{ linked: boolean; alreadyLinked?: boolean }> };
    const linked = await linker.adminLinkClientResource({ headers, params: { identifier: resource, client_id: link } }).catch(() => null);
    if (!linked) return new Response(`no client ${link} to link`, { status: 404 });
    return Response.json({ client_id: link, resource, linked: true, already_linked: linked.alreadyLinked === true });
  }
  // "rotate" gives an existing client a new secret, through Better Auth's own rotateClientSecret (only the operator who
  // registered it may). The old secret stops working at once; the client id and its links stay.
  if (typeof rotate === "string" && rotate) {
    const rotator = auth.api as unknown as { rotateClientSecret(o: { headers: Headers; body: { client_id: string } }): Promise<{ client_id: string; client_secret: string }> };
    const rotated = await rotator.rotateClientSecret({ headers, body: { client_id: rotate } }).catch(() => null);
    if (!rotated) return new Response(`no client ${rotate} of this operator to rotate`, { status: 404 });
    return Response.json({ client_id: rotated.client_id, client_secret: rotated.client_secret });
  }
  const api = auth.api as unknown as { adminCreateOAuthClient(o: { headers: Headers; body: Record<string, unknown> }): Promise<{ client_id: string; client_secret: string }> };
  const client = await api.adminCreateOAuthClient({
    headers,
    body: {
      client_name: typeof name === "string" && name ? name : "Example MCP client (agent)",
      // No redirect URIs: the client only redeems ID-JAGs (jwt-bearer), never sends anyone to a browser.
      grant_types: ["urn:ietf:params:oauth:grant-type:jwt-bearer"],
      response_types: [],
      token_endpoint_auth_method: tokenEndpointAuthMethod,
      // Every scope the protected-resource metadata advertises: VS Code asks for all of them.
      scope: "read write",
    },
  });
  return Response.json({ client_id: client.client_id, client_secret: client.client_secret });
}

async function mcpEndpoint(request: Request, env: Env, origin: string): Promise<Response> {
  const protect = requireMcpAuth(authFor(env, origin), (req, claims) => mcpRequest(req, claims as Record<string, unknown>, origin), { issuer: `${origin}/api/auth`, resource: `${origin}/mcp` });
  return protect(request);
}

/** /mcp once requireMcpAuth has accepted the token: `claims` is its verified payload. */
async function mcpRequest(request: Request, claims: Record<string, unknown>, origin: string): Promise<Response> {
  const challenge = { "WWW-Authenticate": `Bearer resource_metadata="${origin}/.well-known/oauth-protected-resource/mcp"` };
  // No server-to-client stream (a GET) and no sessions (a DELETE): Streamable HTTP's answer is 405.
  // A 200 here makes VS Code poll GET /mcp every few seconds.
  if (request.method !== "POST") return new Response(null, { status: 405, headers: { allow: "POST" } });
  const parsed: unknown = await request.json().catch(() => ({}));
  // Valid JSON need not be an object (null, a number, a batch array): that is an invalid request, not a crash.
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) return Response.json({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "invalid request: not a JSON-RPC object" } }, { status: 400 });
  const rpc = parsed as { id?: unknown; method?: string; params?: { protocolVersion?: string; name?: string; arguments?: Record<string, unknown> } };
  // The minimum of MCP's Streamable HTTP: initialize, the initialized notification (202, no body),
  // ping, tools/list and tools/call. Any other method is "method not found".
  const reply = (result: unknown) => Response.json({ jsonrpc: "2.0", id: rpc.id ?? null, result });
  const text = (value: unknown) => ({ content: [{ type: "text", text: JSON.stringify(value) }] });
  // The layers this package doesn't decide (README, "What ID-JAG controls"): which tool a scope
  // unlocks, and what an agent (the token's `act`, as Okta and the example IdP send) may do compared with an app.
  const scopes = typeof claims.scope === "string" ? claims.scope.split(" ") : [];
  const forbid = (scope: string, message: string) =>
    Response.json(
      { jsonrpc: "2.0", id: rpc.id ?? null, error: { code: -32003, message } },
      { status: 403, headers: { "WWW-Authenticate": `${challenge["WWW-Authenticate"]}, error="insufficient_scope", scope="${scope}"` } },
    );
  switch (rpc.method) {
    case "initialize":
      // MCP's Enterprise-Managed Authorization extension, listed for clients that look for it. The extension's own
      // discovery is the authorization server's metadata (authorization_grant_profiles_supported, which the
      // receiver advertises); this is the general MCP extensions mechanism, as of the 2025-11-25 handshake.
      return reply({
        protocolVersion: rpc.params?.protocolVersion ?? "2025-06-18",
        capabilities: { tools: {}, extensions: { [EMA_EXTENSION]: {} } },
        serverInfo: { name: "id-jag-example-mcp", version: "0.1.0" },
      });
    case "notifications/initialized":
      return new Response(null, { status: 202 });
    case "ping":
      return reply({});
    case "tools/list":
      return reply({ tools: TOOLS.map(({ name, description, scope, agents }) => ({ name, description: `${description} (scope: ${scope}${agents === "approval" ? "; an AI agent needs a person's approval" : ""})`, inputSchema: { type: "object", properties: name === "add_note" ? { text: { type: "string" } } : name === "delete_note" ? { id: { type: "string" } } : {} } })) });
    case "tools/call": {
      const tool = TOOLS.find((t) => t.name === rpc.params?.name);
      if (!tool) return Response.json({ jsonrpc: "2.0", id: rpc.id ?? null, error: { code: -32602, message: "unknown tool" } });
      if (!scopes.includes(tool.scope)) return forbid(tool.scope, `${tool.name} needs the ${tool.scope} scope; this token has: ${scopes.join(" ") || "none"}`);
      // An AI agent (a token with act) may write here, within guardrails: each tool says whether an agent may use it on
      // its own or needs a person's approval. The token has the scope, so a refusal here is a decision about the caller,
      // not a missing scope: a tool error the model reads, never a 403 insufficient_scope, which tells a client to sign
      // in again for a scope it already has (Claude Code and VS Code did, docs/interop.md). This demo has no approval
      // step, so "approval" means refused for an agent.
      // structuredContent carries a status an agent can act on (approval_required here; policy_denied when a policy
      // engine says no) and whether calling again can help.
      if (claims.act !== undefined && tool.agents === "approval")
        return reply({
          content: [{ type: "text", text: `${tool.name} refused: when an AI agent asks, this needs a person's approval, and this demo has no approval step. The token has the ${tool.scope} scope, so signing in again won't change this; a person or an app can do it.` }],
          structuredContent: { status: "approval_required", retryable: false },
          isError: true,
        });
      // Every write is recorded with who it was for and which agent asked (Workers Logs here; an audit table in practice).
      if (tool.scope === "write")
        console.log(JSON.stringify({ event: "mcp.write", tool: tool.name, sub: claims.sub, agent: (claims.act as { sub?: unknown } | undefined)?.sub ?? null, idjag: (claims.idjag as { jti?: unknown } | undefined)?.jti ?? null }));
      if (tool.name === "whoami") return reply(text({ tool: "whoami", sub: claims.sub, scope: claims.scope, act: claims.act ?? null, aud: claims.aud, idjag: claims.idjag, exp: claims.exp }));
      if (tool.name === "list_notes") return reply(text({ tool: "list_notes", notes: ["(the demo keeps no notes)"] }));
      if (tool.name === "delete_note") return reply(text({ tool: "delete_note", accepted: true, id: String(rpc.params?.arguments?.id ?? "").slice(0, 100), note: "the demo keeps no notes" }));
      return reply(text({ tool: "add_note", accepted: true, text: String(rpc.params?.arguments?.text ?? "").slice(0, 200), note: "the demo doesn't store it" }));
    }
    default:
      return Response.json({ jsonrpc: "2.0", id: rpc.id ?? null, error: { code: -32601, message: "method not found" } });
  }
}

/** MCP's Enterprise-Managed Authorization extension (ID-JAG): modelcontextprotocol.io/extensions/auth/enterprise-managed-authorization */
const EMA_EXTENSION = "io.modelcontextprotocol/enterprise-managed-authorization";

/**
 * The demo's tools, the scope each needs, and what an AI agent may do with it: "allow" on its own, "approval" only with a
 * person's approval (refused here: the demo has no approval step). An app or a person needs only the scope.
 */
const TOOLS = [
  { name: "whoami", description: "Returns the authenticated user and the token's scopes", scope: "read", agents: "allow" },
  { name: "list_notes", description: "Lists notes", scope: "read", agents: "allow" },
  { name: "add_note", description: "Adds a note", scope: "write", agents: "allow" },
  { name: "delete_note", description: "Deletes a note", scope: "write", agents: "approval" },
] as const;

export default {
  fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    return withExecutionContext(ctx, () => route(request, env));
  },
} satisfies ExportedHandler<Env>;

// CORS for browser-based testers (CORS_ORIGINS): only the token endpoint, the metadata documents
// and /mcp, and no credentials (cookies) — what these callers send is a client secret or a bearer token.
const CORS_PATHS = /^\/(api\/auth\/oauth2\/token|mcp|\.well-known\/.*)$/;
function corsHeaders(request: Request, env: Env, url: URL): Record<string, string> | null {
  const origin = request.headers.get("origin");
  const allowed = (env.CORS_ORIGINS ?? "").split(",").map((o) => o.trim()).filter(Boolean);
  if (!origin || !allowed.includes(origin) || !CORS_PATHS.test(url.pathname)) return null;
  return { "access-control-allow-origin": origin, "access-control-allow-methods": "GET, POST, OPTIONS", "access-control-allow-headers": "authorization, content-type, accept, mcp-protocol-version", "access-control-expose-headers": "www-authenticate", "access-control-max-age": "600", vary: "origin" };
}

async function route(request: Request, env: Env): Promise<Response> {
  const url = new URL(request.url);
  // One address: with PUBLIC_ORIGIN set, the issuer never depends on the address a request used (env.PUBLIC_ORIGIN).
  if (env.PUBLIC_ORIGIN && url.origin !== env.PUBLIC_ORIGIN) return Response.redirect(`${env.PUBLIC_ORIGIN}${url.pathname}${url.search}`, 308);
  const cors = corsHeaders(request, env, url);
  if (request.method === "OPTIONS" && cors) return new Response(null, { status: 204, headers: cors });
  const response = await dispatch(request, env, url);
  if (!cors) return response;
  const out = new Response(response.body, response);
  for (const [k, v] of Object.entries(cors)) out.headers.set(k, v);
  return out;
}

async function dispatch(request: Request, env: Env, url: URL): Promise<Response> {
  if (url.pathname === "/setup" && request.method === "POST") return setup(request, env, url.origin);
  if (url.pathname === "/mcp") return mcpEndpoint(request, env, url.origin);
  return authFor(env, url.origin).handler(request);
}
