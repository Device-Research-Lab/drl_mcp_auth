import { WorkerEntrypoint } from "cloudflare:workers";
import { OAuthAuthorizationServer, AuthorizationError, OAuthError, authorizationErrorRedirect } from "@cloudflare/workers-oauth-provider";
import { issuer, wiki, callback, signInURL, exchange, member, recheck, Denied } from "./github.mjs";

const ehs = "https://drl-drl-ehs-mcp-1504835934.drlab-mit.workers.dev/mcp";
function reader(resource = wiki) {
  if (resource === wiki) return {name:"DRL wiki", scope:"wiki:read"};
  if (resource === ehs) return {name:"DRL EHS snapshot", scope:"ehs:read"};
  throw new Error("Unknown resource");
}

const server = new OAuthAuthorizationServer({
  issuer, resources: [wiki, ehs], defaultResource: wiki,
  scopesSupported: ["wiki:read","ehs:read","offline_access"],
  clientIdMetadataDocumentEnabled: true,
  clientRegistrationEndpoint: "/oauth/register",
  accessTokenTTL: 3600,
  refreshTokenTTL: 30 * 86400,
  async tokenExchangeCallback({ env, userId, props, grantType }) {
    try {
      const current = grantType === "refresh_token" ? await recheck(env, userId, props) : props;
      // Keep GitHub credentials in the encrypted grant only.
      return { newProps: current, accessTokenProps: { userId } };
    } catch (error) {
      if (error instanceof Denied) throw new OAuthError("invalid_grant", {description:"GitHub membership required"});
      throw new OAuthError("temporarily_unavailable", {statusCode:503, description:"Cannot verify membership"});
    }
  },
});

function redirect(headers, url) {
  headers.set("Location", url);
  headers.set("Referrer-Policy","no-referrer");
  return new Response(null, {status:302, headers});
}

const escape = value => String(value).replace(/[&<>"']/g, c => "&#" + c.charCodeAt(0) + ";");
async function consent(api, request) {
  const auth = await api.parseAuthRequest(request);
  const service = reader(auth.resource);
  const client = await api.describeConsent(auth);
  const {handle, headers} = await api.beginConsent(auth);
  headers.set("Content-Type","text/html; charset=utf-8");
  headers.set("Content-Security-Policy","default-src 'none'; frame-ancestors 'none'; base-uri 'none'");
  // Preserve Origin on same-site consent POSTs without leaking query data to GitHub.
  headers.set("Referrer-Policy","same-origin");
  return new Response(`<!doctype html><meta charset="utf-8"><title>${service.name} access</title>
    <h1>Allow ${escape(client.clientName)} to read the ${service.name}?</h1>
    <p>${client.clientDomain ? "Client domain: " + escape(client.clientDomain) : "This client supplied its own name. Verify the destination."}</p>
    <p>Return access to <strong>${escape(client.redirectHost)}</strong></p>
    <p>${escape(client.redirectUri)}</p>
    ${client.redirectIsLoopback ? "<p>Only continue if you started this request in an app on this computer.</p>" : ""}
    <p>Read the ${service.name} and source records (${service.scope}). The client may renew access for up to 30 days.
    GitHub organization access (read:org) verifies active Device-Research-Lab membership at login and renewal.</p>
    <form method="post" action="/authorize"><input type="hidden" name="handle" value="${escape(handle)}">
    <input type="hidden" name="scope" value="${service.scope}">
    <button name="decision" value="approve">Continue with GitHub</button>
    <button name="decision" value="deny">Deny</button></form>`, {headers});
}

async function decide(api, request, env) {
  if (request.headers.get("Origin") !== issuer) return new Response("Invalid origin", {status:403});
  const form = await request.formData();
  const handle = String(form.get("handle"));
  if (form.get("decision") !== "approve") {
    const {headers} = await api.denyConsent(request, handle);
    return new Response(null, {status:302, headers});
  }
  const scope = form.get("scope");
  if (!["ehs:read","wiki:read"].includes(scope)) return new Response("Invalid scope", {status:400});
  const approved = await api.approveConsent(request, handle, {scope:[scope,"offline_access"]});
  if (reader(approved.request.resource).scope !== scope) return new Response("Invalid scope", {status:400});
  const verifier = crypto.randomUUID() + crypto.randomUUID();
  const {state, headers} = await api.beginUpstream(approved.request, {data:{verifier}, headers:approved.headers});
  return redirect(headers, await signInURL(env.DRL_GITHUB_CLIENT_ID, state, verifier));
}

async function finish(api, request, env) {
  const {request: original, data, headers} = await api.finishUpstream(request);
  const params = new URL(request.url).searchParams;
  try {
    if (!params.get("code") || params.has("error")) throw new Denied();
    const props = await exchange(env, {code:params.get("code"), code_verifier:data.verifier, redirect_uri:callback});
    const userId = await member(props.token);
    const {redirectTo} = await api.completeAuthorization({
      request:original, userId, metadata:{}, scope:original.scope, props,
    });
    return redirect(headers, redirectTo);
  } catch (error) {
    if (error instanceof Denied) return redirect(headers, authorizationErrorRedirect(original,"access_denied"));
    throw error;
  }
}

export default class AuthServer extends WorkerEntrypoint {
  async fetch(request) {
    const url = new URL(request.url);
    if (url.origin !== issuer) return new Response("Unknown host", {status:404});
    try {
      const api = server.getOAuthApi(this.env);
      if (url.pathname === "/authorize" && request.method === "GET") return await consent(api,request);
      if (url.pathname === "/authorize" && request.method === "POST") return await decide(api,request,this.env);
      if (url.pathname === "/callback" && request.method === "GET") return await finish(api,request,this.env);
      return await server.fetch(request,this.env,this.ctx);
    } catch (error) {
      if (error instanceof AuthorizationError) {
        if (error.redirectTo) return Response.redirect(error.redirectTo,302);
        return new Response("Invalid or expired authorization. Start again.", {status:400});
      }
      return new Response("Sign-in unavailable. Retry later.", {status:503});
    }
  }
  async validateToken(resource, token) {
    if (resource !== wiki && resource !== ehs) return null;
    const {scope} = reader(resource);
    const result = await server.validateToken(resource, token, this.env);
    if (!result?.scope?.includes(scope)) return null;
    return {audience:result.audience, expiresAt:result.expiresAt, scope:[scope], props:{}};
  }
}
