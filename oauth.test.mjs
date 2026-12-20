import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { build } from "esbuild";
import { Miniflare, Response } from "miniflare";
import { issuer, wiki, callback } from "./github.mjs";

test("GitHub consent, member-only issuance and revocation on refresh", async t => {
  const bundle = await build({entryPoints:["worker.mjs"], bundle:true, write:false, format:"esm", external:["cloudflare:*"]});
  let state = "active", challenge;
  const servers = [];
  if (process.env.WIKI_ENTRY) {
    const wikiBundle = await build({entryPoints:[process.env.WIKI_ENTRY],bundle:true,write:false,format:"esm",external:["cloudflare:*","node:*"]});
    servers.push({name:"wiki",modules:true,script:wikiBundle.outputFiles[0].text,compatibilityDate:"2026-03-01",
      compatibilityFlags:["nodejs_compat"],serviceBindings:{AUTH_SERVER:"auth"}});
  }
  const ehs = "https://drl-drl-ehs-mcp-1504835934.drlab-mit.workers.dev/mcp";
  if (process.env.EHS_ENTRY) {
    const bundle = await build({entryPoints:[process.env.EHS_ENTRY],bundle:true,write:false,format:"esm",external:["cloudflare:*"]});
    servers.push({name:"ehs",modules:true,script:bundle.outputFiles[0].text,compatibilityDate:"2026-03-01",serviceBindings:{AUTH_SERVER:"auth"}});
  }
  const mf = new Miniflare({workers:[{name:"auth",
    modules:true, compatibilityFlags:["global_fetch_strictly_public"], script:bundle.outputFiles[0].text, compatibilityDate:"2026-03-01",
    kvNamespaces:["OAUTH_KV"], bindings:{DRL_GITHUB_CLIENT_ID:"test", DRL_GITHUB_CLIENT_SECRET:"test"},
    outboundService:async request=>{
      const url = new URL(request.url);
      if (url.href === "https://github.com/login/oauth/access_token") {
        const form = new URLSearchParams(await request.text());
        assert.equal(form.get("redirect_uri"),callback);
        assert.equal(hash(form.get("code_verifier")),challenge);
        return Response.json({access_token:"test-upstream-credential"});
      }
      assert.equal(url.origin,"https://api.github.com");
      assert.equal(request.headers.get("authorization"),"Bearer test-upstream-credential");
      if (url.pathname === "/user") return Response.json({id:7});
      assert.equal(url.pathname,"/user/memberships/orgs/Device-Research-Lab");
      return Response.json({state,organization:{login:"Device-Research-Lab"}});
    },
  },...servers]});
  t.after(()=>mf.dispose());
  const hash = s=>createHash("sha256").update(s).digest("base64url");
  const run = (path,init={})=>mf.dispatchFetch(issuer+path,{redirect:"manual",...init});
  const metadata = await (await run("/.well-known/oauth-authorization-server")).json();
  assert.equal(metadata.issuer,issuer);
  const uri = "http://127.0.0.1:4545/callback";
  const registration = await run("/oauth/register",{method:"POST",headers:{"content-type":"application/json"},
    body:JSON.stringify({client_name:"Lab <test>",redirect_uris:[uri],token_endpoint_auth_method:"none",grant_types:["authorization_code","refresh_token"]})});
  const {client_id} = await registration.json();
  assert.ok(client_id);
  const verifier = "a".repeat(64);
  const consent = new URLSearchParams({client_id,resource:wiki,redirect_uri:uri,state:"test",
    scope:"wiki:read",response_type:"code",code_challenge:hash(verifier),code_challenge_method:"S256"});
  const cookie = res=>res.headers.getSetCookie().map(v=>v.split(";")[0]).filter(v=>!v.endsWith("=")).join("; ");
  async function login() {
    const page = await run("/authorize?"+consent);
    assert.equal(page.status,200);
    assert.equal(page.headers.get("referrer-policy"),"same-origin");
    const html = await page.text();
    assert.ok(!html.includes("Lab <test>"));
    const scope = html.match(/name="scope" value="([^"]+)"/)[1];
    assert.equal(scope,consent.get("scope"));
    const handle = html.match(/name="handle" value="([^"]+)"/)[1];
    const submit = (value, origin=issuer)=>run("/authorize",{method:"POST",headers:{Cookie:value,Origin:origin,"Content-Type":"application/x-www-form-urlencoded"},
      body:new URLSearchParams({handle,scope,decision:"approve"}).toString()});
    assert.equal((await submit(cookie(page),"https://other.example")).status,403);
    assert.equal((await submit("")).status,400);
    const go = await submit(cookie(page));
    assert.equal(go.status,302);
    const github = new URL(go.headers.get("location"));
    assert.equal(github.origin,"https://github.com");
    challenge = github.searchParams.get("code_challenge");
    const path = "/callback?code=test&state="+github.searchParams.get("state");
    const result = await run(path,{headers:{cookie:cookie(go)}});
    assert.equal(result.status,302);
    assert.equal((await run(path,{headers:{cookie:cookie(go)}})).status,400);
    return new URL(result.headers.get("location")).searchParams;
  }
  state="pending";
  assert.equal((await login()).get("error"),"access_denied");
  state="active";
  const code=(await login()).get("code");
  assert.ok(code);
  const token = async fields=>(await run("/oauth/token",{method:"POST",headers:{"content-type":"application/x-www-form-urlencoded"},
    body:new URLSearchParams({client_id,resource:wiki,...fields}).toString()})).json();
  const first=await token({grant_type:"authorization_code",code,redirect_uri:uri,code_verifier:verifier});
  assert.ok(first.access_token && first.refresh_token);
  assert.equal(first.expires_in,3600);
  consent.set("resource",ehs);
  consent.set("scope","ehs:read");
  const ehsCode=(await login()).get("code");
  const other=await token({resource:ehs,grant_type:"authorization_code",code:ehsCode,redirect_uri:uri,code_verifier:verifier});
  assert.ok(other.access_token);
  assert.match(other.scope,/ehs:read/);
  assert.doesNotMatch(other.scope,/wiki:read/);
  if (process.env.EHS_ENTRY) {
    const worker = await mf.getWorker("ehs");
    const list = access=>worker.fetch(ehs,{method:"POST",headers:{Authorization:"Bearer "+access},
      body:JSON.stringify({jsonrpc:"2.0",id:1,method:"tools/list"})});
    assert.equal((await list(first.access_token)).status,401);
    assert.equal((await list(other.access_token)).status,200);
  }
  if (process.env.WIKI_ENTRY) {
    const worker = await mf.getWorker("wiki");
    const search = value=>worker.fetch(wiki,{method:"POST",headers:value?{Authorization:"Bearer "+value}:{},
      body:JSON.stringify({jsonrpc:"2.0",id:1,method:"tools/call",params:{name:"search_wiki",arguments:{query:"throughput",limit:1}}})});
    const challenge = await search();
    assert.equal(challenge.status,401);
    const meta = challenge.headers.get("WWW-Authenticate").match(/resource_metadata="([^"]+)"/)[1];
    const resource = await (await worker.fetch(meta)).json();
    assert.equal(resource.resource,wiki);
    assert.deepEqual(resource.authorization_servers,[issuer]);
    assert.equal((await search("invalid")).status,401);
    assert.equal((await search("a".repeat(64))).status,401);
    assert.equal((await search(other.access_token)).status,401);
    const response = await search(first.access_token);
    assert.equal(response.status,200);
    assert.equal((await response.json()).result.structuredContent.result[0].path,"wiki/concepts/throughput.md");
  }
  const next=await token({grant_type:"refresh_token",refresh_token:first.refresh_token});
  assert.ok(next.access_token);
  const renewed=await token({resource:ehs,grant_type:"refresh_token",refresh_token:other.refresh_token});
  assert.ok(renewed.access_token);
  assert.match(renewed.scope,/ehs:read/);
  state="pending";
  assert.equal((await token({resource:ehs,grant_type:"refresh_token",refresh_token:renewed.refresh_token})).error,"invalid_grant");
  assert.equal((await token({grant_type:"refresh_token",refresh_token:next.refresh_token})).error,"invalid_grant");
});
