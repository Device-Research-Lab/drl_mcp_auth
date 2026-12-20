import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const required = ["CLOUDFLARE_ACCOUNT_ID","CLOUDFLARE_API_TOKEN","OAUTH_KV_ID","DRL_GITHUB_CLIENT_ID","DRL_GITHUB_CLIENT_SECRET"];
const missing = required.filter(name=>!process.env[name]?.trim());
if (missing.length) throw new Error("Unavailable Actions secrets: " + missing.join(", "));
if (!/^[a-f0-9]{32}$/i.test(process.env.OAUTH_KV_ID)) throw new Error("Check OAUTH_KV_ID format");
if (process.argv.includes("--check")) {
  console.log("All five deployment inputs present");
  process.exit(0);
}
const config = JSON.parse(readFileSync("wrangler.json","utf8"));
config.kv_namespaces[0].id = process.env.OAUTH_KV_ID;
const dir = mkdtempSync(join(tmpdir(),"drl-auth-"));
try {
  const path = join(dir,"bindings.json");
  const {DRL_GITHUB_CLIENT_ID, DRL_GITHUB_CLIENT_SECRET} = process.env;
  writeFileSync(path,JSON.stringify({DRL_GITHUB_CLIENT_ID,DRL_GITHUB_CLIENT_SECRET}),{mode:0o600});
  writeFileSync(".deploy.json",JSON.stringify(config),{mode:0o600});
  execFileSync(process.execPath,["node_modules/wrangler/bin/wrangler.js","deploy","--config",".deploy.json","--secrets-file",path],{stdio:"inherit"});
} finally {
  rmSync(dir,{recursive:true,force:true});
  rmSync(".deploy.json",{force:true});
}
