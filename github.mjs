export const issuer = "https://drl-mcp-auth-1504794036.drlab-mit.workers.dev";
export const wiki = "https://lab-literature-wiki-mcp.drlab-mit.workers.dev/mcp";
export const callback = issuer + "/callback";
const org = "Device-Research-Lab";

export class Denied extends Error {}

export async function signInURL(clientId, state, verifier) {
  const hash = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  const challenge = btoa(String.fromCharCode(...new Uint8Array(hash)))
    .replaceAll("+","-").replaceAll("/","_").replaceAll("=","");
  const query = new URLSearchParams({
    client_id: clientId, redirect_uri: callback, scope: "read:org", state,
    code_challenge: challenge, code_challenge_method: "S256",
  });
  return "https://github.com/login/oauth/authorize?" + query;
}

export async function exchange(env, params) {
  const result = await fetch("https://github.com/login/oauth/access_token", {
    method: "POST", redirect: "manual", headers: { Accept: "application/json" },
    body: new URLSearchParams({
      client_id: env.DRL_GITHUB_CLIENT_ID, client_secret: env.DRL_GITHUB_CLIENT_SECRET,
      ...params,
    }),
  });
  if (!result.ok) throw new Error("GitHub exchange unavailable");
  const data = await result.json();
  if (!data.access_token) throw new Denied();
  return {
    token: data.access_token, refresh: data.refresh_token,
    expires: data.expires_in ? Date.now() + data.expires_in * 1000 : null,
  };
}

async function github(path, token) {
  const response = await fetch("https://api.github.com" + path, {
    redirect: "manual",
    headers: { Authorization: "Bearer " + token, "User-Agent": "DRL-MCP", Accept: "application/vnd.github+json" },
  });
  if ([401,404].includes(response.status)) throw new Denied();
  if (!response.ok) throw new Error("Membership lookup unavailable");
  return response.json();
}

export async function member(token) {
  const membership = await github("/user/memberships/orgs/" + org, token);
  if (membership.state !== "active" || membership.organization?.login !== org) throw new Denied();
  const user = await github("/user", token);
  if (!Number.isSafeInteger(user.id) || user.id <= 0) throw new Denied();
  return String(user.id);
}

export async function recheck(env, userId, props) {
  let current = props;
  if (props.expires && props.expires <= Date.now() + 60000) {
    if (!props.refresh) throw new Denied();
    current = await exchange(env, { grant_type: "refresh_token", refresh_token: props.refresh });
  }
  if (await member(current.token) !== userId) throw new Denied();
  return current;
}
