# Device Research Lab MCP authorization

The first protected resource is the [literature wiki](https://github.com/Device-Research-Lab/Knowledge_repo_test). Its MCP URL stays at `https://lab-literature-wiki-mcp.drlab-mit.workers.dev/mcp`.

## Setup

1. Register an organization [GitHub OAuth App](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/creating-an-oauth-app) with the exact redirect URI `https://drl-mcp-auth-1504794036.drlab-mit.workers.dev/callback`. Keep token expiry enabled. Disable device flow and wildcard matching.
2. In the lab Cloudflare account create a dedicated Workers KV namespace. Save its ID as OAUTH_KV_ID in this repository’s Actions secrets. The all-zero ID in wrangler.json is for dry runs. The deploy script inserts the real ID at release time.
3. Save DRL_GITHUB_CLIENT_ID and DRL_GITHUB_CLIENT_SECRET in this repository only. Provide CLOUDFLARE_ACCOUNT_ID and CLOUDFLARE_API_TOKEN for the account hosting both Workers. If organization secrets are unavailable to a private repository, supply them as repository secrets. Keep credentials out of Git and diagnostic logs.
4. Run **Actions → Test and deploy DRL OAuth → Run workflow** on main. Pushes only test and check configuration. Verify the issuer's `/.well-known/oauth-authorization-server` before releasing the wiki service binding.
5. Deploy the reviewed wiki integration. Add the original wiki URL as an OAuth connection with no static Authorization header. Use a separate alias for the initial sign-in. Confirm consent, GitHub authorization, tool discovery and a search for throughput. Confirm an account outside the lab is refused.

## Trust and operation

[Cloudflare's OAuth provider](https://developers.cloudflare.com/agents/model-context-protocol/protocol/authorization/) handles registration, PKCE, consent transactions, discovery and grant storage. The GitHub OAuth app requests read:org to check active membership in Device-Research-Lab. GitHub credentials remain in the authorization Worker’s encrypted grant. The wiki receives only the validated audience, expiry and read scope via a service binding.

Access tokens last one hour. Renewal checks membership with GitHub and refreshes expiring upstream credentials as needed. Grants expire after 30 days. Removal can leave an existing access token usable until expiry. The wiki's temporary shared-key path bypasses membership checks until retired. Remove that path and rotate the old key once clients migrate. Restrict write access to deployment workflows, Worker configuration and KV. Monitor KV quotas and request failures. Disable request logging of sensitive callback parameters.

## Development

Run `npm ci --ignore-scripts`, `npm test` and `node_modules/.bin/wrangler deploy --dry-run`. The emulator uses local KV and simulated GitHub responses. To test both Workers, build the wiki snapshot in its mcp/cloudflare directory first, then run `WIKI_ENTRY=/absolute/path/to/mcp/cloudflare/oauth.mjs npm test` here.

For rollback restore the previous wiki version first. Keep the auth service available until all consumers are detached. Restore compatible auth code and bindings together. Revoking a compromised OAuth app secret requires rotation in GitHub and redeployment.
