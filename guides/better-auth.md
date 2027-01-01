---
title: Behind Better Auth
---

# Behind Better Auth

[Better Auth](https://better-auth.com) signs people in and issues tokens.
Lacewing checks those tokens in your other services, which then need the
public keys and no database access.

With one app and one backend, use Better Auth's own sessions instead. This
setup is for several services, Workers, or one service calling another.

Tested with Better Auth 1.7.32.

> Professionally at work I occasionally use Better-Auth and I really like it, and I sometimes end up finding myself building profiles in the config close to or basically the same as lacewing.

## Issuing the tokens

Use the [OAuth provider](https://better-auth.com/docs/plugins/oauth-provider)
plugin, `@better-auth/oauth-provider`. Tokens from the JWT plugin's `/token`
endpoint have no `typ`, so Lacewing refuses them.

```ts
import { oauthProvider } from "@better-auth/oauth-provider";
import { betterAuth } from "better-auth";
import { jwt } from "better-auth/plugins";

export const auth = betterAuth({
	baseURL: "https://auth.example.com",
	disabledPaths: ["/token"],
	// database, secret and sign-in methods as usual
	plugins: [
		jwt({ disableSettingJwtHeader: true }),
		oauthProvider({
			loginPage: "/login",
			consentPage: "/consent",
			scopes: ["openid", "read:posts"],
			resources: [{ identifier: "https://api.example.com", accessTokenTtl: 600 }],
		}),
	],
});
```

`disabledPaths` and `disableSettingJwtHeader` stop Better Auth from also
handing out the tokens without a `typ`. `accessTokenTtl` is in seconds. Left
out, tokens last an hour.

Link each OAuth client to the resource, and send
`resource=https://api.example.com` with every token request. Without it
Better Auth issues an opaque token, which Lacewing can't read.

## Checking them

```ts
import { defineProfile, jwtVerify } from "lacewing";

const accessToken = defineProfile({
	typ: "at+jwt",
	issuer: "https://auth.example.com/api/auth", // the base URL plus /api/auth
	audience: "https://api.example.com",         // the resource identifier
	algorithms: ["EdDSA"],
	keys: {
		jwksUri: "https://auth.example.com/api/auth/jwks",
		cacheTtlSeconds: 300,
		cooldownSeconds: 30,
		timeoutMs: 2000,
	},
	maxTokenAge: "10m",
});

const { payload } = await jwtVerify(token, accessToken);
const scopes = String(payload.scope ?? "").split(" ");
if (!scopes.includes("read:posts")) {
	// answer 403
}
```

Lacewing doesn't check scopes, or whether this user may open this record.
Give each API its own resource identifier, so a token for one is refused by
the others.

## What to expect

- **Signing out takes effect late.** A token works until it expires, even
  after the user signs out or the client is disabled. Keep `accessTokenTtl`
  short. Where that is still too late, ask Better Auth's introspection endpoint
  on each request.
- **The same token can be used again.** If a stolen token is in your threat
  model, set `dpopBoundAccessTokensRequired: true` on the resource and check
  requests with [Antlion](https://github.com/Smiduweorc/antlion).
- **Key rotation is off** until you set `rotationInterval` on the JWT plugin.
  How long an old key stays trusted, and what happens when the auth server is
  down, is in [Verifying](./verifying.md).
