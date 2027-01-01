# Lacewing
![Logo](./assets/logo.png)

JWT signing, verification and encryption for Node. You define a profile once per kind of token, and anything that weakens a check has to be called `unsafe*` or `LEGACY_*`.

[jose](https://github.com/panva/jose) does the crypto. Lacewing does the checks people forget: which algorithms are allowed, `typ`, `iss`, `aud`, `exp`, how long a JWKS is trusted, revocation and cookie flags. Every RFC 8725 requirement a library can check has a test, and CI fails if one doesn't pass ([Evidence](./guides/evidence.md)).

## Install

```bash
npm install lacewing
```

Node 26 or later, or Bun 1.5 or later. ESM only. CI runs Bun on Linux, macOS and Windows, and Node 26 on Linux. Fetching a JWKS and verifying with it is also tested in the Cloudflare Workers runtime. `jose` is the only runtime dependency.

> Lacewing is at the end of the day a simple primitive library that is made for signing and validation, if you want to properly have an opinionated suite to handle auth, you should look elsewhere.
> That said, I highly suggest that you avoid rolling your own auth, unless you have good reason to.

## Example

```ts
import { SignJWT, defineProfile, jwtVerify, generateKeyPair } from "lacewing";

const { publicKey, privateKey } = await generateKeyPair(); // EdDSA by default

const token = await new SignJWT("at+jwt")
	.issuer("https://auth.example.com")
	.audience("https://api.example.com")
	.subject("user-42")
	.expiresIn("10m")
	.sign(privateKey);

const profile = defineProfile({
	typ: "at+jwt",
	issuer: "https://auth.example.com",
	audience: "https://api.example.com",
	algorithms: ["EdDSA"],
	keys: publicKey,
	maxTokenAge: "10m",
});

const { payload } = await jwtVerify(token, profile); // VerifiedJwt: every check passed
```

`jwtVerify(token, profile)` is the only way to verify. You get a `VerifiedJwt` back or it throws a `JWTError` with a `code` that says why. The algorithm, key and `typ` come from the profile, and a token whose header disagrees is refused. Build profiles and keys with Lacewing's own functions (`defineProfile`, `importKey` and so on), because a hand-built or copied one is refused too.

In production, point the profile at your issuer's JWKS ([Verifying](./guides/verifying.md)) and keep browser tokens in an `HttpOnly` cookie ([Transport](./guides/transport.md)). `examples/demo.ts` runs the main flows end to end.

## Not included

- Decoding without verifying. `unsafeDecode` is there for debugging, and TypeScript won't let you pass its result off as a verified token.
- `alg: none`, `RSA1_5` and `PBES2`. `RS*` has to be imported from `lacewing/legacy/rsa` and listed in the profile. The string `"RS256"` is refused.
- Tokens with no `iss`, `aud` or `exp`, unless you ask for them with `unsafeAllowMissing*`.
- Default JWKS cache TTLs and timeouts. You set them.
- DPoP. Use [Antlion](https://github.com/Smiduweorc/antlion), which wraps a Lacewing profile. mTLS-bound tokens are not supported.
- CommonJS, and Node before 26.

[Boundaries](./guides/boundaries.md) has the full list and what to use instead.

## What Lacewing can't check

- Two profiles with the same `typ`, issuer, audience and keys will accept each other's tokens. Give each kind of token its own `typ`.
- Whether an HMAC secret is random. Short and low-entropy secrets are refused, but a long string you typed yourself can still get through. Use `generateSecret()`.

## Unsafe options

To find every place a codebase weakens a check:

```bash
grep -rnE "unsafe[A-Z]|LEGACY_" .
```

| Name | What it allows |
| --- | --- |
| `unsafeAllowMissingIssuer`, `...Audience`, `...Expiration` | a signed or encrypted token without `iss`, `aud` or `exp` |
| `unsafeAllowClaim(...path)` | a claim the payload scanner would refuse, by path |
| `unsafeAllowLongLifetime` | a signing cap above 30 days |
| `unsafeAllowLongTokenAge` | a profile `maxTokenAge` above 30 days |
| `unsafeAllowLargeClockSkew` | `maxClockSkew` above 30s, up to 120s |
| `unsafeClaimValidators` | your own claim checks, run during verification |
| `unsafeCustomKeySource` | your own code picking the verification key |
| `unsafeNoRevocation` | a refresh profile with no way to revoke |
| `unsafeFailOpenOnRevocationError` | accepting tokens while the revocation store is down |
| `unsafeDecode` | reading a token without verifying it |
| `LEGACY_RS256`, `LEGACY_RS384`, `LEGACY_RS512`, `LEGACY_RSA` | PKCS#1 v1.5 signatures |

Up to those limits you don't need a flag.

## Known quirks

- Two installed copies of Lacewing refuse each other's keys, profiles, key
  sources and `LEGACY_*` descriptors. Each copy only accepts objects it built
  itself, so that `{ ...profile, maxTokenAge: tenYears }` can't skip the
  checks in `defineProfile`. If a dependency brings its own Lacewing,
  `npm ls lacewing` shows it. Dedupe to one copy.

- A token with `x5t` in its header is rejected. So is one with `jku`, `x5u`,
  `jwk`, `x5c`, `x5t#S256`, `zip` or `crit`, and there is no option to allow
  them. Microsoft Entra ID puts `x5t` (the same value as `kid`) on its v1.0
  access tokens, and an API registration gets v1.0 tokens unless it asks
  otherwise, so Lacewing can't verify Entra access tokens out of the box. The
  v2.0 tokens only have `kid`, so set `api.requestedAccessTokenVersion` to
  `2` in the app manifest. See Microsoft's
  [access token claims reference](https://learn.microsoft.com/en-us/entra/identity-platform/access-token-claims-reference#header-claims)
  and [app manifest reference](https://learn.microsoft.com/en-us/entra/identity-platform/reference-microsoft-graph-app-manifest#api-attribute).

- Tokens Lacewing signs have no `kid`, so a JWKS with two keys of the same
  algorithm can't verify them. See "Before you plan a rotation" in
  [Getting started](./GETTING-STARTED.md).

## Documentation

- [Getting started](./GETTING-STARTED.md)
- [Verifying](./guides/verifying.md)
- [Signing and encrypting](./guides/signing.md)
- [Transport](./guides/transport.md)
- [Lifetimes and revocation](./guides/lifetimes-and-revocation.md)
- [Errors, events and time](./guides/operations.md)
- [Behind Better Auth](./guides/better-auth.md)
- [Building on Lacewing](./guides/extension.md)
- [Boundaries](./guides/boundaries.md)
- [Evidence](./guides/evidence.md)
- [Migrating](./MIGRATING.md)
- [Changelog](./CHANGELOG.md)

Security advisories are in [ADVISORIES.md](./ADVISORIES.md). Read it before you deploy or upgrade. To report a vulnerability, see [SECURITY.md](./SECURITY.md).

## Why Lacewing exists

Lacewing is not trying to compete with general-purpose JWT libraries. It started as the hardened setup I kept rebuilding for my own projects, packaged so I'd stop rebuilding it.

The other reason is irritation. Generic JWT libraries are fine, but they leave enough rope for misinformed developers (and lazy AI slop) to ship something unsafe. It pisses me off when people implement something genuinely safe wrongly and then blame the technology instead of accepting operator error. These are the mistakes I mean:

- Decoding instead of verifying
- Accepting `"none"` for the algorithm
- No explicit allowlist on the server that enforces expected algorithms
- Putting sensitive data in the token payload
- No way to revoke stateless JWTs
- Storing tokens in `localStorage` or `sessionStorage`
- Not configuring `iss` or `aud`
- Over-caching a JWKS when an endpoint goes down

Most of these are refused outright or need an `unsafe*` option. Lacewing can't stop you from putting a token in `localStorage`, and the payload scanner only catches the obvious secrets.

## Licence

MIT, see [LICENSE](./LICENSE). Lacewing includes code adapted from [jose](https://github.com/panva/jose) by Filip Skokan (panva), also MIT. Its licence is in [NOTICE.md](./NOTICE.md).

## Lore

Almost none of this started as a library. Most of it existed first as
harnesses, wrappers and primitives we implemented directly inside our own
projects, because we kept having to build the same thing again. Turning it
into one library was mostly me getting sick of rebuilding it.

Our projects live on an internal GitLab instance, because some of our legacy
projects run a modified Lacewing that bends where this one doesn't. That's
also why the email on my commits looks weird.

When Lacewing gets a new major version or a big breaking change, the release
is often coordinated with a release of Smiduweorc's Antlion.
