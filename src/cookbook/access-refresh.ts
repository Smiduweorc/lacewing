/**
 * Cookbook: access tokens vs refresh tokens (LW-kind.1).
 *
 * The single most common token-confusion bug is letting a refresh token buy
 * access to an API (or letting a stolen access token mint new sessions). RFC
 * 8725 §3.12 says the validation rules for different kinds of JWT must be
 * mutually exclusive; Lacewing makes that concrete by shipping the two
 * profiles rather than leaving them as an exercise.
 *
 * The separation is enforced on three axes at once:
 *
 *  | | access | refresh |
 *  |---|---|---|
 *  | `typ` | `at+jwt` | `rt+jwt` |
 *  | audience | the API | the auth server's token endpoint (your choice, not checked) |
 *  | lifetime | minutes (default 10m) | days (default 30d) |
 *  | key source | usually a public JWKS | usually a private, server-only key |
 *  | revocation | optional | required (`unsafeNoRevocation` to opt out) |
 *
 * `typ` alone is load-bearing: even with identical keys, claims and audience,
 * each profile refuses the other's tokens. The rest is defense in depth.
 *
 * @example
 * ```ts
 * import { accessTokenProfile, refreshTokenProfile, newAccessToken } from "lacewing";
 *
 * const api = accessTokenProfile({
 *   issuer: "https://auth.example.com",
 *   audience: "https://api.example.com",
 *   algorithms: ["EdDSA"],
 *   keys: { jwksUri: "https://auth.example.com/jwks", cacheTtlSeconds: 300, cooldownSeconds: 30, timeoutMs: 2000 },
 * });
 *
 * const token = await newAccessToken()
 *   .issuer("https://auth.example.com")
 *   .audience("https://api.example.com")
 *   .subject("user-42")
 *   .expiresIn("10m")
 *   .sign(privateKey);
 * ```
 */

import { defineProfile, type ProfileOptions } from "../jwt/profile.js";
import { SignJWT } from "../jwt/sign.js";
import type { ExpectedJwtProfile, RevocationStore } from "../types.js";

/** The `typ` of an OAuth 2.0 JWT access token (RFC 9068). */
export const ACCESS_TOKEN_TYP = "at+jwt";
/** The `typ` Lacewing uses for refresh tokens - anything but the access `typ`. */
export const REFRESH_TOKEN_TYP = "rt+jwt";

const DEFAULT_ACCESS_MAX_AGE = "10m";
const DEFAULT_REFRESH_MAX_AGE = "30d";
// Matches DEFAULT_REFRESH_MAX_AGE: a refresh token signed for longer than its
// profile accepts it dies at the profile's cap anyway, just later than it says.
const REFRESH_MAX_LIFETIME = "30d";

/**
 * Everything a cookbook profile needs except the `typ`, which is fixed by the
 * factory. `maxTokenAge` becomes optional here - each kind has a sane default.
 */
export type TokenProfileOptions = Omit<ProfileOptions, "typ" | "maxTokenAge"> & {
	/** Defaults to 10m for access tokens, 30d for refresh tokens. */
	maxTokenAge?: number | string;
};

/**
 * An access-token profile: short-lived, audience-scoped to your API, and
 * pinned to `typ: "at+jwt"`. Verifies tokens presented by clients.
 */
export function accessTokenProfile(options: TokenProfileOptions): ExpectedJwtProfile {
	return defineProfile({
		...options,
		maxTokenAge: options.maxTokenAge ?? DEFAULT_ACCESS_MAX_AGE,
		typ: ACCESS_TOKEN_TYP,
	});
}

/**
 * Refresh-token profile options: a `revocation` store is required, because a
 * long-lived token you cannot revoke is a long-lived incident. A deployment
 * that really has none says so with `unsafeNoRevocation: true`.
 */
export type RefreshTokenProfileOptions = Omit<TokenProfileOptions, "revocation"> &
	(
		| { revocation: RevocationStore; unsafeNoRevocation?: never }
		| { revocation?: never; unsafeNoRevocation: true }
	);

/**
 * A refresh-token profile: long-lived and pinned to `typ: "rt+jwt"`. Give it
 * the *auth server* as its audience, never the API; nothing here can check
 * that for you, because the profile has never seen your API's audience.
 */
export function refreshTokenProfile(options: RefreshTokenProfileOptions): ExpectedJwtProfile {
	const { unsafeNoRevocation, ...rest } = options;
	if (rest.revocation === undefined && unsafeNoRevocation !== true) {
		throw new TypeError(
			"refreshTokenProfile requires a revocation store - pass one, or set unsafeNoRevocation",
		);
	}
	if (rest.revocation !== undefined && unsafeNoRevocation === true) {
		throw new TypeError(
			"refreshTokenProfile takes a revocation store or unsafeNoRevocation, not both",
		);
	}
	return defineProfile({
		...rest,
		maxTokenAge: rest.maxTokenAge ?? DEFAULT_REFRESH_MAX_AGE,
		typ: REFRESH_TOKEN_TYP,
	});
}

/** A {@link SignJWT} builder pre-set to the access-token `typ` and a 1h cap. */
export function newAccessToken(): SignJWT {
	return new SignJWT(ACCESS_TOKEN_TYP, { maxLifetime: "1h" });
}

/**
 * A {@link SignJWT} builder pre-set to the refresh-token `typ` and a 30d cap,
 * the same as `refreshTokenProfile`'s default `maxTokenAge`. Pass
 * `.expiresIn()` as short as your UX tolerates.
 */
export function newRefreshToken(): SignJWT {
	return new SignJWT(REFRESH_TOKEN_TYP, { maxLifetime: REFRESH_MAX_LIFETIME });
}
