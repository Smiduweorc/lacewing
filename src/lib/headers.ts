/**
 * Header parsing and hardening (RFC 8725 §3.1/§3.2/§3.6/§3.10/§3.11).
 *
 * Header values are untrusted input: `kid` is length-capped and
 * character-whitelisted before any lookup, `jku`/`x5u`/`jwk`/`x5c` are
 * never honored, `zip` is rejected outright, and `crit` is rejected
 * because Lacewing supports no header extensions.
 */

import { type ExpectedJwtProfile, type JwtHeader, SetAlg } from "../types.js";
import { JWTError } from "../util/errors.js";
import { findAlgorithm } from "./algorithms.js";

const KID_MAX_LENGTH = 128;
const KID_CHARSET = /^[A-Za-z0-9._:-]+$/;

// Never followed / never honored (§3.6, §3.10) plus `crit`, since we
// implement no extensions and RFC 7515 requires rejecting unknown ones. The
// JWE header refuses the same set; there `zip: DEF` is also a decompression
// bomb.
export const FORBIDDEN_PARAMS = [
	"jku",
	"x5u",
	"jwk",
	"x5c",
	"x5t",
	"x5t#S256",
	"zip",
	"crit",
] as const;

/**
 * Sanitize an untrusted `kid` before it is used for key lookup (§3.10):
 * bounded length, conservative charset.
 */
export function sanitizeKid(kid: unknown): string {
	if (
		typeof kid !== "string" ||
		kid.length === 0 ||
		kid.length > KID_MAX_LENGTH ||
		!KID_CHARSET.test(kid)
	) {
		throw new JWTError("JWT_INVALID", "Token key identifier failed sanitization");
	}
	return kid;
}

/** Compare `typ` values per RFC 9068: optional media-type prefix, case-insensitive. */
export function normalizeTyp(typ: string): string {
	const lower = typ.toLowerCase();
	return lower.startsWith("application/") ? lower.slice("application/".length) : lower;
}

/** Validate a decoded (but unverified) header object against a profile. */
export function validateHeader(raw: unknown, profile: ExpectedJwtProfile): JwtHeader {
	if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
		throw new JWTError("JWT_INVALID", "Token header is not a JSON object");
	}
	const header = raw as Record<string, unknown>;

	for (const param of FORBIDDEN_PARAMS) {
		if (param in header) {
			throw new JWTError("JWT_INVALID", `Token header parameter "${param}" is not supported`);
		}
	}

	const alg = header.alg;
	if (typeof alg !== "string" || alg.toLowerCase() === "none") {
		throw new JWTError(
			"ALGORITHM_NOT_ALLOWED",
			"Algorithm 'none' (or a missing alg) is not allowed",
		);
	}
	if (!profile.alg.some((allowed) => allowed.name === alg)) {
		throw new JWTError(
			"ALGORITHM_NOT_ALLOWED",
			"Token algorithm is not in this profile's allowlist",
		);
	}
	// Defense in depth: defineProfile only stores Lacewing's own descriptors,
	// but re-check in case the profile object was hand-built.
	findAlgorithm(alg, profile.alg);

	const typ = header.typ;
	if (typeof typ !== "string" || typ.length === 0) {
		throw new JWTError(
			"JWT_INVALID",
			"Token header is missing a typ (explicit typing is mandatory)",
		);
	}
	if (normalizeTyp(typ) !== normalizeTyp(profile.typ)) {
		throw new JWTError(
			"JWT_CLAIM_VALIDATION_FAILED",
			"Unexpected token type for this profile",
			{ claim: "typ" },
		);
	}

	const result: JwtHeader = { alg: SetAlg(alg), typ };
	if (header.kid !== undefined) {
		result.kid = sanitizeKid(header.kid);
	}
	if (header.cty !== undefined) {
		if (typeof header.cty !== "string") {
			throw new JWTError("JWT_INVALID", "Token header cty must be a string");
		}
		result.cty = header.cty;
	}
	return result;
}
