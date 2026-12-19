/**
 * Key import with algorithm binding (RFC 8725 §3.1/§3.2/§3.5).
 *
 * Every key enters Lacewing through this module and leaves bound to
 * exactly one algorithm, carried in the type system. Sign/verify never
 * accept raw `CryptoKey`s, so the alg-to-key binding cannot be bypassed.
 */

import { importJWK, importPKCS8, importSPKI } from "jose";
import { type AlgorithmInfo, resolveAlgorithm } from "../lib/algorithms.js";
import { decodeBase64url } from "../lib/base64url.js";
import { validateHMACSecret } from "../lib/entropy.js";
import { createLacewingKey, type LacewingKey, SetAlg, type StaticJWK } from "../types.js";
import { JWTError } from "../util/errors.js";

/**
 * Refuse an RSA key below `minBits`, whichever way it arrived (JWK, PEM or
 * CryptoKey). Without this a 1024-bit key imports and only fails later,
 * inside jose, as a signature or encryption error that names nothing.
 */
export function assertRsaModulus(key: unknown, minBits: number, alg: string): void {
	const algorithm = (key as CryptoKey).algorithm as { modulusLength?: number } | undefined;
	const bits = algorithm?.modulusLength;
	if (typeof bits === "number" && bits < minBits) {
		throw new JWTError(
			"KEY_TYPE_MISMATCH",
			`${alg} requires an RSA modulus of at least ${minBits} bits`,
		);
	}
}

/** JWK object, PEM string (PKCS#8 / SPKI), raw secret, or a CryptoKey. */
export type KeyMaterial = StaticJWK | string | Uint8Array | CryptoKey;

function expectedWebCryptoName(alg: string, info: AlgorithmInfo): string {
	// Both `EdDSA` and `Ed25519` name the one OKP curve Lacewing speaks.
	if (info.kty === "OKP") return "Ed25519";
	if (info.kty === "EC") return "ECDSA";
	if (info.kty === "oct") return "HMAC";
	// RSA: PS* uses RSA-PSS; legacy RS* uses PKCS#1 v1.5.
	return alg.startsWith("PS") ? "RSA-PSS" : "RSASSA-PKCS1-v1_5";
}

// Only called for asymmetric JWKs; oct keys take the importSecret path.
function keyTypeOfJwk(jwk: StaticJWK): "public" | "private" {
	return typeof jwk.d === "string" ? "private" : "public";
}

function assertJwkMatches(jwk: StaticJWK, alg: string, info: AlgorithmInfo): void {
	if (jwk.kty !== info.kty) {
		throw new JWTError(
			"KEY_TYPE_MISMATCH",
			`Key type "${jwk.kty}" cannot be used with ${alg} (expected ${info.kty})`,
		);
	}
	if (info.crv !== undefined && jwk.crv !== info.crv) {
		throw new JWTError("KEY_TYPE_MISMATCH", `${alg} requires curve ${info.crv}`);
	}
	if (typeof jwk.alg === "string" && jwk.alg !== alg) {
		throw new JWTError(
			"KEY_TYPE_MISMATCH",
			"JWK declares a different algorithm than it is being imported for",
		);
	}
	if (info.kty === "RSA" && typeof jwk.n === "string") {
		const modulusBits = decodeBase64url(jwk.n).length * 8;
		if (modulusBits < info.minKeyBits) {
			throw new JWTError(
				"KEY_TYPE_MISMATCH",
				`${alg} requires an RSA modulus of at least ${info.minKeyBits} bits`,
			);
		}
	}
}

function assertCryptoKeyMatches(key: CryptoKey, alg: string, info: AlgorithmInfo): void {
	const algorithm = key.algorithm as { name: string; namedCurve?: string };
	if (algorithm.name !== expectedWebCryptoName(alg, info)) {
		throw new JWTError(
			"KEY_TYPE_MISMATCH",
			`CryptoKey algorithm "${algorithm.name}" cannot be used with ${alg}`,
		);
	}
	if (info.kty === "EC" && algorithm.namedCurve !== info.crv) {
		throw new JWTError("KEY_TYPE_MISMATCH", `${alg} requires curve ${info.crv}`);
	}
}

function importSecret(material: KeyMaterial, info: AlgorithmInfo): { key: Uint8Array } {
	let secret: Uint8Array;
	if (material instanceof Uint8Array) {
		secret = material;
	} else if (typeof material === "string") {
		// RS256->HS256 key-confusion defense (CVE-2016-5431 class): a PEM -
		// typically the issuer's *public* key - is never a valid HMAC secret.
		if (material.includes("-----BEGIN")) {
			throw new JWTError(
				"KEY_TYPE_MISMATCH",
				"PEM key material cannot be used as an HMAC secret",
			);
		}
		secret = new TextEncoder().encode(material);
	} else if (
		typeof material === "object" &&
		material !== null &&
		!(material instanceof CryptoKey) &&
		material.kty === "oct" &&
		typeof material.k === "string"
	) {
		secret = decodeBase64url(material.k);
	} else {
		throw new JWTError(
			"KEY_IMPORT_FAILED",
			"HMAC secrets must be a Uint8Array, string, or oct JWK",
		);
	}
	validateHMACSecret(secret, info);
	return { key: secret };
}

async function importAsymmetric(
	material: KeyMaterial,
	alg: string,
	info: AlgorithmInfo,
): Promise<{ key: unknown; keyType: "public" | "private" }> {
	if (material instanceof CryptoKey) {
		assertCryptoKeyMatches(material, alg, info);
		const keyType = material.type;
		if (keyType !== "public" && keyType !== "private") {
			throw new JWTError("KEY_TYPE_MISMATCH", `A secret key cannot be used with ${alg}`);
		}
		return { key: material, keyType };
	}
	if (typeof material === "string") {
		if (material.includes("-----BEGIN PRIVATE KEY-----")) {
			return { key: await importPKCS8(material, alg), keyType: "private" };
		}
		if (material.includes("-----BEGIN PUBLIC KEY-----")) {
			return { key: await importSPKI(material, alg), keyType: "public" };
		}
		throw new JWTError(
			"KEY_IMPORT_FAILED",
			"Unsupported PEM - only PKCS#8 private keys and SPKI public keys are accepted",
		);
	}
	if (material instanceof Uint8Array) {
		throw new JWTError("KEY_TYPE_MISMATCH", `Raw bytes cannot be used with ${alg}`);
	}
	if (typeof material === "object" && material !== null) {
		assertJwkMatches(material, alg, info);
		const key = await importJWK(material as Parameters<typeof importJWK>[0], alg);
		return { key, keyType: keyTypeOfJwk(material) };
	}
	throw new JWTError("KEY_IMPORT_FAILED", "Unsupported key material");
}

/**
 * Import key material and bind it to `algorithm`. The returned
 * {@link LacewingKey} can only ever be used with that algorithm.
 *
 * `algorithm` is a name from the default set (`"EdDSA"`, `"ES256"`,
 * `"PS256"`, `"HS256"`, ...) or a legacy descriptor from
 * `lacewing/legacy/rsa`: `importKey(pem, LEGACY_RS256)`.
 *
 * Throws `KEY_TYPE_MISMATCH` when material and algorithm disagree,
 * `ENTROPY_CHECK_FAILED` for weak HMAC secrets, and
 * `KEY_IMPORT_FAILED` for anything else that goes wrong.
 */
export async function importKey<const Alg extends string>(
	material: KeyMaterial,
	algorithm: Alg | AlgorithmInfo<Alg>,
): Promise<LacewingKey<Alg>> {
	const info = resolveAlgorithm(algorithm);
	const alg = SetAlg(info.name) as Alg & ReturnType<typeof SetAlg>;
	try {
		if (info.kty === "oct") {
			const { key } = importSecret(material, info);
			return createLacewingKey(alg, "secret", key);
		}
		const { key, keyType } = await importAsymmetric(material, info.name, info);
		if (info.kty === "RSA") assertRsaModulus(key, info.minKeyBits, info.name);
		return createLacewingKey(alg, keyType, key);
	} catch (cause) {
		if (
			cause instanceof JWTError &&
			(cause.code === "KEY_TYPE_MISMATCH" ||
				cause.code === "ENTROPY_CHECK_FAILED" ||
				cause.code === "KEY_IMPORT_FAILED")
		) {
			throw cause;
		}
		throw new JWTError("KEY_IMPORT_FAILED", "Key import failed", { cause });
	}
}
