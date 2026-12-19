/**
 * Lacewing - an opinionated JWT library where RFC 8725 (JWT Best Current
 * Practices) is the default behavior, not an optional configuration.
 *
 * This barrel is the public API. Internals under `src/lib/` are policy
 * machinery and stay private; legacy interop algorithms live behind the
 * explicit `lacewing/legacy/*` imports.
 */

// Cookbook: the access-vs-refresh split, shipped rather than left as homework
export {
	ACCESS_TOKEN_TYP,
	accessTokenProfile,
	newAccessToken,
	newRefreshToken,
	REFRESH_TOKEN_TYP,
	type RefreshTokenProfileOptions,
	refreshTokenProfile,
	type TokenProfileOptions,
} from "./src/cookbook/access-refresh.js";
export { parseBearer } from "./src/http/bearer.js";
// HTTP transport helpers (the paved road: no localStorage, ever)
export {
	buildTokenCookie,
	clearTokenCookie,
	readTokenCookie,
	setTokenCookie,
	type TokenCookieOptions,
} from "./src/http/cookies.js";
export type { HeaderSource } from "./src/http/source.js";
// JWKS key sources
export { createLocalJWKSet } from "./src/jwks/local.js";
export { createRemoteJWKSet, type RemoteJWKSetOptions } from "./src/jwks/remote.js";
export { unsafeCustomKeySource } from "./src/jwks/trusted.js";
export { jwtDecrypt } from "./src/jwt/decrypt.js";
export {
	type DecryptionProfileOptions,
	defineDecryptionProfile,
} from "./src/jwt/decryption_profile.js";
// Encryption (JWE) - same profile discipline as sign/verify
export { EncryptJWT, type EncryptJwtOptions } from "./src/jwt/encrypt.js";
// Verification profiles + the one verification path
export { defineProfile, type ProfileOptions } from "./src/jwt/profile.js";
// Signing
export { SignJWT, type SignJwtOptions } from "./src/jwt/sign.js";
export { jwtVerify } from "./src/jwt/verify.js";
export {
	type EncryptionKeyMaterial,
	type GenerateEncryptionKeyPairOptions,
	generateDirectKey,
	generateEncryptionKeyPair,
	generateEncryptionSecret,
	importEncryptionKey,
} from "./src/key/encryption.js";
export { exportKeyJWK, exportKeyPEM } from "./src/key/export.js";
export {
	type GenerateKeyPairOptions,
	generateKeyPair,
	generateSecret,
} from "./src/key/generate.js";
// Keys
export { importKey, type KeyMaterial } from "./src/key/import.js";
// Public types
export type { AlgorithmInfo } from "./src/lib/algorithms.js";
export {
	MemoryRevocationStore,
	type MemoryRevocationStoreOptions,
} from "./src/revocation/memory.js";
// Revocation
export { buildRevocationContext } from "./src/revocation/store.js";
export {
	type ClaimsPolicy,
	type DecryptedJwt,
	type DurationSeconds,
	type ExpectedDecryptionProfile,
	type ExpectedJwtProfile,
	type JWKSConfig,
	type JweHeader,
	type JwtHeader,
	type JwtPayLoad,
	type KeySource,
	type LacewingEncryptionKey,
	type LacewingKey,
	type RemoteJWKS,
	type ResolvedVerificationKey,
	type RevocationStore,
	type StaticJWK,
	type StaticJWKS,
	type TokenRevocationContext,
	toSeconds,
	type UntrustedJwt,
	type ValidAlg,
	type ValidateClaim,
	type VerifiedJwt,
} from "./src/types.js";
export type { Clock } from "./src/util/clock.js";

// The one error class; `code` says why Lacewing refused
export { type JWTClaimErrorCode, JWTError, type JWTErrorCode } from "./src/util/errors.js";
// What Lacewing reports instead of logging, and the clock it reads
export type { LacewingEvent, OnEvent } from "./src/util/events.js";
// Debugging escape hatch - branded untrusted, incompatible with VerifiedJwt
export { unsafeDecode } from "./src/util/unsafe-decode.js";
