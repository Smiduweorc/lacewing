/**
 * Unit tests for the JWE encrypt/decrypt path. Rejection-heavy, per the suite
 * convention: the interesting behavior is everything the path refuses to do.
 */

import assert from "node:assert/strict";
import { Buffer } from "node:buffer";
import { test } from "node:test";
import { CompactEncrypt } from "jose";
import {
	defineDecryptionProfile,
	EncryptJWT,
	type ExpectedDecryptionProfile,
	generateDirectKey,
	generateEncryptionKeyPair,
	generateEncryptionSecret,
	generateSecret,
	importEncryptionKey,
	jwtDecrypt,
	type LacewingEncryptionKey,
	MemoryRevocationStore,
} from "../../../index.js";
import { refusal } from "../../helpers.js";

const ISS = "https://auth.example.com";
const AUD = "https://api.example.com";

const ecdh = await generateEncryptionKeyPair("ECDH-ES+A256KW", { extractable: true });
const aeskw = generateEncryptionSecret("A256KW");
const dir = generateDirectKey("A256GCM");

function profile(
	key: LacewingEncryptionKey,
	algs: string[],
	encs: string[],
	overrides = {},
): ExpectedDecryptionProfile {
	return defineDecryptionProfile({
		typ: "at+jwt",
		issuer: ISS,
		audience: AUD,
		keyManagementAlgorithms: algs,
		contentEncryptionAlgorithms: encs,
		key,
		maxTokenAge: "15m",
		...overrides,
	});
}

test("round-trips through the asymmetric, AES-KW and dir families", async () => {
	const cases: Array<[string, LacewingEncryptionKey, LacewingEncryptionKey, string, string]> = [
		["ecdh", ecdh.publicKey, ecdh.privateKey, "ECDH-ES+A256KW", "A256GCM"],
		["aeskw", aeskw, aeskw, "A256KW", "A192GCM"],
		["dir", dir, dir, "dir", "A256GCM"],
	];
	for (const [label, encKey, decKey, alg, enc] of cases) {
		const token = await new EncryptJWT("at+jwt", { contentEncryption: enc })
			.issuer(ISS)
			.audience(AUD)
			.subject("user-42")
			.claim("card", "4111111111111111")
			.expiresIn("5m")
			.encrypt(encKey);
		const { header, payload } = await jwtDecrypt(token, profile(decKey, [alg], [enc]));
		assert.equal(header.alg, alg, label);
		assert.equal(header.enc, enc, label);
		// The whole point of JWE: a "sensitive" value that the JWS hygiene scanner
		// would have refused is fine here, because the payload is not plaintext.
		assert.equal(payload.card, "4111111111111111", label);
	}
});

test("encrypt() refuses a private key and a raw CryptoKey", async () => {
	await assert.rejects(
		new EncryptJWT("at+jwt").issuer(ISS).audience(AUD).expiresIn("5m").encrypt(ecdh.privateKey),
		refusal("KEY_TYPE_MISMATCH"),
	);
	// A bare object is not a LacewingEncryptionKey.
	await assert.rejects(
		new EncryptJWT("at+jwt")
			.issuer(ISS)
			.audience(AUD)
			.expiresIn("5m")
			.encrypt({} as unknown as LacewingEncryptionKey),
		TypeError,
	);
});

test("a signing key cannot be used to encrypt (distinct brand)", async () => {
	const signingKey = generateSecret("HS256");
	await assert.rejects(
		new EncryptJWT("at+jwt")
			.issuer(ISS)
			.audience(AUD)
			.expiresIn("5m")
			.encrypt(signingKey as unknown as LacewingEncryptionKey),
		TypeError,
	);
});

test("a tampered ciphertext fails to decrypt", async () => {
	const token = await new EncryptJWT("at+jwt")
		.issuer(ISS)
		.audience(AUD)
		.expiresIn("5m")
		.encrypt(dir);
	const parts = token.split(".");
	// Flip a byte in the ciphertext segment (index 3).
	const ct = Buffer.from(parts[3] as string, "base64url");
	ct[0] = (ct[0] as number) ^ 0xff;
	parts[3] = ct.toString("base64url");
	await assert.rejects(
		jwtDecrypt(parts.join("."), profile(dir, ["dir"], ["A256GCM"])),
		refusal("JWT_INVALID"),
	);
});

test("a zip header is rejected before decryption (decompression bomb)", async () => {
	const header = Buffer.from(
		JSON.stringify({ alg: "dir", enc: "A256GCM", typ: "at+jwt", zip: "DEF" }),
	).toString("base64url");
	const bogus = `${header}..aaaa.bbbb.cccc`;
	await assert.rejects(
		jwtDecrypt(bogus, profile(dir, ["dir"], ["A256GCM"])),
		refusal("JWT_INVALID"),
	);
});

test("wrong number of segments is rejected (JWS shape, garbage)", async () => {
	await assert.rejects(
		jwtDecrypt("a.b.c", profile(dir, ["dir"], ["A256GCM"])),
		refusal("JWT_INVALID"),
	);
	await assert.rejects(
		jwtDecrypt("a.b.c.d.e.f", profile(dir, ["dir"], ["A256GCM"])),
		refusal("JWT_INVALID"),
	);
	await assert.rejects(
		jwtDecrypt("", profile(dir, ["dir"], ["A256GCM"])),
		refusal("JWT_INVALID"),
	);
});

test("revocation applies to encrypted tokens too, after decryption", async () => {
	const revocation = new MemoryRevocationStore();
	const p = profile(dir, ["dir"], ["A256GCM"], { revocation });
	const token = await new EncryptJWT("at+jwt")
		.issuer(ISS)
		.audience(AUD)
		.expiresIn("5m")
		.encrypt(dir);
	const { payload } = await jwtDecrypt(token, p);
	revocation.revoke(payload.jti as string, payload.exp);
	await assert.rejects(jwtDecrypt(token, p), refusal("JWT_REVOKED"));
});

test("importEncryptionKey binds symmetric keys to a size", async () => {
	// A256KW needs 32 bytes; 16 is refused.
	await assert.rejects(
		importEncryptionKey(new Uint8Array(16), "A256KW"),
		refusal("KEY_TYPE_MISMATCH"),
	);
	const ok = await importEncryptionKey(new Uint8Array(32), "A256KW");
	assert.equal(ok.algorithm, "A256KW");
});

test("a dir key sized for one enc cannot encrypt under another", async () => {
	const dir32 = generateDirectKey("A256GCM"); // 32 bytes
	await assert.rejects(
		new EncryptJWT("at+jwt", { contentEncryption: "A128GCM" })
			.issuer(ISS)
			.audience(AUD)
			.expiresIn("5m")
			.encrypt(dir32),
		refusal("KEY_TYPE_MISMATCH"),
	);
});

// Regression: a base64url segment whose length is not a multiple of four
// carries unused trailing bits. The AEAD never sees them, so a lenient parser
// accepts several distinct strings for one token - and a token string that is
// not a stable identity breaks revocation and replay caches keyed on it.

// https://github.com/Smiduweorc/lacewing/issues/12
test("[strictness] non-canonical trailing bits are rejected in every JWE segment", async () => {
	const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
	const p = profile(aeskw, ["A256KW"], ["A256GCM"]);
	const token = await new EncryptJWT("at+jwt")
		.issuer(ISS)
		.audience(AUD)
		.expiresIn("5m")
		.encrypt(aeskw);
	const segments = token.split(".");

	let exercised = 0;
	for (let i = 0; i < segments.length; i++) {
		const segment = segments[i] as string;
		// Two chars carry one byte (4 slack bits), three carry two bytes (2 slack
		// bits); a multiple of four is exact and has no room to be malleable.
		const slack = segment.length % 4;
		if (slack !== 2 && slack !== 3) continue;

		const last = segment.length - 1;
		const index = ALPHABET.indexOf(segment[last] as string);
		// Flipping the lowest bit stays inside the slack: same bytes, new string.
		const variant = segment.slice(0, last) + (ALPHABET[index ^ 1] as string);
		assert.notEqual(variant, segment);

		const mutated = segments.map((s, n) => (n === i ? variant : s)).join(".");
		await assert.rejects(
			jwtDecrypt(mutated, p),
			refusal("JWT_INVALID"),
			`segment ${i} accepted a non-canonical twin`,
		);
		exercised++;
	}
	// The header, the A256KW encrypted key and the tag always have slack.
	assert.ok(exercised >= 3, `expected at least 3 malleable segments, exercised ${exercised}`);
});

test("a decrypted payload carrying an own __proto__ member is rejected", async () => {
	// EncryptJWT refuses to build this, so another encrypter has to.
	const now = Math.floor(Date.now() / 1000);
	const payload = `{"iss":"${ISS}","aud":"${AUD}","sub":"user-42","iat":${now},"exp":${now + 300},"__proto__":{"isAdmin":true}}`;
	const token = await new CompactEncrypt(new TextEncoder().encode(payload))
		.setProtectedHeader({ alg: "dir", enc: "A256GCM", typ: "at+jwt" })
		.encrypt(dir.key as Uint8Array);
	await assert.rejects(jwtDecrypt(token, profile(dir, ["dir"], ["A256GCM"])), {
		name: "JWTError",
		code: "JWT_INVALID",
		message:
			'lacewing: Token payload contains the member name "__proto__", which can pollute object prototypes',
	});
});

// Found in the second v3 audit: encryption keys skipped the family, curve and
// modulus checks signing keys get, and failed only when first used.
test("[LW-enc.1] an encryption key from the wrong family, curve or size is refused at import", async () => {
	const { generateKeyPairSync } = await import("node:crypto");
	const subtle = globalThis.crypto.subtle;
	const ecdsa = await subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, [
		"sign",
		"verify",
	]);
	const x25519 = generateKeyPairSync("x25519").publicKey.toCryptoKey("X25519", true, []);
	const pss = await subtle.generateKey(
		{
			name: "RSA-PSS",
			modulusLength: 2048,
			publicExponent: new Uint8Array([1, 0, 1]),
			hash: "SHA-256",
		},
		true,
		["sign", "verify"],
	);
	const weakRsa = generateKeyPairSync("rsa", { modulusLength: 1024 });
	const cases: Array<[string, unknown, string]> = [
		["ECDSA CryptoKey", ecdsa.publicKey, "ECDH-ES"],
		["X25519 CryptoKey", x25519, "ECDH-ES"],
		["RSA JWK for ECDH", { kty: "RSA", n: "AQAB", e: "AQAB" }, "ECDH-ES"],
		["OKP JWK for ECDH", { kty: "OKP", crv: "X25519", x: "AAAA" }, "ECDH-ES+A256KW"],
		["RSA-PSS CryptoKey for OAEP", pss.publicKey, "RSA-OAEP-256"],
		[
			"RSA-1024 PEM for OAEP",
			weakRsa.publicKey.export({ type: "spki", format: "pem" }),
			"RSA-OAEP-256",
		],
		["RSA-1024 JWK for OAEP", weakRsa.publicKey.export({ format: "jwk" }), "RSA-OAEP-256"],
	];
	for (const [name, material, alg] of cases) {
		await assert.rejects(
			importEncryptionKey(material as never, alg),
			refusal("KEY_TYPE_MISMATCH"),
			name,
		);
	}
	const good = await generateEncryptionKeyPair("ECDH-ES+A256KW", { extractable: true });
	const p384 = generateKeyPairSync("ec", { namedCurve: "P-384" }).publicKey.toCryptoKey(
		{ name: "ECDH", namedCurve: "P-384" },
		true,
		[],
	);
	await assert.doesNotReject(
		importEncryptionKey(good.publicKey.key as CryptoKey, "ECDH-ES+A256KW"),
	);
	await assert.doesNotReject(importEncryptionKey(p384, "ECDH-ES"));
});

test("[LW-enc.1] a dir key that fits none of the profile's content encryptions is refused when the profile is built", () => {
	const key256 = generateDirectKey("A256GCM"); // 32 bytes: A256GCM or A128CBC-HS256
	assert.throws(() => profile(key256, ["dir"], ["A128GCM"]), TypeError);
	assert.throws(() => profile(key256, ["dir"], ["A128GCM", "A192GCM"]), TypeError);
	assert.doesNotThrow(() => profile(key256, ["dir"], ["A128CBC-HS256"]));
	assert.doesNotThrow(() => profile(key256, ["dir"], ["A128GCM", "A256GCM"]));
});
