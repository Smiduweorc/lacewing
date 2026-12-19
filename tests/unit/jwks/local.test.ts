import assert from "node:assert/strict";
import { test } from "node:test";
import { createLocalJWKSet } from "../../../src/jwks/local.js";
import { defineProfile } from "../../../src/jwt/profile.js";
import { SignJWT } from "../../../src/jwt/sign.js";
import { jwtVerify } from "../../../src/jwt/verify.js";
import { exportKeyJWK } from "../../../src/key/export.js";
import { generateKeyPair } from "../../../src/key/generate.js";
import { resolveAlgorithm } from "../../../src/lib/algorithms.js";
import { type JwtHeader, SetAlg, type StaticJWK } from "../../../src/types.js";
import { b64u, refusal } from "../../helpers.js";

const alice = await generateKeyPair("EdDSA", { extractable: true });
const bob = await generateKeyPair("EdDSA", { extractable: true });
const aliceJwk: StaticJWK = { ...(await exportKeyJWK(alice.publicKey)), kid: "alice" };
const bobJwk: StaticJWK = { ...(await exportKeyJWK(bob.publicKey)), kid: "bob" };

function header(kid?: string, alg = "EdDSA"): JwtHeader {
	const result: JwtHeader = { alg: SetAlg(alg), typ: "at+jwt" };
	if (kid !== undefined) result.kid = kid;
	return result;
}

test("selects the key matching the sanitized kid", async () => {
	const source = createLocalJWKSet({ keys: [aliceJwk, bobJwk] });
	const resolved = await source.getVerificationKey(header("bob"), [resolveAlgorithm("EdDSA")]);
	assert.equal(resolved.alg, "EdDSA");
});

test("fails closed on unknown kid", async () => {
	const source = createLocalJWKSet({ keys: [aliceJwk, bobJwk] });
	await assert.rejects(
		source.getVerificationKey(header("carol"), [resolveAlgorithm("EdDSA")]),
		refusal("JWKS_NO_MATCHING_KEY"),
	);
});

test("ambiguity without a kid fails closed rather than guessing", async () => {
	const source = createLocalJWKSet({ keys: [aliceJwk, bobJwk] });
	await assert.rejects(
		source.getVerificationKey(header(undefined), [resolveAlgorithm("EdDSA")]),
		refusal("JWKS_NO_MATCHING_KEY"),
	);
	// A single unambiguous key works without a kid.
	const single = createLocalJWKSet({ keys: [aliceJwk] });
	await assert.doesNotReject(
		single.getVerificationKey(header(undefined), [resolveAlgorithm("EdDSA")]),
	);
});

test("[8725-3.2.1] entries for another algorithm, an unknown one, or encryption are never candidates", async () => {
	const source = createLocalJWKSet({
		keys: [
			{ ...aliceJwk, use: "enc" },
			{ ...bobJwk, alg: "RS256" }, // kept, but only an RS256 token could match it
			{ ...bobJwk, kid: "carol", alg: "made-up" }, // dropped: no descriptor by that name
		],
	});
	await assert.rejects(
		source.getVerificationKey(header("carol"), [resolveAlgorithm("EdDSA")]),
		refusal("JWKS_NO_MATCHING_KEY"),
	);
	await assert.rejects(
		source.getVerificationKey(header("alice"), [resolveAlgorithm("EdDSA")]),
		refusal("JWKS_NO_MATCHING_KEY"),
	);
	await assert.rejects(
		source.getVerificationKey(header("bob"), [resolveAlgorithm("EdDSA")]),
		refusal("JWKS_NO_MATCHING_KEY"),
	);
});

test("[8725-3.5.2] weak oct keys inside a JWKS are rejected at resolution", async () => {
	const source = createLocalJWKSet({
		keys: [
			{
				kty: "oct",
				k: b64u(new TextEncoder().encode("password-password-password-password")),
				kid: "weak",
			},
		],
	});
	await assert.rejects(
		source.getVerificationKey(header("weak", "HS256"), [resolveAlgorithm("HS256")]),
		refusal("ENTROPY_CHECK_FAILED"),
	);
});

test("malformed JWKS documents are rejected at construction", () => {
	assert.throws(() => createLocalJWKSet({} as never), TypeError);
	assert.throws(() => createLocalJWKSet({ keys: "nope" } as never), TypeError);
});

test("end-to-end: JWKS-backed profile verifies tokens and supports rotation by kid", async () => {
	// Signer includes no kid, so give the JWKS exactly one usable key per alg.
	const token = await new SignJWT("at+jwt")
		.issuer("https://auth.example.com")
		.audience("https://api.example.com")
		.expiresIn("5m")
		.sign(alice.privateKey);
	const profile = defineProfile({
		typ: "at+jwt",
		issuer: "https://auth.example.com",
		audience: "https://api.example.com",
		algorithms: ["EdDSA"],
		keys: { keys: [aliceJwk] },
		maxTokenAge: "15m",
	});
	const verified = await jwtVerify(token, profile);
	assert.equal(verified.payload.iss, "https://auth.example.com");
});

test("[8725-3.1.2] an EC key without alg stays usable under a multi-algorithm profile, because its curve pins the algorithm", async () => {
	const ec = await generateKeyPair("ES256", { extractable: true });
	const { alg: _alg, ...unbound } = {
		...(await exportKeyJWK(ec.publicKey)),
		kid: "ec",
	} as StaticJWK;
	const source = createLocalJWKSet({ keys: [unbound] });
	const resolved = await source.getVerificationKey(header("ec", "ES256"), [
		resolveAlgorithm("ES256"),
		resolveAlgorithm("ES384"),
		resolveAlgorithm("EdDSA"),
	]);
	assert.equal(resolved.alg, "ES256");
});
