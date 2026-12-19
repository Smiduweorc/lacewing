import assert from "node:assert/strict";
import { test } from "node:test";
import { claimPathKey, scanPayloadForSensitiveData } from "../../../src/lib/payload_hygiene.js";
import { JWTError } from "../../../src/util/errors.js";
import { refusal } from "../../helpers.js";

test("[LW-payload.1] sensitive claim names are rejected", () => {
	const payloads = [
		{ password: "hunter2" },
		{ Password: "hunter2" },
		{ user_password: "hunter2" },
		{ api_key: "abc" },
		{ apiKey: "abc" },
		{ clientSecret: "abc" },
		{ ssn: "078-05-1120" },
		{ creditCard: "x" },
		{ "credit-card-number": "x" },
		{ cvv: "123" },
		{ refresh_token: "x" },
		{ authorization: "x" },
	];
	for (const payload of payloads) {
		assert.throws(
			() => scanPayloadForSensitiveData(payload),
			refusal("PAYLOAD_HYGIENE_VIOLATION"),
			`expected rejection: ${Object.keys(payload)[0]}`,
		);
	}
});

test("[LW-payload.1] nested sensitive names have no blind spots", () => {
	assert.throws(
		() => scanPayloadForSensitiveData({ profile: { settings: { apiKey: "x" } } }),
		refusal("PAYLOAD_HYGIENE_VIOLATION"),
	);
	assert.throws(
		() => scanPayloadForSensitiveData({ items: [{ password: "x" }] }),
		refusal("PAYLOAD_HYGIENE_VIOLATION"),
	);
});

test("[LW-payload.2] Luhn-valid card numbers are rejected, with separators too", () => {
	for (const card of ["4111111111111111", "4111 1111 1111 1111", "4111-1111-1111-1111"]) {
		assert.throws(
			() => scanPayloadForSensitiveData({ note: card }),
			refusal("PAYLOAD_HYGIENE_VIOLATION"),
		);
	}
	// Luhn-invalid digit strings are allowed (could be an order id).
	assert.doesNotThrow(() => scanPayloadForSensitiveData({ note: "4111111111111112" }));
});

test("[LW-payload.2] PEM private-key blocks are rejected", () => {
	assert.throws(
		() =>
			scanPayloadForSensitiveData({
				config: "-----BEGIN PRIVATE KEY-----\nMC4C...\n-----END PRIVATE KEY-----",
			}),
		refusal("PAYLOAD_HYGIENE_VIOLATION"),
	);
	assert.throws(
		() => scanPayloadForSensitiveData({ config: "-----BEGIN RSA PRIVATE KEY-----" }),
		refusal("PAYLOAD_HYGIENE_VIOLATION"),
	);
	// Public certificates are not secrets.
	assert.doesNotThrow(() =>
		scanPayloadForSensitiveData({ config: "-----BEGIN CERTIFICATE-----" }),
	);
});

test("[LW-payload.2] values that look like other JWTs are rejected", () => {
	const jwtish =
		"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk";
	assert.throws(
		() => scanPayloadForSensitiveData({ upstream: jwtish }),
		refusal("PAYLOAD_HYGIENE_VIOLATION"),
	);
});

test("ordinary claims pass", () => {
	assert.doesNotThrow(() =>
		scanPayloadForSensitiveData({
			iss: "https://auth.example.com",
			aud: "https://api.example.com",
			nickname: "Alice",
			roles: ["admin", "user"],
			org: { name: "ACME", plan: "enterprise" },
			exp: 1234567890,
		}),
	);
});

test("[LW-payload] errors name the claim but never echo its value", () => {
	try {
		scanPayloadForSensitiveData({ password: "hunter2-super-secret" });
		assert.fail("should have thrown");
	} catch (error) {
		assert.ok(error instanceof JWTError && error.code === "PAYLOAD_HYGIENE_VIOLATION");
		assert.equal(error.claim, "password");
		assert.ok(!error.message.includes("hunter2"));
	}
});

test("unsafeAllowClaim-style waivers skip the whole subtree", () => {
	assert.doesNotThrow(() =>
		scanPayloadForSensitiveData(
			{ passwordHint: { secret: "favorite color" }, meta: { note: "ok" } },
			new Set([claimPathKey(["passwordHint"])]),
		),
	);
});

test("[LW-payload.1] a waived nested field does not waive its siblings", () => {
	const waived = new Set([claimPathKey(["profile", "passwordHint"])]);
	assert.doesNotThrow(() =>
		scanPayloadForSensitiveData(
			{ profile: { passwordHint: "favorite color", name: "x" } },
			waived,
		),
	);
	assert.throws(
		() =>
			scanPayloadForSensitiveData(
				{ profile: { passwordHint: "favorite color", password: "x" } },
				waived,
			),
		refusal("PAYLOAD_HYGIENE_VIOLATION"),
	);
});

test("[LW-payload.1] array elements add no segment to a waiver path", () => {
	assert.doesNotThrow(() =>
		scanPayloadForSensitiveData(
			{ items: [{ apiKey: "a" }, { apiKey: "b" }] },
			new Set([claimPathKey(["items", "apiKey"])]),
		),
	);
});

test("[LW-payload.1] the refusal names the waiver path to write", () => {
	assert.throws(
		() => scanPayloadForSensitiveData({ profile: { settings: { apiKey: "x" } } }),
		(error: unknown) =>
			error instanceof JWTError &&
			error.message.includes('unsafeAllowClaim("profile", "settings", "apiKey")'),
	);
});

// Found by the v2.0.1 adversarial review: substring matching read `ssn` in
// `businessName` and `token` in `tokenizer`.
test("[LW-payload.1] names that only contain a fragment mid-word pass", () => {
	for (const name of [
		"businessName",
		"classNumber",
		"glassNode",
		"tokenizer",
		"harassment",
		"at_hash",
		"secretary_id",
	]) {
		assert.doesNotThrow(() => scanPayloadForSensitiveData({ [name]: 1 }), `rejected ${name}`);
	}
});

test("[LW-payload.1] fragments are caught as words in any casing or separator", () => {
	for (const name of [
		"apiKey",
		"api_key",
		"API-Key",
		"APIKey",
		"apikeys",
		"accesstoken",
		"refreshTokens",
		"userPassword",
		"passwordHash",
		"client_secret",
		"SSN",
		"user_ssn",
		"cvvCode",
		"socialSecurityNumber",
		"session_token_hash",
	]) {
		assert.throws(
			() => scanPayloadForSensitiveData({ [name]: 1 }),
			refusal("PAYLOAD_HYGIENE_VIOLATION"),
			name,
		);
	}
});

// --- heuristic precision (issue #14) -------------------------------------
// A scanner that rejects valid payloads pushes developers to unsafeAllowClaim,
// which is the marker code review depends on staying rare.

test("[LW-payload.2] numeric ids are not mistaken for payment cards", () => {
	// Luhn alone is a 1-in-10 coin flip; snowflake-style ids must survive it.
	for (const id of [
		"4532015112830366", // 16 digits, Luhn-valid, but Visa-prefixed -> still a card
	]) {
		assert.throws(
			() => scanPayloadForSensitiveData({ sub: id }),
			refusal("PAYLOAD_HYGIENE_VIOLATION"),
		);
	}
	for (const id of [
		"755193776567357440", // Discord-style snowflake, 18 digits, Luhn-valid
		"1234567890123456789", // 19 digits, no card prefix
		"9876543210987654", // 16 digits, no card prefix
	]) {
		assert.doesNotThrow(() => scanPayloadForSensitiveData({ sub: id }), `rejected ${id}`);
	}
});

test("[LW-payload.2] every card brand is still caught", () => {
	for (const card of [
		"4111111111111111", // Visa
		"5555555555554444", // Mastercard
		"2223003122003222", // Mastercard 2-series
		"378282246310005", // American Express
		"6011111111111117", // Discover
		"3530111333300000", // JCB
	]) {
		assert.throws(
			() => scanPayloadForSensitiveData({ note: card }),
			refusal("PAYLOAD_HYGIENE_VIOLATION"),
			`missed ${card}`,
		);
	}
});

test("[LW-payload.2] dotted identifiers are not mistaken for embedded JWTs", () => {
	// A compact JWS always starts `eyJ` - a bare hostname does not.
	for (const value of [
		"authentication.microsoftonline.production",
		"eu-west-1.identity-provider.internal",
	]) {
		assert.doesNotThrow(() => scanPayloadForSensitiveData({ aud: value }), `rejected ${value}`);
	}
	// Real tokens, including an unsigned one, still trip it.
	assert.throws(
		() =>
			scanPayloadForSensitiveData({
				upstream: "eyJhbGciOiJub25lIn0.eyJzdWIiOiIxMjM0NTY3ODkwIn0.",
			}),
		refusal("PAYLOAD_HYGIENE_VIOLATION"),
	);
});

test("[LW-payload.1] standard OAuth metadata claims are not sensitive names", () => {
	// token_use (AWS Cognito) and token_type describe this token, not another.
	assert.doesNotThrow(() => scanPayloadForSensitiveData({ token_use: "access" }));
	assert.doesNotThrow(() => scanPayloadForSensitiveData({ token_type: "Bearer" }));
	// The fragment still bites where it should.
	assert.throws(
		() => scanPayloadForSensitiveData({ access_token: "x" }),
		refusal("PAYLOAD_HYGIENE_VIOLATION"),
	);
	assert.throws(
		() => scanPayloadForSensitiveData({ refresh_token: "x" }),
		refusal("PAYLOAD_HYGIENE_VIOLATION"),
	);
});

// Found in the second v3 audit: only strings were checked for card numbers
// and nested tokens.
test("[LW-payload.2] a card number written as a JSON number is refused", () => {
	for (const value of [4111111111111111, 5555555555554444, 378282246310005]) {
		assert.throws(
			() => scanPayloadForSensitiveData({ note: value }),
			refusal("PAYLOAD_HYGIENE_VIOLATION"),
			String(value),
		);
		assert.throws(
			() => scanPayloadForSensitiveData({ list: [{ n: value }] }),
			refusal("PAYLOAD_HYGIENE_VIOLATION"),
		);
	}
	for (const value of [
		4111111111111112,
		755193776567357,
		42,
		0,
		-4111111111111111,
		1.5,
		Number.MAX_SAFE_INTEGER,
	]) {
		assert.doesNotThrow(() => scanPayloadForSensitiveData({ note: value }), String(value));
	}
});

test("[LW-payload.2] a compact JWE inside a payload is refused like a JWS", () => {
	const header = "eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwidHlwIjoiYXQrand0In0";
	const jwe = `${header}..AQIDBAUGBwgJCgsM.bdHiT7GuqmqaUn1NqL_wq2fuwY7nP1OIcJfggzEHJs2k.LxLVM5zPAQsVGmTpNyHD5A`;
	assert.throws(
		() => scanPayloadForSensitiveData({ upstream: jwe }),
		refusal("PAYLOAD_HYGIENE_VIOLATION"),
	);
	assert.throws(
		() =>
			scanPayloadForSensitiveData({
				upstream: jwe.replace("..", ".c2VjcmV0X3dyYXBwZWRfa2V5."),
			}),
		refusal("PAYLOAD_HYGIENE_VIOLATION"),
	);
	assert.doesNotThrow(
		() => scanPayloadForSensitiveData({ host: "a.b.c.d.e" }),
		"five dotted words are not a JWE",
	);
});
