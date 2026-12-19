/**
 * `lacewing/extension` is a semver commitment, so its surface is pinned
 * here: adding a name to it is a decision, not a side effect of an export
 * line.
 */

import assert from "node:assert/strict";
import { test } from "node:test";
import * as extension from "../../src/extension.js";
import { defineProfile } from "../../src/jwt/profile.js";
import { generateSecret } from "../../src/key/generate.js";
import { LEGACY_RS256 } from "../../src/legacy/rsa.js";
import { JWTError } from "../../src/util/errors.js";
import { refusal } from "../helpers.js";

const {
	getAlgorithmProperties,
	isVerificationProfile,
	parseDuration,
	parseJsonObject,
	readHeaderValue,
} = extension;

test("[LW-ext.1] the extension exports exactly the five read-only helpers", () => {
	assert.deepEqual(Object.keys(extension).sort(), [
		"getAlgorithmProperties",
		"isVerificationProfile",
		"parseDuration",
		"parseJsonObject",
		"readHeaderValue",
	]);
});

test("[LW-ext.1] isVerificationProfile is true only for a profile defineProfile built", () => {
	const profile = defineProfile({
		typ: "at+jwt",
		issuer: "https://a.example.com",
		audience: "https://b.example.com",
		algorithms: ["HS256"],
		keys: generateSecret("HS256"),
		maxTokenAge: "5m",
	});
	assert.equal(isVerificationProfile(profile), true);
	for (const value of [{ ...profile }, Object.create(profile), null, undefined, "profile", {}]) {
		assert.equal(isVerificationProfile(value), false, String(value));
	}
});

test("[LW-ext.1] nothing that widens the algorithm set or header policy is reachable", () => {
	for (const name of [
		"registerLegacyAlgorithm",
		"enableLegacyRS256",
		"validateHeader",
		"toValidAlg",
		"resolveAlgorithm",
		"SetAlg",
	]) {
		assert.equal(name in extension, false, name);
	}
});

test("[LW-ext.1] getAlgorithmProperties answers RS256 only for a caller that passes LEGACY_RS256", () => {
	assert.equal(getAlgorithmProperties("RS256", [LEGACY_RS256]), LEGACY_RS256);
	assert.throws(() => getAlgorithmProperties("RS256"), refusal("ALGORITHM_NOT_ALLOWED"));
	assert.throws(() => getAlgorithmProperties("RS256", []), refusal("ALGORITHM_NOT_ALLOWED"));
	// The legacy list adds to the defaults; it does not replace them.
	assert.equal(getAlgorithmProperties("ES256", [LEGACY_RS256]).crv, "P-256");
});

test("[LW-ext.1] getAlgorithmProperties refuses a forged legacy descriptor", () => {
	const forged = Object.freeze({ name: "RS256", kty: "RSA", minKeyBits: 1024 } as const);
	assert.throws(
		() => getAlgorithmProperties("RS256", [forged]),
		refusal("ALGORITHM_NOT_ALLOWED"),
	);
	assert.throws(
		() => getAlgorithmProperties("ES256", [forged]),
		refusal("ALGORITHM_NOT_ALLOWED"),
	);
});

test("[LW-ext.1] a lookup is frozen and cannot weaken later imports", () => {
	const info = getAlgorithmProperties("PS256");
	assert.deepEqual({ ...info }, { name: "PS256", kty: "RSA", minKeyBits: 2048 });
	assert.throws(() => {
		(info as { minKeyBits: number }).minKeyBits = 512;
	}, TypeError);
	assert.equal(getAlgorithmProperties("PS256").minKeyBits, 2048);
});

test("a lookup of an absent algorithm is refused as ALGORITHM_NOT_ALLOWED without echoing it", () => {
	for (const alg of ["none", "RS256", "HS1", "", "ed25519", "EVIL<script>"]) {
		try {
			getAlgorithmProperties(alg);
			assert.fail(`${alg} should have been refused`);
		} catch (error) {
			assert.ok(error instanceof JWTError && error.code === "ALGORITHM_NOT_ALLOWED", alg);
			assert.equal(error.code, "ALGORITHM_NOT_ALLOWED");
			if (alg.length > 0) assert.ok(!error.message.includes(alg), alg);
		}
	}
});

test("parseDuration reads seconds and each unit suffix", () => {
	const cases: Array<[number | string, number]> = [
		[0, 0],
		[1, 1],
		[900, 900],
		["0s", 0],
		["30s", 30],
		["15m", 900],
		["1h", 3600],
		["7d", 604800],
		[" 5m ", 300],
		["999999999s", 999999999],
	];
	for (const [input, expected] of cases) {
		assert.equal(parseDuration(input), expected, String(input));
	}
});

test("parseDuration refuses anything that is not a whole, non-negative duration", () => {
	for (const input of [-1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, -0.1]) {
		assert.throws(() => parseDuration(input), TypeError, String(input));
	}
	for (const input of ["", "5", "1w", "-1s", "1.5m", "5M", "5 m", "1000000000s", "m", "1h30m"]) {
		assert.throws(() => parseDuration(input), TypeError, input);
	}
});

test("parseDuration refuses a value of the wrong type with a TypeError that names the fix", () => {
	for (const input of [undefined, null, {}, [], true, 10n]) {
		assert.throws(
			() => parseDuration(input as unknown as string),
			(error: unknown) =>
				error instanceof TypeError && error.message.includes("number of seconds"),
			String(input),
		);
	}
});

test("readHeaderValue reads from Headers, a Request, or a raw string", () => {
	const headers = new Headers({ dpop: "proof", authorization: "DPoP token" });
	assert.equal(readHeaderValue(headers, "dpop", "reader"), "proof");
	assert.equal(readHeaderValue(headers, "DPoP", "reader"), "proof");
	const request = new Request("https://api.example.com/", { headers });
	assert.equal(readHeaderValue(request, "authorization", "reader"), "DPoP token");
	assert.equal(readHeaderValue("raw value", "anything", "reader"), "raw value");
});

test("readHeaderValue reports an absent header or an explicit nothing as undefined", () => {
	assert.equal(readHeaderValue(new Headers(), "dpop", "reader"), undefined);
	assert.equal(readHeaderValue(null, "dpop", "reader"), undefined);
	assert.equal(readHeaderValue(undefined, "dpop", "reader"), undefined);
});

test("readHeaderValue shows duplicate headers joined, so a caller can refuse them", () => {
	const headers = new Headers();
	headers.append("dpop", "a.b.c");
	headers.append("dpop", "d.e.f");
	assert.equal(readHeaderValue(headers, "dpop", "reader"), "a.b.c, d.e.f");
});

test("readHeaderValue throws a TypeError naming the calling helper for a Node-style request", () => {
	const nodeStyle = { headers: { dpop: "proof" } };
	assert.throws(
		() => readHeaderValue(nodeStyle as unknown as Headers, "dpop", "verifyThing"),
		(error: unknown) => error instanceof TypeError && error.message.startsWith("verifyThing()"),
	);
});

test("parseJsonObject returns a plain object parsed from JSON text", () => {
	assert.deepEqual(
		parseJsonObject('{"htm":"GET","cnf":{"jkt":"x"},"list":[1,{"a":2}]}', "payload"),
		{
			htm: "GET",
			cnf: { jkt: "x" },
			list: [1, { a: 2 }],
		},
	);
});

test("parseJsonObject refuses a member name that appears twice, at any depth and in any spelling", () => {
	const cases = [
		'{"alg":"ES256","alg":"none"}',
		'{"jwk":{"kty":"EC","kty":"RSA"}}',
		'{"a":[{"b":1,"b":2}]}',
		'{"htu":"x","\\u0068tu":"y"}',
	];
	for (const text of cases) {
		assert.throws(
			() => parseJsonObject(text, "header"),
			(error: unknown) =>
				error instanceof JWTError &&
				error.code === "JWT_INVALID" &&
				/duplicate JSON key/.test(error.message),
			text,
		);
	}
});

test("parseJsonObject allows the same name in sibling objects and as a value", () => {
	assert.deepEqual(parseJsonObject('{"a":{"k":1},"b":{"k":2},"c":"k"}', "payload"), {
		a: { k: 1 },
		b: { k: 2 },
		c: "k",
	});
});

test("parseJsonObject refuses JSON that is not an object, and text that is not JSON", () => {
	for (const text of ["[]", "[{}]", "null", "1", '"str"', "true"]) {
		assert.throws(() => parseJsonObject(text, "header"), refusal("JWT_INVALID"), text);
	}
	for (const text of ["", "{", "{'a':1}", '{"a":1,}', "\uFEFF{}"]) {
		assert.throws(() => parseJsonObject(text, "header"), refusal("JWT_INVALID"), text);
	}
});
