import assert from "node:assert/strict";
import { test } from "node:test";
import { defineProfile } from "../../../src/jwt/profile.js";
import { generateSecret } from "../../../src/key/generate.js";
import { validateClaims } from "../../../src/lib/claims.js";
import { JWTError } from "../../../src/util/errors.js";
import { nowSeconds, refusal, standardClaims } from "../../helpers.js";

const key = generateSecret("HS256");

function makeProfile(overrides: Record<string, unknown> = {}): ReturnType<typeof defineProfile> {
	return defineProfile({
		typ: "at+jwt",
		issuer: "https://auth.example.com",
		audience: "https://api.example.com",
		algorithms: ["HS256"],
		keys: key,
		maxTokenAge: "15m",
		...overrides,
	});
}

test("a well-formed payload passes", async () => {
	await assert.doesNotReject(validateClaims(standardClaims(), makeProfile()));
});

test("[8725-3.8.1] wrong issuer is rejected", async () => {
	await assert.rejects(
		validateClaims(standardClaims({ iss: "https://evil.example.com" }), makeProfile()),
		refusal("JWT_CLAIM_VALIDATION_FAILED"),
	);
});

test("[8725-3.8.1] missing issuer is rejected", async () => {
	const claims = standardClaims();
	delete claims.iss;
	await assert.rejects(validateClaims(claims, makeProfile()), refusal("MISSING_CLAIM"));
});

test("[8725-3.9.1] wrong or missing audience is rejected", async () => {
	await assert.rejects(
		validateClaims(standardClaims({ aud: "https://other.example.com" }), makeProfile()),
		refusal("JWT_CLAIM_VALIDATION_FAILED"),
	);
	const claims = standardClaims();
	delete claims.aud;
	await assert.rejects(validateClaims(claims, makeProfile()), refusal("MISSING_CLAIM"));
});

test("[8725-3.9.1] audience arrays match when they include the expected value", async () => {
	await assert.doesNotReject(
		validateClaims(
			standardClaims({ aud: ["https://cdn.example.com", "https://api.example.com"] }),
			makeProfile(),
		),
	);
	await assert.rejects(
		validateClaims(standardClaims({ aud: ["https://cdn.example.com"] }), makeProfile()),
		refusal("JWT_CLAIM_VALIDATION_FAILED"),
	);
	// Non-string entries never match.
	await assert.rejects(
		validateClaims(standardClaims({ aud: [42] }), makeProfile()),
		refusal("JWT_CLAIM_VALIDATION_FAILED"),
	);
});

test("expired tokens are rejected; skew is bounded", async () => {
	const now = nowSeconds();
	await assert.rejects(
		validateClaims(standardClaims({ iat: now - 60, exp: now - 30 }), makeProfile()),
		refusal("JWT_EXPIRED"),
	);
	// Inside the 5s default skew: still accepted.
	await assert.doesNotReject(
		validateClaims(standardClaims({ iat: now - 60, exp: now - 3 }), makeProfile()),
	);
});

test("missing or non-numeric exp is rejected", async () => {
	const claims = standardClaims();
	delete claims.exp;
	await assert.rejects(validateClaims(claims, makeProfile()), refusal("MISSING_CLAIM"));
	await assert.rejects(
		validateClaims(standardClaims({ exp: "soon" }), makeProfile()),
		refusal("JWT_CLAIM_VALIDATION_FAILED"),
	);
});

test("iat in the future is rejected", async () => {
	await assert.rejects(
		validateClaims(standardClaims({ iat: nowSeconds() + 3600 }), makeProfile()),
		refusal("JWT_CLAIM_VALIDATION_FAILED"),
	);
});

test("[LW-life.2] maxTokenAge is enforced independently of exp", async () => {
	const now = nowSeconds();
	// Token is 2h old but exp is still 10 years away.
	await assert.rejects(
		validateClaims(
			standardClaims({ iat: now - 7200, exp: now + 315_360_000 }),
			makeProfile({ maxTokenAge: "15m" }),
		),
		refusal("JWT_EXPIRED"),
	);
});

test("future nbf is rejected", async () => {
	await assert.rejects(
		validateClaims(standardClaims({ nbf: nowSeconds() + 3600 }), makeProfile()),
		refusal("JWT_CLAIM_VALIDATION_FAILED"),
	);
	await assert.doesNotReject(
		validateClaims(standardClaims({ nbf: nowSeconds() - 10 }), makeProfile()),
	);
});

test("[8725-3.8.2] pinned subject must match", async () => {
	const profile = makeProfile({ subject: "user-42" });
	await assert.doesNotReject(validateClaims(standardClaims(), profile));
	await assert.rejects(
		validateClaims(standardClaims({ sub: "user-43" }), profile),
		refusal("JWT_CLAIM_VALIDATION_FAILED"),
	);
	const claims = standardClaims();
	delete claims.sub;
	await assert.rejects(validateClaims(claims, profile), refusal("MISSING_CLAIM"));
});

test("custom claim validators run and their failures are typed", async () => {
	const profile = makeProfile({
		unsafeClaimValidators: {
			scope: (value: unknown) => {
				if (value !== "read") throw new Error("bad scope");
			},
		},
	});
	await assert.doesNotReject(validateClaims(standardClaims({ scope: "read" }), profile));
	await assert.rejects(
		validateClaims(standardClaims({ scope: "admin" }), profile),
		(error: unknown) =>
			error instanceof JWTError &&
			error.code === "JWT_CLAIM_VALIDATION_FAILED" &&
			error.claim === "scope",
	);
});

test("claim validation errors never echo untrusted values", async () => {
	const marker = "EVIL_VALUE_marker";
	try {
		await validateClaims(standardClaims({ iss: marker }), makeProfile());
		assert.fail("should have thrown");
	} catch (error) {
		assert.ok(error instanceof JWTError && error.code === "JWT_CLAIM_VALIDATION_FAILED");
		assert.ok(!error.message.includes(marker));
	}
});

test("oversized string claims are rejected", async () => {
	await assert.rejects(
		validateClaims(standardClaims({ jti: "x".repeat(5000) }), makeProfile()),
		refusal("JWT_CLAIM_VALIDATION_FAILED"),
	);
});

// --- declared lifetime vs current age (issue #14) ------------------------

test("[LW-life.2] maxTokenAge bounds usable age, not the declared lifetime", async () => {
	const now = 1_767_225_600;
	let clockMs = now * 1000;
	const profile = defineProfile({
		typ: "at+jwt",
		issuer: "https://auth.example.com",
		audience: "https://api.example.com",
		algorithms: ["HS256"],
		keys: generateSecret("HS256"),
		maxTokenAge: "10m",
		now: () => clockMs,
	});
	// A token minted now but declaring a decade: accepted while young...
	const decade = {
		iss: "https://auth.example.com",
		aud: "https://api.example.com",
		iat: now,
		exp: now + 10 * 365 * 86400,
	};
	await assert.doesNotReject(validateClaims(decade, profile));
	// ...and refused once it is older than the age window (plus default skew).
	clockMs = (now + 700) * 1000;
	await assert.rejects(validateClaims(decade, profile), refusal("JWT_EXPIRED"));
});

test("[LW-life.2] maxTokenLifetime refuses an implausible declared span outright", async () => {
	const now = 1_767_225_600;
	const base = {
		typ: "at+jwt",
		issuer: "https://auth.example.com",
		audience: "https://api.example.com",
		algorithms: ["HS256"],
		keys: generateSecret("HS256"),
		maxTokenAge: "10m",
		now: () => now * 1000,
	} as const;
	const profile = defineProfile({ ...base, maxTokenLifetime: "1h" });
	const payload = (lifetime: number): Record<string, unknown> => ({
		iss: "https://auth.example.com",
		aud: "https://api.example.com",
		iat: now,
		exp: now + lifetime,
	});
	// Within the declared cap: fine.
	await assert.doesNotReject(validateClaims(payload(1800), profile));
	// A decade-long span is a misissuance signal, refused on sight.
	await assert.rejects(
		validateClaims(payload(10 * 365 * 86400), profile),
		refusal("JWT_CLAIM_VALIDATION_FAILED"),
	);
	// Opt-in: without it, the same token is only bounded by maxTokenAge.
	await assert.doesNotReject(validateClaims(payload(10 * 365 * 86400), defineProfile(base)));
	assert.throws(() => defineProfile({ ...base, maxTokenLifetime: 0 }), TypeError);
});
