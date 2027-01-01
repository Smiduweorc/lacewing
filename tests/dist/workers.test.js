// Runs dist/ inside workerd, the Cloudflare Workers runtime. Its fetch rejects
// options that Node and Bun accept, so only a run there shows that a remote
// JWKS works.

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { Miniflare, Response } from "miniflare";
import { exportKeyJWK, generateKeyPair, SignJWT } from "lacewing";

const ROOT = fileURLToPath(new URL("../..", import.meta.url));

const build = spawnSync(
	"bun",
	["build", "tests/dist/fixtures/worker.js", "--format=esm", "--target=browser"],
	{ cwd: ROOT, encoding: "utf8" },
);
assert.equal(build.status, 0, build.error?.message ?? build.stderr);

const { publicKey, privateKey } = await generateKeyPair("EdDSA");
const jwks = { keys: [await exportKeyJWK(publicKey)] };

function token(audience = "https://api.example.com") {
	return new SignJWT("at+jwt")
		.issuer("https://auth.example.com")
		.audience(audience)
		.subject("user-42")
		.expiresIn("5m")
		.sign(privateKey);
}

/** Starts the fixture Worker; `respond` answers every request it sends out. */
function startWorker(t, respond) {
	const requested = [];
	const miniflare = new Miniflare({
		telemetry: { enabled: false },
		workers: [
			{
				config: {
					name: "api",
					compatibilityDate: "2026-12-01",
					manifest: {
						mainModule: "worker.js",
						modulesRoot: ROOT,
						modules: { "worker.js": { type: "esm", contents: build.stdout } },
					},
					env: {},
					exports: {},
				},
				dev: {
					rootPath: ROOT,
					outboundService: {
						type: "fetcher",
						handler: (request) => {
							requested.push(request.url);
							return respond(request);
						},
					},
				},
			},
		],
	});
	t.after(() => miniflare.dispose());
	return {
		requested,
		verify: async (jwt) => {
			const response = await miniflare.dispatchFetch("https://api.example.com/", {
				method: "POST",
				body: jwt,
			});
			return { status: response.status, body: await response.json() };
		},
	};
}

test("a Worker fetches the JWKS once and verifies tokens with it", async (t) => {
	const worker = startWorker(t, () => Response.json(jwks));
	const accepted = { status: 200, body: { sub: "user-42" } };
	assert.deepEqual(await worker.verify(await token()), accepted);
	assert.deepEqual(await worker.verify(await token()), accepted);
	assert.deepEqual(await worker.verify(await token("https://other.example.com")), {
		status: 401,
		body: { code: "JWT_CLAIM_VALIDATION_FAILED" },
	});
	assert.deepEqual(worker.requested, ["https://auth.example.com/jwks"]);
});

test("a Worker does not follow a JWKS redirect, even to the right keys", async (t) => {
	const worker = startWorker(t, (request) =>
		request.url === "https://auth.example.com/jwks"
			? new Response(null, { status: 302, headers: { location: "https://other.example.com/jwks" } })
			: Response.json(jwks),
	);
	assert.deepEqual(await worker.verify(await token()), {
		status: 401,
		body: { code: "JWKS_FETCH_FAILED" },
	});
	assert.deepEqual(worker.requested, ["https://auth.example.com/jwks"]);
});
