import { defineProfile, JWTError, jwtVerify } from "lacewing";

const profile = defineProfile({
	typ: "at+jwt",
	issuer: "https://auth.example.com",
	audience: "https://api.example.com",
	algorithms: ["EdDSA"],
	keys: {
		jwksUri: "https://auth.example.com/jwks",
		cacheTtlSeconds: 300,
		cooldownSeconds: 30,
		timeoutMs: 5000,
	},
	maxTokenAge: "10m",
});

export default {
	async fetch(request) {
		try {
			const { payload } = await jwtVerify(await request.text(), profile);
			return Response.json({ sub: payload.sub });
		} catch (error) {
			if (!(error instanceof JWTError)) throw error;
			return Response.json({ code: error.code }, { status: 401 });
		}
	},
};
