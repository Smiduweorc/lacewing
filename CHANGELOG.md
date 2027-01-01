# Changelog

All notable changes to this project will be documented in this file.

## [4.0.2] - 2027-01-01

### Bug Fixes

- List every breaking change

### Documentation

- Correct the minimum Node version in the boundaries guide
- Updated migration

### Features

- Check the branch, lint and tests before a release

### Miscellaneous Tasks

- Check the files shared with npmPackageTemplate
- Sync release.sh with npmPackageTemplate

### Security

- Fetch a remote JWKS on Cloudflare Workers (#113)

## [4.0.1] - 2026-12-23

### Documentation

- Move the TypeScript 7 tooling note to CONTRIBUTING.md
- Include CONTRIBUTING.md in the TypeDoc site

### Miscellaneous Tasks

- Point dependabot at bun.lock
- Updated README

## [4.0.0] - 2026-12-19

### Miscellaneous Tasks

- Pin github actions to commit shas
- [**breaking**] Move to Bun 1.5, Biome, TypeScript 7.1 and Node 26 LTS
- Force LF line endings so Biome passes on Windows

### Styling

- Restore tab indentation in package.json

### Testing

- Tolerate hook output before npm pack JSON on Windows

## [3.0.2] - 2026-11-22

### Bug Fixes

- Test that checked docs
- Force 2fa for staged publishing
- Drop registry-url so npm uses trusted publishing

### Miscellaneous Tasks

- Updated deps
- Add new publish action

### Testing

- Scale property runs for a nightly fuzz workflow

## [3.0.1] - 2026-11-08

### Documentation

- Revamped docs and corrected notice.md

## [3.0.0] - 2026-11-04

### Bug Fixes

- [**breaking**] Match hygiene names by word, waive by path, cap lifetimes at 30 days
- Refuse binary hmac secrets that repeat a short pattern
- [**breaking**] Make keys, profiles and key sources unforgeable; add onEvent and a clock
- Throw when a now option returns NaN or a non-number
- [**breaking**] Refuse at sign time any token jwtVerify would refuse
- Catch card numbers written as numbers, and embedded JWEs
- Check the rsa modulus and the encryption key family at import
- Refuse a dir key that fits none of the profile's encryptions
- Refuse x5t#S256 like x5t
- Apply the __host- rules in any case and refuse control characters

### Documentation

- Make every README claim true for 3.0 and add a 2.x migration guide
- Document onEvent, the now clock and unforgeable provenance
- List the second audit's fixes in MIGRATING and the README
- Cut the marketing and point dpop at antlion

### Features

- [**breaking**] Spell every profile weakening unsafe and fix the jwks stale window
- [**breaking**] Refresh profiles require revocation and match the signer cap
- Revoke by subject and by session in the memory store
- Export isVerificationProfile

### Refactor

- Delete the unused algorithm list and predicate helpers
- [**breaking**] Drop isAnyRevoked, which Lacewing never called

### Security

- Move the readme's reference into guides and include every doc in typedoc

### Testing

- Add pyca ES256, PS256 and ECDH-ES golden vectors

## [2.0.1] - 2026-11-01

### Bug Fixes

- Clean dist before rebuild to drop stale items

## [2.0.0] - 2026-10-16

### Bug Fixes

- Reject __proto__, constructor and prototype member names in token json
- Run npm pack through npm's js entry so the tarball test works on windows

### Documentation

- Note that x5t headers are refused and what that means for entra id v1.0 tokens

### Miscellaneous Tasks

- Point repository at the smiduweorc org

### Refactor

- Decode and encode with Uint8Array instead of node:buffer
- [**breaking**] Replace the sixteen error subclasses with one JWTError carrying a code
- [**breaking**] Replace the global algorithm registry with descriptors passed per call

### Security

- Declare sideEffects false, ship an explicit files list and typecheck the tests

### Testing

- Seed the random-key sweep so an intended word match cannot flake it

## [1.2.2] - 2026-10-15

### Bug Fixes

- Excluded guide markdwon file from npmignore

### Security

- List published security advisories and point the readme at them

## [1.2.1] - 2026-10-10

### Bug Fixes

- Bind keys without alg and custom key sources to one algorithm
- Accept only encoded random keys as printable hmac secrets

### Documentation

- State what lacewing cannot enforce and where the crypto comes from

### Miscellaneous Tasks

- Bumped version

### Security

- Skip dependabot deps-dev commits and match security in any case

## [1.2.0] - 2026-09-26

### Features

- Export parseJsonObject, the strict JSON reading tokens get

## [1.1.0] - 2026-09-26

### Bug Fixes

- Corrected docs ignore

### Features

- Add Ed25519 under its RFC 9864 name and freeze registry entries
- Add the read-only lacewing/extension subpath

### Miscellaneous Tasks

- Added long overdue document
- Adjusted dist dir with more strictness

### Testing

- Check the built package through its exports map

## [1.0.2] - 2026-08-01

### Bug Fixes

- Distinguish an unsupported header source from an absent header

### Documentation

- Added quick start guide

### Miscellaneous Tasks

- Added quick start to typedoc

### Security

- Create SECURITY.md for security policy

## [1.0.1] - 2026-07-29

### Bug Fixes

- Corrected test types
- Corrected segment decoding behaviour and also added test for regression testing
- Bound stale key serving, cap response bytes and refuse symmetric keys
- Stop rejecting valid numeric ids, dotted audiences and token metadata
- [**breaking**] Refuse a shadowed token cookie instead of guessing which duplicate wins
- Chunk the password-likeness scan so large key material cannot overflow

### Documentation

- Updated README to also include explanation of how to use custom JWKS
- Document the JWKS outage window, maxTokenLifetime and cookie shadowing

### Features

- Add optional maxTokenLifetime to cap a token's declared exp

### Miscellaneous Tasks

- Bumped various deps

## [1.0.0] - 2026-07-12

### Miscellaneous Tasks

- Corrected url post migration from old repo

<!-- generated by git-cliff -->
