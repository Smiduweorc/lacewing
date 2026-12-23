# Contributing

Install with `bun install`. Bun is the package manager and `bun.lock` is the
lockfile. Tests run under both Bun and Node, so check both before opening a
pull request.

TypeDoc doesn't work with TypeScript 7 yet, so there are two TypeScripts in
`package.json`: `typescript7` is the one that builds the project, and
`typescript` is really TypeScript 6, for TypeDoc. When TypeDoc catches up,
delete the old one.
