# @warded/cli

CLI and standalone HTTP server for Warded. Validate OpenFGA 1.1 and modular 1.2 `.fga` files, transform between DSL and JSON, run `.fga.yaml` authorization test suites in CI, and start a local OpenFGA-compatible HTTP server.

## Install

```sh
pnpm add -D @warded/cli
```

## Usage

```sh
warded model validate model.fga
warded model validate base.fga billing.fga
warded model transform model.fga --to json
warded model test tests/auth.fga.yaml
warded serve --port 8080 --api-key dev-secret
warded serve --port 8080 --oidc-issuer https://auth.example.com --oidc-audience warded
```

## Programmatic exports

- `runCli(argv, io?)`
- `validateModelFiles(filePaths)`
- `transformModelFiles(filePaths, target)` (accepts an array of file paths and `"json" | "dsl"`)
- `loadAuthModelFromFiles(filePaths)`
- `runFgaTestFile(yamlPath)`
- `startWardedNodeServer(options?)` (bounds incoming request bodies to `maxBodyBytes`, default 1 MiB)

Full documentation: [github.com/lucasacoutinho/warded](https://github.com/lucasacoutinho/warded).

## License

MIT
