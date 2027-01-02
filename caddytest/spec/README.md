# Caddy spec tests

End-to-end tests for the HTTP directives of the Caddyfile, written in
[Hurl](https://hurl.dev/). They run against a real Caddy process: each spec
loads its configs through the admin API, then sends requests and checks the
responses. Use the Go tests in [`caddytest/integration`](../integration/) for
everything that needs more than "HTTP in, HTTP out".

```
spec/
├── hurl_vars.properties    # variables for all specs, like {{indexed_root}}
├── setup.hurl              # has to run first, see below
└── http/<directive>/
    ├── spec.hurl
    └── assets/             # optional files for the spec
```

## Running

You need [Hurl](https://hurl.dev/docs/installation.html) 8.x. Run all commands
in the root of the repository, since the specs use relative paths.

If Hurl fails because `libxml2.so.2` is missing, like on Ubuntu 26.04, use its
Docker image instead. See the `spec-test` job in
[`ci.yml`](../../.github/workflows/ci.yml) for the command.

The specs use the default admin address, `localhost:2019`. If you already have
Caddy running there, stop it first, or the specs will replace its config.

```bash
go build -o cmd/caddy/caddy ./cmd/caddy
./cmd/caddy/caddy start

hurl --test --jobs 1 --delay 20 \
  --variables-file caddytest/spec/hurl_vars.properties \
  caddytest/spec/setup.hurl caddytest/spec/http/*/spec.hurl

./cmd/caddy/caddy stop
```

To run a single spec, replace the last path, but keep the rest:

- `setup.hurl` gets the certificates. Caddy does that in the background, so when
  a config needs a new certificate, TLS handshakes fail with an "internal error"
  alert for a moment after the load. `setup.hurl` loads a config with all the
  hostnames that the specs use, and retries until they work. From then on, Caddy
  finds the certificates in its storage and has them ready right after a load.
  If a spec needs a hostname other than `localhost` or `*.localhost`, add it to
  `setup.hurl`.
- `--jobs 1` is needed because all specs share one Caddy.
- `--delay 20` waits 20 ms before each request. Caddy stops the old config in
  the background, so a request right after a load can, in rare cases, still get
  an answer from the old config.

With these, the specs need no retries. Don't add `--retry`, since it can hide
wrong expectations.

## Writing a spec

- Start each test with a `POST http://localhost:2019/load` of a small
  Caddyfile, and **always expect `HTTP 200`** for it. Otherwise Caddy may reject
  the config, and the requests would test the previous one.
- Check something that only works with the directive. To be sure, remove the
  directive from the config and see the spec fail.
- If the effect isn't visible in the response, make it visible with a second
  site. For example, `log` and `push` serve a log file, and `abort` has a proxy
  in front of the site.
- Use port 9080 for HTTP, 9443 for HTTPS and 9081 for a second site, and set
  `insecure: true` for HTTPS requests, since Caddy's local CA isn't trusted.
- Hurl replaces `{{name}}` with a variable. Write `\{\{name}}` if the Caddyfile
  needs the braces, for example for `templates`.

## Coverage

Build Caddy with `-cover`, and set `GOCOVERDIR` to an existing directory when
you start it. Caddy writes the data when it stops:

```bash
go build -cover -o cmd/caddy/caddy ./cmd/caddy
mkdir -p /tmp/caddy-coverage
GOCOVERDIR=/tmp/caddy-coverage ./cmd/caddy/caddy start
# run the specs, then:
./cmd/caddy/caddy stop
go tool covdata textfmt -i=/tmp/caddy-coverage -o /tmp/caddy-coverage.txt
go tool cover -html=/tmp/caddy-coverage.txt
```
