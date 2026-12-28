# Thyreos

[![CI](https://github.com/naveenchander30/thyreos/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/naveenchander30/thyreos/actions/workflows/ci.yml)

A web application firewall engine for [Traefik](https://traefik.io), written in Go. It runs the
[OWASP Core Rule Set](https://coreruleset.org) unmodified, passes all 5,193 of its regression tests,
and inspects an ordinary request in well under a millisecond of CPU time.

It also does four things a rule engine usually does not: it understands GraphQL and OpenAPI, it
limits the work one request can cause, it explains every block, and it can learn what normal
traffic looks like and suggest rules.

> **Status: new.** The test results below are real, but nobody has run this in production and
> nobody independent has reviewed its security. Start in `mode: detect`.

## Results

Measured with Core Rule Set v4.30.0 and Traefik v3.8.3.

| Accuracy | |
|---|---|
| Core Rule Set regression tests, as Go middleware | **5,193 of 5,193** |
| The same tests through a real Traefik with the plugin | 5,182 of 5,193 |
| Everyday attacks blocked, paranoia level 1 | 12 of 14 |
| Ordinary requests blocked by mistake | 0 of 11 |

In the first row, 21 tests expect what a Go server does rather than what Apache does. The 11 failures
in the second row are requests that Traefik itself changes or answers.

| Request | CPU time to inspect it |
|---|---|
| GET, three headers | 0.16 ms |
| GET, browser headers and query string | 0.48 ms |
| POST, 2 KB JSON | 1.0 ms |
| POST, 64 KB JSON | 13 ms |
| POST, 18 KB JSON with 900 fields | 26 ms |

These times come from a busy laptop and cover inspection only. Through Traefik, with requests and
responses inspected, a request took about 7 ms longer than without the plugin.

**Under attack.** A second set of 179 attacks, from many spellings of SQL injection to attempts to
tunnel past the plugin, has 8 that arrive; `./run.sh attack` in `bench/` names each and why. Of 72
ordinary requests 6 are refused: the rules take texts like "50% off -- today only" for SQL. While 64
clients sent the most expensive requests we could construct, ordinary ones took 10 to 43 ms instead of
8, and none failed.

On the same requests, Thyreos used 3 to 8 times less CPU time than the fastest setup of Coraza, the
established Go engine. [bench/](bench/README.md) has that comparison, the method, the raw results and
the caveats, and `bench/run.sh` repeats every measurement.

## Try it

```sh
cd deploy && docker compose up --build
curl 'http://127.0.0.1:8080/?q=hello'                      # 200
curl -g 'http://127.0.0.1:8080/?q=<script>alert(1)</script>'  # 403
docker compose logs thyreos                                  # why
```

Or ask about one request without running a server:

```console
$ go run ./cmd/thyreos explain request.txt
Decision: BLOCK with status 403
Score:    5, blocks from 5
Work:     20646 units, limit 50000000

SCORE  RULE    LEVEL  SEVERITY  FIELD    MESSAGE
+5     942100  1      critical  ARGS:id  SQL Injection Attack Detected via libinjection
```

[deploy/README.md](deploy/README.md) covers installation, the plugin's options and the settings that
matter for security. [deploy/thyreos/thyreos.yml](deploy/thyreos/thyreos.yml) lists every setting.

## How it works

```
client ──> Traefik ── plugin ──> thyreos ── parse ── rules ── score ── verdict
              │                    ├── GraphQL, OpenAPI
              v                    └── endpoint profiles
           your app  ── response ──> thyreos
```

Traefik interprets its plugins, and scanning text in an interpreter is far too slow. So the plugin
only passes messages on, and the engine runs as a normal Go process next to Traefik. Traefik's
ForwardAuth works too, without response inspection.

The Core Rule Set has about 700 rules, and most of them look at the same fields. The speed comes from
not repeating work:

1. **Transform once.** Rules that decode a field in the same way share the result.
2. **Scan once.** Most patterns can only match text that contains certain words. One pass over
   each value finds the words of all rules together, and rules without a hit are skipped.
3. **RE2** runs what is left, in time proportional to the input.

A skipped rule that should have matched would be a hole, so tests compare verdicts with the shortcut
on and off, and with an independent engine.

## Beyond the rule set

**API awareness.** GraphQL syntax looks like SQL to many rules. On GraphQL paths Thyreos parses the
query and gives the rules only the values a client chose, so an ordinary query passes and an
injection inside an argument is still caught. It reports queries that are too deep or too wide. With
an OpenAPI document it also reports requests the document does not allow. Both can report only, or
count towards blocking.

**A limit per request.** Every inspection step costs units, counted the same way each time. A request
that goes over the limit (roughly 0.2 to 0.6 s of CPU by default) is refused, so a crafted request
cannot occupy a core for long.

**Small requests first.** When all processors are busy, the smallest waiting message is inspected next,
so somebody who sends expensive requests waits behind everybody else.

**Explained blocks.** The log says which field matched, what it looked like after decoding, which
rules fired and how many points each one added. The client only sees a request id.

**Learning mode.** Thyreos can record the shape of normal parameters per endpoint (types, lengths, kinds
of characters; almost no values are stored) and suggest rules with the evidence for them. It never applies one:
a person copies it into a rule file.

## What it does not do

- It runs the SecLang that the Core Rule Set uses, not all of ModSecurity's. Unsupported
  directives, variables and actions are errors at startup, never ignored.
- Two of the 14 everyday attacks pass: SQL injection in a custom header, which no
  rule reads at paranoia level 1, and a path traversal that Traefik resolves before any WAF sees it.
- It does not limit request rates, detect bots or manage certificates. Traefik does the first and last.
- WebSocket messages, server-sent events and two-way gRPC streams are not inspected. The plugin does not
  let a client switch to any other protocol.

## Code

| | |
|---|---|
| `seclang` | parses rule files |
| `engine` | compiles and evaluates rules |
| `internal/transform`, `internal/operator` | decoding functions; pattern, phrase and injection matching |
| `internal/fields` | splits HTTP messages: forms, multipart, JSON, XML, cookies |
| `internal/apiaware`, `internal/learn` | GraphQL and OpenAPI; endpoint profiles |
| `internal/server`, `cmd/thyreos`, `plugin` | the service, the command and the Traefik plugin |
| `bench` | regression tests, benchmarks and comparisons |

```sh
go test ./...                                                  # unit tests
TRAEFIK_BIN=/path/to/traefik go test -tags e2e ./deploy/e2e    # plugin inside a real Traefik
```

[docs/plan.md](docs/plan.md) has the design and the service protocol.

The first version, called yxorp, was a reverse proxy with a small WAF of its own. It is kept under the tag
`v1`.

## Credits

The rules are the work of the [OWASP Core Rule Set](https://coreruleset.org) project.
[Coraza](https://github.com/corazawaf/coraza) was the reference for how they are meant to behave, and
parts of its configuration are adapted here; [NOTICE](NOTICE) has the details. SQL and XSS detection uses
[libinjection-go](https://github.com/corazawaf/libinjection-go), regular expressions use
[go-re2](https://github.com/wasilibs/go-re2). The table for `%uXXXX` characters comes from ModSecurity.

## License

[Apache License 2.0](LICENSE). Copyright 2026 The Thyreos Authors.
