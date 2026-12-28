# Thyreos

A web application firewall engine for [Traefik](https://traefik.io), written in Go. It runs the
[OWASP Core Rule Set](https://coreruleset.org) unmodified, gives the same verdicts as
[Coraza](https://github.com/corazawaf/coraza), and uses a fraction of the CPU time.

It also does four things a rule engine usually does not: it understands GraphQL and OpenAPI, it
limits the work one request can cause, it explains every block, and it can learn what normal
traffic looks like and suggest rules.

> **Status: new.** The test results below are real, but nobody has run this in production and
> nobody independent has reviewed its security. Start in `mode: detect`.

## Results

Coraza v3.9.0, Core Rule Set v4.30.0, Traefik v3.8.3. Method, raw results and caveats are in
[bench/](bench/README.md), and `bench/run.sh` repeats every measurement.

**Same verdicts**

| | Thyreos | Coraza |
|---|---|---|
| Core Rule Set regression tests, as Go middleware | 5,193 of 5,193 | 5,193 of 5,193 |
| The same tests through a real Traefik | 5,182 (own plugin) | 5,095 (ForwardAuth) |
| Everyday attacks blocked, paranoia level 1 | 12 of 14 | 12 of 14 |
| Ordinary requests blocked by mistake | 0 of 11 | 1 of 11, a GraphQL query |

In the first row, 21 tests expect what a Go server does rather than what Apache does;
both engines use nearly the same list of those. The 87 extra tests in the second row are not
better detection: Coraza was measured behind ForwardAuth, which never shows a WAF the response.
The regression suite checks one rule per request, so a second tool compares *all* rules that fire
in both engines on attack requests that were mutated and moved around: no difference that Coraza
does not also have with itself.

**Less CPU time per request**

| Request | Coraza | Coraza, fastest setup | Thyreos |
|---|---|---|---|
| GET, three headers | 1.3 ms | 1.2 ms | **0.16 ms** |
| GET, browser headers and query string | 3.6 ms | 2.1 ms | **0.48 ms** |
| POST, 2 KB JSON | 30 ms | 3.9 ms | **1.0 ms** |
| POST, 64 KB JSON | 1,487 ms | 63 ms | **13 ms** |
| POST, 18 KB JSON with 900 fields | 618 ms | 146 ms | **26 ms** |

That is 3 to 8 times less than Coraza with its RE2 add-on and literal prefilter, on a busy laptop:
trust the proportions, not the milliseconds. It is inspection only. The network hop between Traefik
and Thyreos comes on top and has not been measured.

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
on and off, and with Coraza.

## Beyond the rule set

**API awareness.** GraphQL syntax looks like SQL to many rules. On GraphQL paths Thyreos parses the
query and gives the rules only the values a client chose, so an ordinary query passes and an
injection inside an argument is still caught. It reports queries that are too deep or too wide. With
an OpenAPI document it also reports requests the document does not allow. Both can report only, or
count towards blocking.

**A limit per request.** Every inspection step costs units, counted the same way each time. A request
that goes over the limit (roughly 0.2 to 0.6 s of CPU by default) is refused, so a crafted request
cannot occupy a core for long.

**Explained blocks.** The log says which field matched, what it looked like after decoding, which
rules fired and how many points each one added. The client only sees a request id.

**Learning mode.** Thyreos can record the shape of normal parameters per endpoint (types, lengths, kinds
of characters; almost no values are stored) and suggest rules with the evidence for them. It never applies one:
a person copies it into a rule file.

## What it does not do

- It runs the SecLang that the Core Rule Set uses, not all of ModSecurity's. Unsupported
  directives, variables and actions are errors at startup, never ignored.
- Two of the 14 everyday attacks pass, with Coraza too: SQL injection in a custom header, which no
  rule reads at paranoia level 1, and a path traversal that Traefik resolves before any WAF sees it.
- It does not limit request rates, detect bots or manage certificates. Traefik does the first and last.
- WebSocket messages, server-sent events and two-way gRPC streams are not inspected.

## Code

| | |
|---|---|
| `seclang` | parses rule files |
| `engine` | compiles and evaluates rules |
| `internal/transform`, `internal/operator` | decoding functions; pattern, phrase and injection matching |
| `internal/fields` | splits HTTP messages: forms, multipart, JSON, XML, cookies |
| `internal/apiaware`, `internal/learn` | GraphQL and OpenAPI; endpoint profiles |
| `internal/server`, `cmd/thyreos`, `plugin` | the service, the command and the Traefik plugin |
| `bench` | the comparison with Coraza |

```sh
go test ./...                                                  # unit tests
TRAEFIK_BIN=/path/to/traefik go test -tags e2e ./deploy/e2e    # plugin inside a real Traefik
```

[docs/plan.md](docs/plan.md) has the design and the service protocol.

The first version, called yxorp, was a reverse proxy with a small WAF of its own. It is kept under the tag
`v1`.

## Credits

The rules are the work of the [OWASP Core Rule Set](https://coreruleset.org) project (Apache 2.0).
Coraza was the reference for how they are meant to behave, and parts of its configuration are used in
the bench and as a model for the base rules (Apache 2.0). SQL and XSS detection uses
[libinjection-go](https://github.com/corazawaf/libinjection-go), regular expressions use
[go-re2](https://github.com/wasilibs/go-re2). The table for `%uXXXX` characters comes from ModSecurity.

## License

[Apache License 2.0](LICENSE), the same as Coraza and the Core Rule Set. Copyright 2026 The Thyreos Authors.
