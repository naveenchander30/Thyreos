# bench: what the engine is measured against

Coraza is the engine to beat, so everything here runs on both engines with the same rules, the
same requests and the same code around them.

| Question | Measurement | Command |
|---|---|---|
| Does it implement the Core Rule Set correctly? | The rule set's own 5,193 regression tests | `./run.sh regress-inline`, `./run.sh regress-traefik` |
| Do *all* rules agree with Coraza, not only the tested one? | Mutated attack requests, all rules compared at paranoia level 4 | `./run.sh diff` |
| What does it do with everyday requests? | 14 attacks and 11 ordinary requests, through Traefik | `./run.sh probes` |
| What does it cost? | CPU time per request, memory | `./run.sh cpu` |
| What gets past it? | 179 attacks and 72 ordinary requests, byte for byte, through Traefik | `ENGINE=thyreos-plugin ./run.sh attack` |
| Does it stay up? | Crafted expensive requests, and ordinary ones at the same time | `ENGINE=thyreos-plugin ./run.sh load` |

`ENGINE` chooses what the regression tests and probes run on: `coraza` (the default), `thyreos`, or
`thyreos-plugin`, which is Thyreos's own service behind its own Traefik plugin.

Versions measured: Coraza v3.9.0, Core Rule Set v4.30.0, Traefik v3.8.3.

## Running it

You need Go 1.26.12 or newer, a Traefik v3 binary, `curl` and `python3`. Traefik is a single
binary from its [releases page](https://github.com/traefik/traefik/releases); put it on
`PATH` or point `TRAEFIK_BIN` at it.

```sh
cd bench
TRAEFIK_BIN=/path/to/traefik ./run.sh all                        # Coraza, about ten minutes
TRAEFIK_BIN=/path/to/traefik ENGINE=thyreos ./run.sh regress-inline
TRAEFIK_BIN=/path/to/traefik ENGINE=thyreos-plugin ./run.sh regress-traefik
```

Coraza writes uploaded files to `TMPDIR`. If that is full it rejects them, and the comparison
shows differences that are none.

Everything listens on 127.0.0.1 (ports 18090, 18091, 18092, 19001, 19500). Result files go
to `results/`, logs and binaries to `.run/`.

While working on one rule family, run only its tests and keep the stored results untouched:

```sh
REGRESS_INCLUDE='^942' RESULTS=.run/try ./run.sh regress-traefik     # SQL injection, seconds
```

## How it is put together

```
client ──> Traefik :18090 ──ForwardAuth──> decide :19500   (the WAF engine: allow or 403)
              │
              └──────────────────────────> upstream :19001 (albedo, a reflector backend)
```

| Path | What it is |
|---|---|
| `engine/engine.go` | The interface every engine is measured through: `Inspect(*Request) Verdict` |
| `engine/corazaengine/`, `engine/thyreosengine/` | The two engines with the Core Rule Set behind that interface |
| `cmd/decide` | The decision service Traefik's ForwardAuth middleware calls for each request |
| `cmd/upstream` | The backend: [albedo](https://github.com/coreruleset/albedo), which the regression tests are written against |
| `cmd/regress` | Runs the regression tests with [go-ftw](https://github.com/coreruleset/go-ftw) and counts by rule family |
| `cmd/cpubench` | CPU time per request, with no network |
| `cmd/diff` | Sends mutated requests to both engines and lists rules that disagree |
| `probes.sh` | The 25 hand-written requests |
| `cmd/attack` | 179 attacks and 72 ordinary requests; it is also the application, so it knows what arrived |
| `cmd/load` | Crafted expensive requests, throughput, and ordinary requests during an attack |
| `check.py` | Fails if a regression run is worse than a stored one; GitHub runs it on every change |
| `traefik/`, `traefik-plugin/` | Traefik configuration with ForwardAuth and with the plugin |
| `ftw/`, `third_party/coraza/` | Which regression tests an engine is expected to answer differently, and why |

## Results, 22 and 28 December 2026

### Regression tests

| Setup | Passed | Failed |
|---|---|---|
| Coraza as Go middleware, no Traefik (how Coraza tests itself) | 5,193 | 0 |
| Thyreos as Go middleware, no Traefik | 5,193 | 0 |
| Coraza behind Traefik ForwardAuth | 5,095 | 98 |
| Thyreos behind Traefik with its own plugin | 5,182 | 11 |

The first row shows that the harness reproduces Coraza's own result. "Passed" allows for the
differences listed in `ftw/` and `third_party/coraza/ftw-overrides.yml`, nearly all of them things
Apache does and a Go server does not. Thyreos's list is Coraza's with one entry made stricter: rule
920610 has to match a raw `#` in the URI.

The 98 failures of ForwardAuth are not Coraza's (Thyreos behind ForwardAuth fails the same 98): they are requests and responses the WAF never sees in this
position.

| Tests | Cause |
|---|---|
| 82 | ForwardAuth only shows the WAF the request. The rules that read responses (data leakage, web shells: families 950 to 959) cannot run. |
| 5 | Traefik removes the `Connection` header before calling the decision service (920210). |
| 2 | Traefik decodes `Transfer-Encoding` itself (920171). |
| 2 | A POST without `Content-Length` reaches the WAF with one (920180). |
| 2 | Traefik answers `CONNECT` itself (920100). |
| 1 | A request line with an absolute URI and no path is rewritten (920100). |
| 1 | An empty `User-Agent` header arrives as no header (920330). |
| 1 | `//` inside a path is collapsed to `/` (931131). |
| 1 | The client's `X-Forwarded-For` is replaced by the real address (933100). |
| 1 | The decision service cannot tell a missing `Host` header from an empty one (920280). |

The plugin shows Thyreos the response, `Transfer-Encoding`, a missing `Content-Length` and a missing
`Host` as they were, which leaves 11 failures: requests Traefik itself changes or answers.

`results/regress-*.json` lists every failed test with the rule it expected and
the rules that fired.

One Traefik default matters more than all of these: it rewrites every `;` in a query string
to `&`, which splits a parameter in two before the WAF reads it. With that default 15 more
tests fail, among them command injection and SQL injection. `traefik/traefik.yml` therefore
sets `encodeQuerySemicolons: true`, and a real deployment should too.

### Attacks

`results/attack-thyreos-plugin.txt`: 171 of 179 attacks are stopped, 6 of 72 ordinary requests refused.
Of the 8 that arrive, 4 are found by the rules at a higher paranoia level, 2 are in places no rule reads at
level 1 (SQL in a header of the application's own, Basic credentials), and 2 are harmless because of how
Traefik handles them. All 6 refusals are the rule set taking text for SQL. Coraza gives the same results, except that it refuses one
of the two harmless requests.

The first run found faults in Thyreos itself, all fixed since: `Upgrade: <any protocol>` opened a tunnel to
an application that agrees to it, trailers were not inspected, and with `failureMode: open` very large
headers switched inspection off.

### Load

Laptop with much else running, 4 processors for the service, 6 for Traefik, requests and responses
inspected. `results/load-*.txt` has everything.

- **Crafted requests:** 89 kinds, up to 1 MB each. None crashed the service, the slowest took about a
  second, and memory stayed below 260 MB with 64 of them at once.
- **Throughput:** 1,100 to 1,300 requests per second with the plugin, 6,200 to 8,800 without. A single
  client waited 8.3 ms instead of 1.3 ms for the median request.
- **During an attack** by 64 clients that send expensive bodies:

| Size of the bodies | Ordinary requests, median | 99th percentile | Failed |
|---|---|---|---|
| no attack | 8 to 9 ms | 17 to 20 ms | 0 |
| 1 MB | 9.9 ms | 36 ms | 0 |
| 31 KB | 40 ms | 77 ms | 0 |
| 8 KB | 43 ms | 113 ms | 0 |

Before the service inspected the smallest message first, the 1 MB row was 490 ms.

### Probes

Blocking mode, paranoia level 1, the default anomaly threshold: what a new installation runs.

| | Coraza, ForwardAuth | Thyreos, plugin |
|---|---|---|
| Attacks blocked | 12 of 14 | 12 of 14 |
| Ordinary requests blocked | 1 of 11 | 0 of 11 |

The two attacks that pass: SQL injection in a custom header (no rule at this level reads
arbitrary headers for SQL), and `/static/../../etc/passwd`, which Traefik normalises to
`/etc/passwd` before the WAF sees it. The ordinary request that Coraza blocks is a GraphQL query,
`{ user(id:1) { name __typename } }`, by SQL injection rule 942190. Thyreos's rules alone
block it too; the service passes it because it reads GraphQL. The full output is in
`results/probes-*.txt`.

### Rule by rule against Coraza

`cmd/diff` takes the requests of the regression tests, moves their payloads into other places
(query, form, JSON, multipart, XML, headers, cookies), damages and re-encodes them, and compares every
rule that fires. In the stored run (`results/diff.txt`) no request was judged differently by Thyreos.
In a handful Coraza gives another answer when asked again, because it keeps arguments in Go maps;
those are counted separately.

This covers request rules with these payloads, not every possible input. `internal/fields` differs
from Coraza on purpose for some malformed JSON, XML and multipart bodies, where Coraza drops text that
Thyreos keeps.

### CPU time per request

`coraza` is Coraza as it comes. `coraza-re2` is the fastest configuration it offers: the
[RE2 add-on](https://github.com/corazawaf/coraza-wasilibs) and the literal prefilter. All three run
the request phases and the logging phase of the same rules.

| Request | `coraza`, ms | `coraza-re2`, ms | `thyreos`, ms | relative to `coraza`: `coraza-re2` | `thyreos` |
|---|---|---|---|---|---|
| GET, three headers, no body | 1.34 | 1.24 | 0.16 | 0.83 | 0.12 |
| GET, browser headers and a query string | 3.62 | 2.14 | 0.48 | 0.58 | 0.15 |
| POST, 2 KB JSON, one long string | 30.4 | 3.85 | 1.02 | 0.12 | 0.03 |
| POST, 64 KB JSON, one long string | 1,487 | 62.9 | 12.9 | 0.06 | 0.02 |
| POST, 18 KB JSON, 900 short fields | 618 | 146 | 26.0 | 0.25 | 0.04 |
| Attack: SQL injection in the query string | 1.90 | 1.40 | 0.39 | 0.77 | 0.22 |
| Attack: `<script>` in a JSON body | 6.13 | 3.07 | 0.89 | 0.51 | 0.15 |

| | `coraza` | `coraza-re2` | `thyreos` |
|---|---|---|---|
| Rule set load, ms CPU | 1,662 | 1,680 | 1,793 |
| Resident memory after load, MB | 66 | 120 | 87 |
| Peak resident memory, MB | 91 | 197 | 96 |

**Read the relative columns, not the milliseconds.** The figures come from a laptop that was busy with
other work, and single rounds of the same request differed by up to six times. The milliseconds are
the best of five rounds. The relative columns are steadier: the engines take turns for every request
type, so each round gives a ratio of measurements made under the same conditions, and the column is
the median of five. Three earlier runs gave the same picture.

On a processor with fast and slow cores, pin the benchmark to one kind, for example
`BENCH_CPUS=0-3 ./run.sh cpu` (these figures were taken that way).

## Adding an engine

1. Put an adapter next to `engine/corazaengine/` that implements `engine.Engine`.
2. Add it to `builders` in `cmd/cpubench/main.go`. `-engines coraza-re2,<name>` then measures
   it against the baseline, with `coraza-re2` as the reference.
3. Let `cmd/decide` construct it, and give it an overrides file in `ftw/` for the regression
   tests it is expected to answer differently.

## Files from other projects

`third_party/coraza/` holds two files copied unchanged from Coraza (Apache License 2.0) and
that licence. The files in `ftw/` are derived from one of them. Details are in
`third_party/coraza/README.md`.
