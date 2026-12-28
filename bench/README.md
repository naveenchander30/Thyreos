# bench: what the engine is measured against

The goal of this repository is a WAF engine for Traefik that runs the OWASP Core Rule Set and
competes with [Coraza](https://github.com/corazawaf/coraza). "Competes" needs numbers, so this
directory measures Coraza first, with the tools the new engine will be measured with later.

It answers three questions about an engine:

| Question | Measurement | Command |
|---|---|---|
| Does it implement the Core Rule Set correctly? | The rule set's own 5,193 regression tests | `./run.sh regress-inline`, `./run.sh regress-traefik` |
| What does it do with everyday requests? | 14 attacks and 11 ordinary requests, through Traefik | `./run.sh probes` |
| What does it cost? | CPU time per request, memory | `./run.sh cpu` |

Versions measured: Coraza v3.9.0, Core Rule Set v4.30.0, Traefik v3.8.3.

## Running it

You need Go 1.26 or newer, a Traefik v3 binary, `curl` and `python3`. Traefik is a single
binary from its [releases page](https://github.com/traefik/traefik/releases); put it on
`PATH` or point `TRAEFIK_BIN` at it.

```sh
cd bench
TRAEFIK_BIN=/path/to/traefik ./run.sh all     # under ten minutes
```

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
| `engine/corazaengine/` | Coraza and the Core Rule Set behind that interface |
| `cmd/decide` | The decision service Traefik's ForwardAuth middleware calls for each request |
| `cmd/upstream` | The backend: [albedo](https://github.com/coreruleset/albedo), which the regression tests are written against |
| `cmd/regress` | Runs the regression tests with [go-ftw](https://github.com/coreruleset/go-ftw) and counts by rule family |
| `cmd/cpubench` | CPU time per request, with no network |
| `probes.sh` | The 25 hand-written requests |
| `traefik/` | Traefik configuration: one guarded entry point, one unguarded |
| `ftw/`, `third_party/coraza/` | Which regression tests an engine is expected to answer differently, and why |

## Baseline, 22 December 2026

### Regression tests

| Setup | Passed | Failed |
|---|---|---|
| Coraza as Go middleware, no Traefik (how Coraza tests itself) | 5,193 | 0 |
| Coraza behind Traefik ForwardAuth | 5,095 | 98 |

The first row shows that the harness reproduces Coraza's own result. The 98 failures in the
second row are not Coraza's: they are requests and responses the WAF never sees in this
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

`results/regress-coraza-traefik.json` lists every failed test with the rule it expected and
the rules that fired.

One Traefik default matters more than all of these: it rewrites every `;` in a query string
to `&`, which splits a parameter in two before the WAF reads it. With that default 15 more
tests fail, among them command injection and SQL injection. `traefik/traefik.yml` therefore
sets `encodeQuerySemicolons: true`, and a real deployment should too.

### Probes

Blocking mode, paranoia level 1, the default anomaly threshold: what a new installation runs.

| | Blocked |
|---|---|
| Attacks | 12 of 14 |
| Ordinary requests | 1 of 11 |

The two attacks that pass: SQL injection in a custom header (no rule at this level reads
arbitrary headers for SQL), and `/static/../../etc/passwd`, which Traefik normalises to
`/etc/passwd` before the WAF sees it. The ordinary request that is blocked is a GraphQL query,
`{ user(id:1) { name __typename } }`, by SQL injection rule 942190. The full output is in
`results/probes-coraza-traefik.txt`.

### CPU time per request

`coraza` is Coraza as it comes. `coraza-re2` is the fastest configuration it offers: the
[RE2 add-on](https://github.com/corazawaf/coraza-wasilibs) and the literal prefilter.

| Request | `coraza`, ms | `coraza-re2`, ms | `coraza-re2` relative to `coraza` |
|---|---|---|---|
| GET, three headers, no body | 2.2 | 1.9 | 1.00 |
| GET, browser headers and a query string | 6.1 | 4.6 | 0.67 |
| POST, 2 KB JSON, one long string | 56 | 8.9 | 0.16 |
| POST, 64 KB JSON, one long string | 1,375 | 132 | 0.08 |
| POST, 18 KB JSON, 900 short fields | 1,008 | 338 | 0.39 |
| Attack: SQL injection in the query string | 3.7 | 2.5 | 0.77 |
| Attack: `<script>` in a JSON body | 7.5 | 4.4 | 0.53 |

| | `coraza` | `coraza-re2` |
|---|---|---|
| Rule set load, ms CPU | 1,070 | 2,121 |
| Resident memory after load, MB | 77 | 143 |
| Peak resident memory, MB | 105 | 214 |

**Read the relative column, not the milliseconds.** These figures come from a laptop in
power-saving mode (turbo off, clock speed changing with load) that was busy with other work,
and the same request cost up to twice as much from one run to the next. The milliseconds are
the best of five rounds and still only indicative.

The relative column is steadier. The engines take turns, a few seconds each, for every
request type, so each round gives a ratio of two measurements made under the same conditions,
and the column is the median of five such ratios. For the three POST requests the rounds
agreed closely (0.15 to 0.18, 0.08 to 0.12, 0.30 to 0.40). For the cheapest request they
ranged from 0.67 to 1.34, so on a machine like this one a difference of less than a third on
small requests is noise.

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
that licence. `ftw/traefik-overrides.yml` is derived from one of them. Details are in
`third_party/coraza/README.md`.
