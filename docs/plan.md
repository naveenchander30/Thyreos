# Design

This began as the plan for the engine and is kept up to date as its design. All five milestones are
done; `bench/README.md` has the results.

A WAF engine for Traefik that runs the OWASP Core Rule Set (CRS) unmodified, costs less CPU
than Coraza, explains every block, and understands APIs.

## Shape

```
            request                        /v1/request
client ───> Traefik ── plugin (Yaegi) ───────────────> thyreos service ── engine ── CRS
               │       or ForwardAuth ──/forwardauth──>     │
               v                          /v1/response      ├── apiaware  GraphQL, OpenAPI
              app  <── plugin ──────────────────────────>   └── learn     endpoint profiles
```

The engine runs in its own process because Traefik interprets plugins: a scanning loop in the
interpreter is 30 to 100 times slower than compiled Go. The plugin only carries messages.

| Package | Responsibility | Contract |
|---|---|---|
| `seclang` | rule text to syntax tree | `seclang/ast.go` |
| `internal/transform` | `t:` functions | `internal/transform/transform.go` |
| `internal/operator` | `@` operators, literal extraction | `internal/operator/operator.go` |
| `internal/fields` | HTTP messages to named values | `internal/fields/fields.go` |
| `engine` | compile, evaluate, score, explain, limit | `engine/types.go` |
| `internal/apiaware` | GraphQL extraction, OpenAPI checks | below |
| `internal/learn` | endpoint profiles, rule suggestions | below |
| `internal/server`, `cmd/thyreos` | the service | below |
| `plugin` | Traefik plugin, standard library only | below |
| `bench` | measures engines (own module) | `bench/README.md` |

## How it gets faster than Coraza

1. RE2 instead of Go's regexp.
2. Transformed values are shared: rules with the same transformation pipeline on the same
   field compute it once.
3. Literal prefilter per request: for each pipeline, all values are scanned once for the
   literals of all rules. A rule whose literals appear nowhere in the request is skipped
   without looking at any field. Rules without a literal set run normally.
4. Work is counted in deterministic units, and a request that exceeds its limit is stopped.

None of this may change a verdict. The CRS regression suite and a differential test against
Coraza (`bench/`) check that.

## Milestones

| | Content | Done when |
|---|---|---|
| M1 | Parser, operators, fields, evaluator, explained blocks | the CRS regression suite runs; 941 and 942 pass |
| M2 | Sharing, prefilter, CPU limit | cheaper than `coraza-re2` on every case of `bench` |
| M3 | Service, Traefik plugin including responses, Docker example, metrics | probes pass through real Traefik |
| M4 | GraphQL and OpenAPI; fuzzing of every parser | the baseline's GraphQL false positive is gone, attacks inside GraphQL values are still caught |
| M5 | Learning mode | profiles suggest rules that a person approves; it never blocks by itself |

## Branches

Each branch owns its directories and nothing else. Contracts change only on `crs-engine`.

| Branch | Owns |
|---|---|
| `feat/seclang` | `seclang/` |
| `feat/matching` | `internal/transform/`, `internal/operator/` |
| `feat/fields` | `internal/fields/` |
| `feat/service` | `internal/server/`, `cmd/thyreos/`, `plugin/`, `.traefik.yml`, `deploy/` |
| `feat/api-aware` | `internal/apiaware/` |
| `feat/learning` | `internal/learn/` |
| `crs-engine` | `engine/`, `bench/`, documentation, integration |

## Service protocol

The plugin speaks to the service with a framed body, so nothing is base64-encoded. Content
type `application/x-thyreos-1`: a 4-byte big-endian length, that many bytes of JSON (the head),
then the raw message body to the end.

- `POST /v1/request`, head `{"method","uri","proto","remote_addr","headers":[["name","value"],...],"expect_response":bool,"body_truncated":bool}`.
  Answer: JSON `{"decision": <engine.Decision>, "transaction": "<id>"}`. `transaction` is
  present only if the request was allowed and `expect_response` was set.
- `POST /v1/response`, head `{"transaction","status","proto","headers"}`. Answer `{"decision"}`.
  `"discard":true` closes the transaction without inspecting anything. Unknown or expired transactions answer 404. Transactions expire after 60 s and are capped.
- Every answer has a `request_id`. JSON cannot carry bytes that are not UTF-8: such a header is sent as
  `["name","<base64>","b64"]`, such a URI as `uri_b64`.
- `ANY /forwardauth`: Traefik's ForwardAuth contract. 200, or the blocking status.
- `/healthz`, `/metrics` (Prometheus text format). `/admin/...` listens on a separate address.

A blocked client sees only a status and a request id, never the rule. The explanation goes to
the decision log (JSON lines) under the same id.

If the service cannot be reached the plugin fails closed by default (503), configurable.

## API-aware inspection

`Rewrite(p *fields.Parsed, path string, o GraphQLOptions) []Finding`: when a JSON or GET
request is a GraphQL request, parse the document; replace the argument that holds it with one
field per user-supplied value (string, number, enum literals, and variables), named like
`json.query:user.id` with origin FromGraphQL; report limits (depth, aliases, fields,
introspection) as findings. If the document does not parse, change nothing: the text then
stays visible to every rule. Comments and any text not recognised as syntax must stay visible.

`LoadOpenAPI([]byte) (*Spec, error)` and `(*Spec) Validate(*httpmsg.Request, *fields.Parsed) []Finding`:
OpenAPI 3.0/3.1, JSON or YAML. Unknown path, method, parameter, or a value that breaks its
schema is a finding. `Finding{Kind, Field, Message string}`; the engine turns findings into
matches and scores by configuration (`off`, `detect`, `score`).

## Learning mode

`Observe(method, path string, p *fields.Parsed, allowed bool)` records per endpoint template
(`/users/{id}`) which parameters occur, their type, length range and character classes. No
values are stored. Memory is bounded. `Suggest()` returns proposals (SecLang rule text plus
the evidence) once an endpoint has enough samples from enough distinct clients; `OpenAPI()`
drafts a document. Profiles save and load as JSON. Nothing is ever applied automatically.
