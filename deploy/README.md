# Running Thyreos with Traefik

```sh
cd deploy
docker compose up --build                       # Traefik with the plugin, on 127.0.0.1:8080
docker compose -f docker-compose.yml -f docker-compose.forwardauth.yml up --build   # with ForwardAuth
```

`DEMO_PORT=9000 docker compose up` uses another port. The application is
[whoami](https://github.com/traefik/whoami), which prints the request it receives. Try
`curl 'http://127.0.0.1:8080/?q=<script>alert(1)</script>'`, then `docker compose logs thyreos`.

## Plugin or ForwardAuth

| | Plugin | ForwardAuth |
|---|---|---|
| Inspects responses | yes, if `inspectResponses` is on | no |
| Body over the limit | 413, or inspects the first part | 401 from Traefik |
| Thyreos unreachable | 503, or lets requests pass | 500 |
| Client's protocol version, `Host` and `Transfer-Encoding` | passed on | version unknown, HTTP/1.1 assumed |

## Settings that matter for security

- **`encodeQuerySemicolons: true`** on every entry point. Traefik otherwise turns `;` in a query into
  `&`, which hides attacks from the rules (measured in `bench/README.md`).
- **`trustForwardHeader: false`** for ForwardAuth. Thyreos believes the `X-Forwarded-*` headers there.
- **Only Traefik may reach Thyreos's port.** It has no login, and its answers name the matching rules.
  It listens on loopback by default; in the compose file it is on an internal network.

- **`failureMode: open` can be provoked.** Somebody who overloads or outwaits the service gets requests
  past it. Use `closed`, the default, where that matters more than availability.
- **WebSocket connections are not inspected** once they are open. The plugin removes every other
  `Upgrade` from a request. ForwardAuth cannot: Traefik does not show it that header, so there an
  application that agrees to unknown protocols can be reached through such a tunnel.

## Plugin options

| Option | Default | |
|---|---|---|
| `serviceURL` | `http://127.0.0.1:9500` | |
| `timeout` | `5s` | for one call to Thyreos |
| `failureMode` | `closed` | `open` lets messages pass when Thyreos gives no decision |
| `maxRequestBody` | `1048576` | bytes held in memory and inspected; keep it at or below `max_body` |
| `bodyLimitAction` | `block` | `partial`: inspect the first part, forward everything |
| `inspectResponses` | `false` | |
| `responseContentTypes` | HTML, plain text, XML, JSON | exact types or `text/*` |
| `maxResponseBody` | `524288` | bytes held back and inspected; the rest is streamed |

What to know before turning response inspection on:

- A response of a listed type reaches the client only when it is complete or `maxResponseBody` is
  full. Leave out types that an application streams slowly. Server-sent events and WebSocket
  connections are never held back, and never inspected.
- The application is asked for gzip or no compression, because Brotli and zstd cannot be read here.
- A response that takes longer than `transactions.ttl` (60 s) counts as "no decision": 503 with
  `failureMode: closed`.

Request bodies are read up to the limit before anything is forwarded, so two-way gRPC streams
do not work through the plugin. Route them around it.

## Service

`thyreos/thyreos.yml` lists every setting. `thyreos check -config FILE` validates it, and
`thyreos explain -config FILE request.txt` explains the decision on a raw HTTP request.

`SIGHUP` (`docker compose kill -s HUP thyreos`) loads the rules again and reopens the log file. If the
new rules are broken the old ones stay active. Addresses, limits and log settings need a restart.

The log has one JSON line per decision, under the request id the blocked client sees. It never has the
query string, and values from cookies and login headers are always left out. Other matched
values are included, cut to 200 bytes, unless `log.redact` is on.

## Learning mode

Set `learn.enabled: true`, `learn.file` and `admin_listen`. Thyreos then records endpoint profiles from
requests in which it found nothing. The admin address serves:

- `/admin/learn/suggestions`: rules, each with its evidence and what it would have flagged so far
- `/admin/learn/openapi`: a draft OpenAPI document
- `/admin/learn/stats`

A suggestion appears after 1,000 requests from 20 clients over 7 days. To use one, copy its rule into a file
listed under `rules.before_crs` and send `SIGHUP`. Someone who controls several addresses during the
learning period can widen a profile, so read the evidence first. Thyreos must see real client addresses,
otherwise all requests seem to come from one client and nothing is suggested.

## Tests

`go test -tags e2e ./deploy/e2e` runs the plugin inside a real Traefik, in both versions of its
plugin interpreter, with a fake rule engine. Set `TRAEFIK_BIN` to the binary. Run it after every
change to `plugin/`: some valid Go does not work in the interpreter, and only this test notices.
