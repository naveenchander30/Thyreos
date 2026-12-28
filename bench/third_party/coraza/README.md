# Files from OWASP Coraza

Copied unchanged from [corazawaf/coraza](https://github.com/corazawaf/coraza) v3.9.0, which is
licensed under the Apache License 2.0 (`LICENSE` in this directory).

| File here | File in Coraza v3.9.0 | Used for |
|---|---|---|
| `coraza.conf-recommended` | `coraza.conf-recommended` | the baseline's base configuration |
| `ftw-overrides.yml` | `testing/coreruleset/.ftw-overrides.yml` | the regression tests Coraza is expected to answer differently when it runs as Go middleware |

Two more places in `bench/` derive from Coraza:

- `ftw/traefik-overrides.yml` is `ftw-overrides.yml` with two entries removed; its header says which.
- The `crs-test` profile in `engine/corazaengine/coraza.go` repeats the rule set configuration
  of Coraza's regression test (`testing/coreruleset/coreruleset_test.go`).

When the Coraza version in `go.mod` changes, copy these files again from that version.
