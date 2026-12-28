package yxorp

// Keeps the dependencies the feature branches need in go.mod until those branches use them.
import (
	_ "github.com/corazawaf/coraza-coreruleset/crs/tests/v4"
	_ "github.com/corazawaf/coraza-coreruleset/crs/v4"
	_ "github.com/corazawaf/libinjection-go"
	_ "github.com/wasilibs/go-re2"
	_ "github.com/wasilibs/go-re2/experimental"
	_ "go.yaml.in/yaml/v3"
)
