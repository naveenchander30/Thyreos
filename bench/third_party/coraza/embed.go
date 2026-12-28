// Package corazafiles holds the files in this directory, which are copied unchanged from
// OWASP Coraza (Apache-2.0, see LICENSE and README.md).
package corazafiles

import _ "embed"

// RecommendedConf is coraza.conf-recommended, the configuration Coraza suggests starting from.
//
//go:embed coraza.conf-recommended
var RecommendedConf string
