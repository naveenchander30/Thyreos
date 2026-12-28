// Package apiaware looks at requests with knowledge of the API they are for: it takes
// GraphQL documents apart so that rules see only what a client may choose freely, and it
// checks requests against an OpenAPI description.
//
// Nothing here blocks. Both parts report findings, and the engine decides what they mean.
package apiaware

import (
	"strconv"
	"unicode/utf8"
)

// Finding is one observation about a request.
type Finding struct {
	Kind    string // one of the Kind constants
	Field   string // the argument, header or body member concerned; may be empty
	Message string // what was expected and where; client text appears only shortened
}

// Kinds of findings from Rewrite.
const (
	// KindGraphQLAmbiguous: servers may disagree about which document this request runs.
	KindGraphQLAmbiguous = "graphql-ambiguous"
	// KindGraphQLSyntax: the document on a GraphQL path does not parse.
	KindGraphQLSyntax = "graphql-syntax"
	// KindGraphQLPath: a GraphQL document arrived on a path that is not a GraphQL path.
	KindGraphQLPath = "graphql-path"
	// KindGraphQLLimit: the document is too large to take apart.
	KindGraphQLLimit         = "graphql-limit"
	KindGraphQLDepth         = "graphql-depth"
	KindGraphQLAliases       = "graphql-aliases"
	KindGraphQLFields        = "graphql-fields"
	KindGraphQLBatch         = "graphql-batch"
	KindGraphQLDirectives    = "graphql-directives"
	KindGraphQLCycle         = "graphql-cycle"
	KindGraphQLIntrospection = "graphql-introspection"
)

// Kinds of findings from Spec.Validate.
const (
	KindOpenAPIPath        = "openapi-path"
	KindOpenAPIMethod      = "openapi-method"
	KindOpenAPIParameter   = "openapi-parameter"
	KindOpenAPIUnknown     = "openapi-unknown-parameter"
	KindOpenAPIContentType = "openapi-content-type"
	KindOpenAPIBody        = "openapi-body"
	// KindOpenAPIDuplicate: a JSON object names a member twice, which parsers resolve
	// differently.
	KindOpenAPIDuplicate = "openapi-duplicate-member"
	// KindOpenAPILimit: the request is too large or too deep to be checked completely.
	KindOpenAPILimit = "openapi-limit"
)

// maxFindings bounds the findings of one call.
const maxFindings = 20

const (
	maxNameLen = 64  // of an ordinary identifier, and of one component of a field name
	maxPathLen = 256 // of a field name built from client-chosen components
)

// clip quotes client text for a message, shortened.
func clip(s string) string {
	const most = 40
	if len(s) <= most {
		return strconv.QuoteToASCII(s)
	}
	return strconv.QuoteToASCII(cut(s, most)) + "..."
}

// cut returns at most n bytes of s without splitting a character.
func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for i := 0; i < utf8.UTFMax && n > 0 && !utf8.RuneStart(s[n]); i++ {
		n--
	}
	return s[:n]
}

// joinName appends one component to a field name, keeping both within bounds.
func joinName(base, part string) string {
	part = cut(part, maxNameLen)
	if len(base)+len(part) >= maxPathLen {
		const mark = "..."
		if len(base) >= len(mark) && base[len(base)-len(mark):] == mark {
			return base
		}
		return base + mark
	}
	if base == "" {
		return part
	}
	return base + "." + part
}
