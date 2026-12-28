package engine

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/naveenchander30/thyreos/internal/fields"
	"github.com/naveenchander30/thyreos/seclang"
)

// kind is one list of values a rule can look at. Kinds up to lastStatic do not change while
// rules run, so work done on their values is remembered. The others are computed on demand.
type kind uint8

const (
	kHeaders kind = iota
	kHeadersJoined
	kHeaderNames
	kCookies
	kCookieNames
	kArgsGet
	kArgsGetNames
	kArgsPost
	kArgsPostNames
	kFiles
	kFileNames
	kPartHeaders
	kXMLText
	kXMLAttrs
	kFilenameCharset
	kMethod
	kProtocol
	kRequestLine
	kURIRaw
	kURI
	kFilename
	kBasename
	kQueryString
	kRemoteAddr
	kUniqueID
	kRequestBody
	kRespHeaders
	kRespProtocol
	kRespStatus
	kRespBody
	lastStatic

	kTX
	kMatchedVar
	kMatchedVarName
	kMatchedVars
	kMatchedVarsNames
	kBodyProcessor
	kBodyLength
	kArgsSize
	kFilesSize
	kBodyError
	kBodyErrorMsg
	kMultipartStrict
	kURIError
	kArgsLimit
	kEmpty // a variable this engine knows but never fills
)

// variable describes a SecLang variable: which kinds hold its values, and whether its values
// have names (then a match is reported as NAME:key).
type variable struct {
	kinds []kind
	named bool
}

var variables = map[string]variable{
	"ARGS":                            {[]kind{kArgsGet, kArgsPost}, true},
	"ARGS_NAMES":                      {[]kind{kArgsGetNames, kArgsPostNames}, true},
	"ARGS_GET":                        {[]kind{kArgsGet}, true},
	"ARGS_GET_NAMES":                  {[]kind{kArgsGetNames}, true},
	"ARGS_POST":                       {[]kind{kArgsPost}, true},
	"ARGS_POST_NAMES":                 {[]kind{kArgsPostNames}, true},
	"ARGS_COMBINED_SIZE":              {[]kind{kArgsSize}, false},
	"ARGUMENTS_LIMIT_REACHED":         {[]kind{kArgsLimit}, false},
	"FILES":                           {[]kind{kFiles}, true},
	"FILES_NAMES":                     {[]kind{kFileNames}, true},
	"FILES_COMBINED_SIZE":             {[]kind{kFilesSize}, false},
	"MATCHED_VAR":                     {[]kind{kMatchedVar}, false},
	"MATCHED_VAR_NAME":                {[]kind{kMatchedVarName}, false},
	"MATCHED_VARS":                    {[]kind{kMatchedVars}, true},
	"MATCHED_VARS_NAMES":              {[]kind{kMatchedVarsNames}, true},
	"MULTIPART_PART_HEADERS":          {[]kind{kPartHeaders}, true},
	"MULTIPART_STRICT_ERROR":          {[]kind{kMultipartStrict}, false},
	"MULTIPART_FILENAME_CHARSET":      {[]kind{kFilenameCharset}, true},
	"MULTIPART_DUPLICATE_PART_HEADER": {[]kind{kEmpty}, false},
	"MULTIPART_INVALID_QUOTING":       {[]kind{kEmpty}, false},
	"MULTIPART_FILE_LIMIT_EXCEEDED":   {[]kind{kEmpty}, false},
	"QUERY_STRING":                    {[]kind{kQueryString}, false},
	"REMOTE_ADDR":                     {[]kind{kRemoteAddr}, false},
	"REQBODY_ERROR":                   {[]kind{kBodyError}, false},
	"REQBODY_ERROR_MSG":               {[]kind{kBodyErrorMsg}, false},
	"REQBODY_PROCESSOR":               {[]kind{kBodyProcessor}, false},
	"REQUEST_BASENAME":                {[]kind{kBasename}, false},
	"REQUEST_BODY":                    {[]kind{kRequestBody}, false},
	"REQUEST_BODY_LENGTH":             {[]kind{kBodyLength}, false},
	"REQUEST_COOKIES":                 {[]kind{kCookies}, true},
	"REQUEST_COOKIES_NAMES":           {[]kind{kCookieNames}, true},
	"REQUEST_FILENAME":                {[]kind{kFilename}, false},
	"REQUEST_HEADERS":                 {[]kind{kHeaders, kHeadersJoined}, true},
	"REQUEST_HEADERS_NAMES":           {[]kind{kHeaderNames}, true},
	"REQUEST_LINE":                    {[]kind{kRequestLine}, false},
	"REQUEST_METHOD":                  {[]kind{kMethod}, false},
	"REQUEST_PROTOCOL":                {[]kind{kProtocol}, false},
	"REQUEST_URI":                     {[]kind{kURI}, false},
	"REQUEST_URI_RAW":                 {[]kind{kURIRaw}, false},
	"RESPONSE_ARGS":                   {[]kind{kEmpty}, true},
	"RESPONSE_BODY":                   {[]kind{kRespBody}, false},
	"RESPONSE_HEADERS":                {[]kind{kRespHeaders}, true},
	"RESPONSE_PROTOCOL":               {[]kind{kRespProtocol}, false},
	"RESPONSE_STATUS":                 {[]kind{kRespStatus}, false},
	"TX":                              {[]kind{kTX}, true},
	"UNIQUE_ID":                       {[]kind{kUniqueID}, false},
	"URI_PARSE_ERROR":                 {[]kind{kURIError}, false},
	"XML":                             {nil, false}, // by selector, see compileTarget
}

// selector picks values of a kind by name.
type selector struct {
	all  bool
	name string // lower case
	re   *regexp.Regexp
}

func (s *selector) match(lowerName string) bool {
	switch {
	case s.all:
		return true
	case s.re != nil:
		return s.re.MatchString(lowerName)
	default:
		return s.name == lowerName
	}
}

// target is one variable of a rule, ready to be looked up.
type target struct {
	display string // variable name as reported
	kinds   []kind
	named   bool
	count   bool
	sel     selector
	slot    int // for TX with a plain selector; otherwise -1
	exclude []selector
}

func compileSelector(v seclang.Variable) (selector, error) {
	switch {
	case v.Selector == "" && !v.Regex:
		return selector{all: true}, nil
	case v.Regex:
		re, err := regexp.Compile("(?i)" + v.Selector)
		if err != nil {
			return selector{}, fmt.Errorf("selector of %s: %w", v.Collection, err)
		}
		return selector{re: re}, nil
	default:
		return selector{name: strings.ToLower(v.Selector)}, nil
	}
}

// compileTargets turns the variables of a rule into targets. Exclusions apply to every
// target of the same collection, wherever they are written.
func (c *compiler) compileTargets(vars []seclang.Variable) ([]target, error) {
	var out []target
	for _, v := range vars {
		if v.Exclude {
			continue
		}
		spec, ok := variables[v.Collection]
		if !ok {
			return nil, fmt.Errorf("variable %s is not supported", v.Collection)
		}
		t := target{display: v.Collection, kinds: spec.kinds, named: spec.named, count: v.Count, slot: -1}
		if v.Collection == "XML" {
			switch v.Selector {
			case "/*", "//*":
				t.kinds = []kind{kXMLText}
			case "//@*":
				t.kinds = []kind{kXMLAttrs}
			default:
				return nil, fmt.Errorf("XML selector %q is not supported", v.Selector)
			}
			t.sel.all = true
		} else {
			var err error
			if t.sel, err = compileSelector(v); err != nil {
				return nil, err
			}
		}
		if v.Collection == "REQUEST_HEADERS" && v.Count {
			t.kinds = []kind{kHeaders} // repeated lines count once each
		}
		if v.Collection == "TX" && !t.sel.all && t.sel.re == nil {
			t.slot = c.slots.of(t.sel.name)
		}
		for _, x := range vars {
			if x.Exclude && x.Collection == v.Collection {
				sel, err := compileSelector(x)
				if err != nil {
					return nil, err
				}
				t.exclude = append(t.exclude, sel)
			}
		}
		out = append(out, t)
	}
	return out, nil
}

// item is one value of a static kind.
type item struct {
	name   string // as reported
	key    string // name in lower case, which selectors compare
	str    int32  // index in the string table
	origin fields.Origin
	alias  string // lower-case name PHP gives this argument, if it is another one
	extra  bool   // itself such a name: visible to rules, but not counted
}

func boolVar(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

// dynamic returns the current value of a scalar that is not a static kind.
func (tx *transaction) dynamic(k kind) string {
	p := tx.parsed
	switch k {
	case kMatchedVar:
		return tx.matchedVar
	case kMatchedVarName:
		return tx.matchedVarName
	case kBodyProcessor:
		return p.BodyProcessor
	case kBodyLength:
		return strconv.Itoa(p.BodyLength)
	case kArgsSize:
		return strconv.Itoa(p.ArgsSize)
	case kFilesSize:
		return strconv.Itoa(p.FilesSize)
	case kBodyError:
		return boolVar(p.BodyError != "")
	case kBodyErrorMsg:
		return p.BodyError
	case kMultipartStrict:
		return boolVar(p.MultipartStrict != "")
	case kURIError:
		return boolVar(p.URIError)
	case kArgsLimit:
		return boolVar(p.ArgsLimit)
	}
	return ""
}

var originNames = map[fields.Origin]string{
	fields.FromQuery: "query", fields.FromForm: "form", fields.FromMultipart: "multipart",
	fields.FromJSON: "json", fields.FromXML: "xml", fields.FromHeader: "header",
	fields.FromCookie: "cookie", fields.FromGraphQL: "graphql",
}
