// Package fields turns HTTP messages into the named values that rules look at, and
// remembers where every value came from.
package fields

import "github.com/naveenchander30/yxorp/internal/httpmsg"

// Origin says which part of the message, in which encoding, a value was read from.
type Origin uint8

const (
	FromUnknown Origin = iota
	FromQuery
	FromForm // application/x-www-form-urlencoded
	FromMultipart
	FromJSON
	FromXML
	FromHeader
	FromCookie
	FromGraphQL // a user-supplied value inside a GraphQL document or its variables
)

// Field is one named value. Values are decoded once by their format (percent-decoding, JSON
// string escapes, XML entities) and otherwise untouched; rule transformations come later.
type Field struct {
	Name   string
	Value  string
	Origin Origin
}

// Parsed is everything rules can read about one transaction. Slices keep message order.
type Parsed struct {
	// Request line. Percent-decoding follows ModSecurity's definition of each variable.
	Method, Protocol string
	RequestLine      string // REQUEST_LINE
	URIRaw           string // REQUEST_URI_RAW
	URI              string // REQUEST_URI
	Filename         string // REQUEST_FILENAME
	Basename         string // REQUEST_BASENAME
	QueryString      string // QUERY_STRING, undecoded
	RemoteAddr       string

	Headers   []Field // names lower case
	Cookies   []Field
	ArgsGet   []Field
	ArgsPost  []Field // JSON leaves are named like "json.items.0.name"
	Files     []Field // Name: form field name, Value: client file name
	PartHeads []Field // MULTIPART_PART_HEADERS; Name: part name, Value: whole header line
	XMLText   []Field // XML:/*
	XMLAttrs  []Field // XML://@*

	BodyProcessor string // "", URLENCODED, MULTIPART, JSON or XML
	Body          string // REQUEST_BODY; empty when ModSecurity semantics leave it unset
	BodyLength    int
	ArgsSize      int // ARGS_COMBINED_SIZE: names plus values
	FilesSize     int // FILES_COMBINED_SIZE

	URIError        bool
	BodyError       string  // REQBODY_ERROR_MSG; non-empty means REQBODY_ERROR is 1
	MultipartStrict string  // non-empty: why the multipart body is not well formed
	FilenameCharset []Field // MULTIPART_FILENAME_CHARSET: charset of each filename*
	ArgsLimit       bool    // ARGUMENTS_LIMIT_REACHED

	// Response side, filled by ParseResponse.
	Status       int
	RespProtocol string
	RespHeaders  []Field // names lower case
	RespBody     string  // empty when the content type is not inspected
}

// Limits bounds the work parsing may do. Zero values mean the defaults.
type Limits struct {
	MaxArgs      int // default 1000
	MaxFiles     int // default 100
	MaxJSONDepth int // default 1024
	MaxXMLDepth  int // default 1024
	MaxRespBody  int // default 524288; longer bodies are inspected up to here
}

// The functions of this package, implemented in the other files:
//
//	ParseHead(*httpmsg.Request, Limits) *Parsed
//	    request line, headers, cookies and query string; everything rule phase 1 needs.
//	    BodyProcessor is preset for urlencoded and multipart content types, as ModSecurity
//	    does; rules set JSON and XML through ctl:requestBodyProcessor.
//	ParseBody(*Parsed, *httpmsg.Request, Limits, forceBody bool)
//	    the body, using p.BodyProcessor. forceBody is ctl:forceRequestBodyVariable.
//	ParseResponse(*Parsed, *httpmsg.Response, Limits, contentTypes []string)
var _ *httpmsg.Request
