// Package learn watches allowed requests and proposes rules that describe what an endpoint
// normally receives. It never applies anything: a person reads the evidence and decides.
//
// # What is kept
//
// Per endpoint (method and path template) and parameter: counters. How often a parameter
// occurs, how many values had which shape, length bucket and character class, and roughly how
// many different clients sent each of these. Clients are counted in small bitmaps indexed by a
// keyed hash of the address (IPv6: of the /64); neither addresses nor hashes are kept, and the
// bitmaps are not saved.
//
// Text from requests is kept in three cases only, each after several clients sent the same
// text: literal path segments and parameter names (three clients), and values that look like
// members of an enumeration: at most 32 bytes, an ASCII letter followed by letters, digits, '_'
// or '-', sent by at least Options.EnumClients clients. All other values exist only while
// Observe runs, or as a keyed hash in memory. The key is random per process and never saved.
//
// # Bounded memory
//
// Paths and names are chosen by clients, so nothing is stored for one on first sight. A new
// path or parameter name first takes a 24-byte slot, holding only a hash, in a table of fixed
// size, and each client can claim only a few slots per hour. It is admitted once three clients
// have sent it. Random paths never repeat, so they never get past this table. Admitted
// endpoints and parameters are capped (Options.MaxEndpoints, MaxParams, MaxParamsPerEndpoint).
// At a cap newcomers are refused; the only entries ever removed to make room are those unseen
// for 30 days, or unseen for a day and never used by MinClients clients.
//
// A path position becomes a parameter when it shows VaryDistinct different values. One client
// can contribute about 16 values to that count. Endpoints that MinClients clients have used
// keep their literal path when this happens, unless the position has VaryDistinct admitted
// literals and this one is not used clearly more than the others.
//
// # Poisoning
//
// Only requests that the engine allowed are learned from. One client can add at most
// ClientQuota samples per endpoint and hour, and a shape, length or character class only
// enters the profile if at least OutlierClients clients sent it and it makes up at least
// OutlierShare of the values. Everything rarer is reported as an outlier. Still possible:
//
//   - Someone with OutlierClients or more addresses (a botnet, several IPv6 /64s) who keeps
//     sending values that pass the Core Rule Set can widen a profile. On an endpoint with
//     little traffic this is cheap. The result is a weaker suggestion or none, not an unsafe
//     one: learned rules only ever add to the anomaly score.
//   - Many samples of one shape can push a rare but legitimate shape below OutlierShare. The
//     suggested rule is then too strict. The rare shape is listed in Suggestion.Outliers and
//     counted in Suggestion.Effect, which is why both need reading before approval.
//   - Three addresses are enough to get invented paths and names admitted. They can fill the
//     tables, so that new real endpoints are refused until the invented ones expire, and turn
//     a path position into a parameter, which merges endpoints that have little traffic.
//   - Whoever attacks during the whole learning period from the start, with enough addresses,
//     is part of what is normal. Learning cannot tell.
//
// If all requests carry the address of a proxy there is only one client, and nothing is ever
// suggested. The engine must therefore see the real client address.
//
// # Using a suggestion
//
// Rules run in phase 2 and add to tx.inbound_anomaly_score_pl1, so they must be loaded before
// REQUEST-949-BLOCKING-EVALUATION.conf, for example next to the rules in
// REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf. They compare REQUEST_FILENAME: a path the
// application treats as equal but spells differently (//a, /a;x) is not covered by them.
package learn
