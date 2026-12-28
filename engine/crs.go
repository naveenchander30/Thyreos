package engine

import (
	_ "embed"
	"fmt"
	"io/fs"
	"strings"

	coreruleset "github.com/corazawaf/coraza-coreruleset/crs/v4"
)

// base replaces coraza.conf-recommended: it selects body parsers and rejects what cannot be
// parsed. Rule ids are those administrators know from there.
//
//go:embed base.conf
var base string

// CRSOptions selects how the OWASP Core Rule Set runs. Zero values mean the rule set's own
// defaults.
type CRSOptions struct {
	ParanoiaLevel          int // rules that count towards blocking: 1 to 4
	DetectionParanoiaLevel int // rules that run and report; at least ParanoiaLevel
	InboundThreshold       int
	OutboundThreshold      int
	Before, After          string // more SecLang text, around the rule set
	Setup                  string // text that replaces base entirely, for tests
}

// CRSFiles holds the rule set's files, as included by the text CRS returns.
var CRSFiles fs.FS = coreruleset.FS

// CRS returns rules that load the embedded rule set with the given options.
func CRS(o CRSOptions) (string, error) {
	var sb strings.Builder
	if o.Setup != "" {
		sb.WriteString(o.Setup)
	} else {
		sb.WriteString(base)
	}
	if o.DetectionParanoiaLevel == 0 {
		o.DetectionParanoiaLevel = o.ParanoiaLevel
	}
	for _, l := range []int{o.ParanoiaLevel, o.DetectionParanoiaLevel} {
		if l < 0 || l > 4 {
			return "", fmt.Errorf("paranoia level %d is not between 1 and 4", l)
		}
	}
	if o.DetectionParanoiaLevel < o.ParanoiaLevel {
		return "", fmt.Errorf("the detection paranoia level (%d) is below the paranoia level (%d)", o.DetectionParanoiaLevel, o.ParanoiaLevel)
	}
	if o.InboundThreshold < 0 || o.OutboundThreshold < 0 {
		return "", fmt.Errorf("an anomaly score threshold cannot be negative")
	}
	var sets []string
	set := func(name string, v int) {
		if v != 0 {
			sets = append(sets, fmt.Sprintf("setvar:tx.%s=%d", name, v))
		}
	}
	set("blocking_paranoia_level", o.ParanoiaLevel)
	set("detection_paranoia_level", o.DetectionParanoiaLevel)
	set("inbound_anomaly_score_threshold", o.InboundThreshold)
	set("outbound_anomaly_score_threshold", o.OutboundThreshold)
	sb.WriteString("\nInclude @crs-setup.conf.example\n")
	if len(sets) > 0 {
		fmt.Fprintf(&sb, "SecAction \"id:9000001,phase:1,pass,nolog,t:none,%s\"\n", strings.Join(sets, ","))
	}
	sb.WriteString(o.Before)
	sb.WriteString("\nInclude @owasp_crs/*.conf\n")
	sb.WriteString(o.After)
	return sb.String(), nil
}
