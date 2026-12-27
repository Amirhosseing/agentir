package report

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

const (
	ocsfVersion      = "1.3.0"
	ocsfDetectionUID = 2004
	ocsfCategoryUID  = 2
)

type ocsfProduct struct {
	Name       string `json:"name"`
	VendorName string `json:"vendor_name"`
	Version    string `json:"version,omitempty"`
}

type ocsfMetadata struct {
	Version string      `json:"version"`
	Product ocsfProduct `json:"product"`
}

type ocsfFindingInfo struct {
	Title string   `json:"title"`
	Desc  string   `json:"desc,omitempty"`
	UID   string   `json:"uid"`
	Types []string `json:"types,omitempty"`
}

type ocsfEvidence struct {
	Data map[string]any `json:"data,omitempty"`
}

type ocsfFinding struct {
	ClassUID     int             `json:"class_uid"`
	ClassName    string          `json:"class_name"`
	CategoryUID  int             `json:"category_uid"`
	CategoryName string          `json:"category_name"`
	ActivityID   int             `json:"activity_id"`
	ActivityName string          `json:"activity_name"`
	TypeUID      int             `json:"type_uid"`
	TypeName     string          `json:"type_name"`
	Time         int64           `json:"time,omitempty"`
	SeverityID   int             `json:"severity_id"`
	Severity     string          `json:"severity"`
	StatusID     int             `json:"status_id"`
	Status       string          `json:"status"`
	Metadata     ocsfMetadata    `json:"metadata"`
	FindingInfo  ocsfFindingInfo `json:"finding_info"`
	Evidences    []ocsfEvidence  `json:"evidences,omitempty"`
	Unmapped     map[string]any  `json:"unmapped,omitempty"`
}

func ocsfSeverity(sev string) (int, string) {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical":
		return 5, "Critical"
	case "high":
		return 4, "High"
	case "medium":
		return 3, "Medium"
	case "low":
		return 2, "Low"
	default:
		return 1, "Informational"
	}
}

// RenderOCSF maps findings to an OCSF 1.3 Detection Finding JSON array
// (class_uid 2004). Unmapped AgentIR fields (rule ID, tags, recommendation,
// event/session IDs, case metadata) are preserved in OCSF extension points.
func RenderOCSF(r Report) (string, error) {
	out := make([]ocsfFinding, 0, len(r.Findings))
	for _, f := range r.Findings {
		sevID, sevName := ocsfSeverity(f.Severity)
		item := ocsfFinding{
			ClassUID: ocsfDetectionUID, ClassName: "Detection Finding",
			CategoryUID: ocsfCategoryUID, CategoryName: "Findings",
			ActivityID: 1, ActivityName: "Create",
			TypeUID: ocsfDetectionUID*100 + 1, TypeName: "Detection Finding: Create",
			SeverityID: sevID, Severity: sevName,
			StatusID: 1, Status: "New",
			Metadata: ocsfMetadata{
				Version: ocsfVersion,
				Product: ocsfProduct{Name: "AgentIR", VendorName: "Amirhosseing", Version: r.Version},
			},
			FindingInfo: ocsfFindingInfo{
				Title: f.Title, Desc: f.Summary, UID: f.ID, Types: []string{"Detection Finding"},
			},
		}
		if ts, err := time.Parse(time.RFC3339, f.Timestamp); err == nil {
			item.Time = ts.UTC().UnixMilli()
		}
		data := map[string]any{
			"summary":   f.Summary,
			"evidence":  f.Evidence,
			"event_ids": f.EventIDs,
		}
		if f.SessionID != "" {
			data["session_id"] = f.SessionID
		}
		if f.Agent != "" {
			data["agent"] = f.Agent
		}
		item.Evidences = []ocsfEvidence{{Data: data}}
		unmapped := map[string]any{"rule_id": f.RuleID}
		if f.Source != "" {
			unmapped["source"] = f.Source
		}
		if f.Timestamp != "" {
			unmapped["source_timestamp"] = f.Timestamp
		}
		if len(f.Tags) > 0 {
			unmapped["tags"] = f.Tags
		}
		if f.Recommendation != "" {
			unmapped["recommendation"] = f.Recommendation
		}
		if r.Case != nil {
			unmapped["case_dir"] = r.Case.CaseDir
			unmapped["case_verified"] = r.Case.Verified
			if r.Case.SignatureVerified {
				unmapped["case_signature_verified"] = true
				if r.Case.Signature != nil {
					unmapped["case_signature_key_id"] = r.Case.Signature.KeyID
				}
			}
		}
		item.Unmapped = unmapped
		out = append(out, item)
	}
	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return "", fmt.Errorf("render OCSF: %w", err)
	}
	return string(b) + "\n", nil
}
