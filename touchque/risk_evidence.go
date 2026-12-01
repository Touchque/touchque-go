package touchque

// The end user's evidence that every assessing call sends the same way: Login.RequestWithOptions,
// Risk.Check, the offline QR and code, passkey sign-in and Recovery.Start.

// deviceRiskRequestIDMax is the longest Device risk identification Touchque reads (a dre_ id is
// 26 characters).
const deviceRiskRequestIDMax = 64

// deviceRiskRequestIDOf is the page's Device risk identification as it goes to the API: a
// non-empty id cut to 64 characters (never inside a UTF-8 sequence), or "" when the page runs the
// tag (required) and carried none: device_identification_missing, measured only. ok is false when
// it is left out: an empty id on a page without the tag.
func deviceRiskRequestIDOf(id string, required bool) (string, bool) {
	if id == "" {
		return "", required
	}
	n := 0
	for i := range id {
		if n == deviceRiskRequestIDMax {
			return id[:i], true
		}
		n++
	}
	return id, true
}

// riskEvidence holds the evidence fields of one request body; each goes only when given.
type riskEvidence struct {
	DeviceRiskRequestID string
	DeviceRiskRequired  bool
	DeviceRisk          string
	ClientSignals       string
	SecurityChanges     *SecurityChanges
	Context             map[string]interface{}
}

func (e riskEvidence) addTo(body map[string]interface{}) {
	if e.ClientSignals != "" {
		body["clientSignals"] = e.ClientSignals
	}
	if e.DeviceRisk != "" {
		body["deviceRisk"] = e.DeviceRisk
	}
	if id, ok := deviceRiskRequestIDOf(e.DeviceRiskRequestID, e.DeviceRiskRequired); ok {
		body["deviceRiskRequestId"] = id
	}
	if len(e.Context) > 0 {
		body["context"] = e.Context
	}
	if changes := securityChangesBody(e.SecurityChanges); len(changes) > 0 {
		body["securityChanges"] = changes
	}
}

// parseRiskReasons reads an answer's reasons; entries without a string code are dropped.
func parseRiskReasons(raw interface{}) []RiskReason {
	list, ok := raw.([]interface{})
	if !ok {
		return nil
	}
	var out []RiskReason
	for _, item := range list {
		m, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		code, ok := m["code"].(string)
		if !ok {
			continue
		}
		text, _ := m["text"].(string)
		action, _ := m["action"].(string)
		out = append(out, RiskReason{Code: code, Text: text, Action: action})
	}
	return out
}
