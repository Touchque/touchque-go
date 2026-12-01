package touchque

// OfflineResource is Offline Sign — QR challenge / typed code approvals that
// work with the phone offline (no internet on the device).
type OfflineResource struct {
	http *httpClient
}

func newOfflineResource(http *httpClient) *OfflineResource {
	return &OfflineResource{http: http}
}

// OfflineChallengeOptions holds every POST /offline/challenge field.
type OfflineChallengeOptions struct {
	ExternalUsername string
	Type             string // defaults to "LOGIN"
	// Details: shown on the phone (see LoginRequestOptions.Details). REQUIRED
	// for critical action types.
	Details    []LoginDetail
	ClientIP   string
	UserAgent  string
	TTLSeconds int // 30-300, default 120
	// SkipQRImage: set true to omit the ready-made QR image (QRDataURL comes
	// back empty) when you only need the raw QR text.
	SkipQRImage bool
	// RequestID is the push this QR is a fallback for: once the phone REJECTS
	// it the QR is dead (no new QR is issued, a code for the old one is refused
	// with reason "request_rejected"), and a push with number matching makes the
	// QR show the same number. Always set it when the QR follows a push.
	RequestID string
	// RequireNumberMatch asks for number matching on a standalone QR (implied
	// when RequestID points at a push that has one).
	RequireNumberMatch bool
	// QRFormat "compact" asks for a smaller QR (QR starts with "TQ3:") for
	// terminals and small screens: the same challenge and the same
	// 7-character code, without the location block, so put what the phone
	// should show in Details. Empty means "standard" (TQ2.…).
	QRFormat string
	// IncludeQRTerminal also returns QRTerminal: the QR drawn with Unicode
	// half blocks, ready to print in a terminal.
	IncludeQRTerminal bool

	// The QR is a sign-in like a push: what the page sent and what your system
	// knows, as LoginRequestOptions takes them (DeviceRiskRequestID cut to 64
	// characters; DeviceRiskRequired sends an empty one as "").
	DeviceRiskRequestID string
	DeviceRiskRequired  bool
	DeviceRisk          string
	ClientSignals       string
	SecurityChanges     *SecurityChanges
	Context             map[string]interface{}
	// PasskeyCapable: your page can run a passkey ceremony for this sign-in, so
	// when Touchque's risk check asks for a phishing-resistant approval the QR
	// is refused with passkey_required and your page asks for the passkey;
	// without it, the QR keeps its number matching. Sent only when true.
	PasskeyCapable bool
}

func (o OfflineChallengeOptions) evidence() riskEvidence {
	return riskEvidence{
		DeviceRiskRequestID: o.DeviceRiskRequestID, DeviceRiskRequired: o.DeviceRiskRequired, DeviceRisk: o.DeviceRisk,
		ClientSignals: o.ClientSignals, SecurityChanges: o.SecurityChanges, Context: o.Context,
	}
}

// OfflineChallengeResponse is returned by Challenge.
type OfflineChallengeResponse struct {
	ChallengeID string `json:"challengeId"`
	// QR is the raw challenge text (TQ2.…, or TQ3:… for the compact format —
	// encrypted for the user's phone); draw it as a QR code yourself if you
	// don't use QRDataURL.
	QR string `json:"qr"`
	// QRFormat is the format of QR: "standard" or "compact".
	QRFormat string `json:"qrFormat,omitempty"`
	// QRDataURL is `data:image/png;base64,…`, ready for an <img> src; empty
	// when IncludeQRImage is false.
	QRDataURL string `json:"qrDataUrl"`
	// QRTerminal is the QR drawn with Unicode half blocks, lines separated by
	// "\n", ready to print in a terminal. Only with IncludeQRTerminal (empty
	// when it could not be drawn).
	QRTerminal       string `json:"qrTerminal,omitempty"`
	ExpiresAt        string `json:"expiresAt"`
	ExpiresInSeconds int    `json:"expiresInSeconds"`
	// TotpAvailable is true when the workspace allows the time-based code
	// fallback (no camera).
	TotpAvailable bool `json:"totpAvailable"`
	// ChallengeCode is the number to print under the QR (number matching).
	// Empty when the QR needs no number matching.
	ChallengeCode string `json:"challengeCode,omitempty"`
	// CaseCode is the "Why?" case code of this decision (K7P-2QX), as on Login.Request.
	CaseCode string `json:"caseCode,omitempty"`
	// Reasons say why number matching is needed (a fixed list, never a score);
	// empty when it is not.
	Reasons []RiskReason `json:"reasons,omitempty"`
	// RiskLevel is how risky the risk engine found it (see RiskLevelLow).
	RiskLevel string `json:"riskLevel,omitempty"`
}

// Challenge issues an offline QR challenge. Refusals are an *APIError: 403
// passkey_required (Reason "action" or "risk"), phone_not_attested or blocked
// (Reason "action"), and 503 risk_unavailable (errors.Is ErrRiskUnavailable).
func (o *OfflineResource) Challenge(opts OfflineChallengeOptions) (*OfflineChallengeResponse, error) {
	loginType := opts.Type
	if loginType == "" {
		loginType = "LOGIN"
	}
	body := map[string]interface{}{"externalUsername": opts.ExternalUsername, "type": loginType}
	if len(opts.Details) > 0 {
		body["details"] = opts.Details
	}
	if opts.ClientIP != "" {
		body["clientIp"] = opts.ClientIP
	}
	if opts.UserAgent != "" {
		body["userAgent"] = opts.UserAgent
	}
	if opts.TTLSeconds > 0 {
		body["ttlSeconds"] = opts.TTLSeconds
	}
	if opts.SkipQRImage {
		body["includeQrImage"] = false
	}
	if opts.RequestID != "" {
		body["requestId"] = opts.RequestID
	}
	if opts.RequireNumberMatch {
		body["requireNumberMatch"] = true
	}
	if opts.QRFormat != "" {
		body["qrFormat"] = opts.QRFormat
	}
	if opts.IncludeQRTerminal {
		body["includeQrTerminal"] = true
	}
	opts.evidence().addTo(body)
	if opts.PasskeyCapable {
		body["passkeyCapable"] = true
	}
	res, err := o.http.post("/offline/challenge", body)
	if err != nil {
		return nil, err
	}
	resp := &OfflineChallengeResponse{}
	if v, ok := res["challengeId"].(string); ok {
		resp.ChallengeID = v
	}
	if v, ok := res["qr"].(string); ok {
		resp.QR = v
	}
	if v, ok := res["qrFormat"].(string); ok {
		resp.QRFormat = v
	}
	if v, ok := res["qrDataUrl"].(string); ok {
		resp.QRDataURL = v
	}
	if v, ok := res["qrTerminal"].(string); ok {
		resp.QRTerminal = v
	}
	if v, ok := res["expiresAt"].(string); ok {
		resp.ExpiresAt = v
	}
	if v, ok := res["expiresInSeconds"].(float64); ok {
		resp.ExpiresInSeconds = int(v)
	}
	if v, ok := res["totpAvailable"].(bool); ok {
		resp.TotpAvailable = v
	}
	if v, ok := res["challengeCode"].(string); ok {
		resp.ChallengeCode = v
	}
	resp.CaseCode, _ = res["caseCode"].(string)
	resp.Reasons = parseRiskReasons(res["reasons"])
	resp.RiskLevel, _ = res["riskLevel"].(string)
	return resp, nil
}

// OfflineVerifyResult is common to Verify and VerifyTotp: never an error for
// a wrong/expired/used code — check Approved. Reason is one of invalid_code |
// locked | expired | used | unknown_challenge | request_rejected | too_many_failures |
// device_not_enrolled | passkey_required | phone_not_attested | blocked. For the
// last three, Detail says what lay behind it when the API names it ("action":
// one of your Touchque Actions, "risk": the risk check) and CaseCode is the
// refusal's case code. A 503 risk_unavailable is an error (errors.Is
// ErrRiskUnavailable), never a result.
type OfflineVerifyResult struct {
	Approved         bool   `json:"approved"`
	Reason           string `json:"reason,omitempty"`
	Detail           string `json:"detail,omitempty"`
	AttemptsLeft     int    `json:"attemptsLeft,omitempty"`
	ChallengeID      string `json:"challengeId,omitempty"`
	ExternalUsername string `json:"externalUsername,omitempty"`
	Type             string `json:"type,omitempty"`
	// CaseCode is the "Why?" case code of this decision (K7P-2QX), to show the user.
	CaseCode string `json:"caseCode,omitempty"`
	// Reasons say why the risk check asked for more (a fixed list, never a
	// score); empty when it did not.
	Reasons []RiskReason `json:"reasons,omitempty"`
	// RiskLevel is how risky the risk engine found it (see RiskLevelLow).
	RiskLevel string `json:"riskLevel,omitempty"`
}

// offlineRefusalCodes are refusals in the API's error shape ({code, reason}):
// the code is the result's Reason, and the API's reason ("action", "risk") its Detail.
var offlineRefusalCodes = map[string]bool{ErrorCodePasskeyRequired: true, ErrorCodePhoneNotAttested: true, ErrorCodeBlocked: true}

// Verify checks the 7-character code shown on the phone.
func (o *OfflineResource) Verify(challengeID, code string) (*OfflineVerifyResult, error) {
	return o.notApprovedAsResult(func() (map[string]interface{}, error) {
		return o.http.post("/offline/verify", map[string]interface{}{"challengeId": challengeID, "code": code})
	})
}

// VerifyTotp checks the rolling time-based code (no QR scan needed). Refused
// for critical action types. VerifyTotpWithOptions also takes the page's
// evidence.
func (o *OfflineResource) VerifyTotp(externalUsername, code, loginType, clientIP string) (*OfflineVerifyResult, error) {
	return o.VerifyTotpFor(externalUsername, code, loginType, clientIP, "")
}

// VerifyTotpFor is VerifyTotp for a sign-in that started with a push: requestID
// is that push, and a code is refused (reason "request_rejected") once the phone
// rejected it.
func (o *OfflineResource) VerifyTotpFor(externalUsername, code, loginType, clientIP, requestID string) (*OfflineVerifyResult, error) {
	return o.VerifyTotpWithOptions(OfflineTotpVerifyOptions{ExternalUsername: externalUsername, Code: code, Type: loginType, ClientIP: clientIP, RequestID: requestID})
}

// OfflineTotpVerifyOptions holds every POST /offline/totp/verify field.
type OfflineTotpVerifyOptions struct {
	ExternalUsername string
	Code             string
	// Type is the action the code is for (defaults to "LOGIN"); critical actions are refused.
	Type      string
	ClientIP  string
	UserAgent string
	// RequestID is the push this sign-in belongs to: a code is refused
	// (reason "request_rejected") once the phone rejected it.
	RequestID string

	// The code is a sign-in like a push: what the page sent and what your
	// system knows, as LoginRequestOptions takes them (DeviceRiskRequestID cut
	// to 64 characters; DeviceRiskRequired sends an empty one as "").
	DeviceRiskRequestID string
	DeviceRiskRequired  bool
	DeviceRisk          string
	ClientSignals       string
	SecurityChanges     *SecurityChanges
	Context             map[string]interface{}
	// PasskeyCapable: your page can run a passkey ceremony for this sign-in
	// (see OfflineChallengeOptions.PasskeyCapable). Sent only when true.
	PasskeyCapable bool
}

// VerifyTotpWithOptions checks the rolling time-based code with every option.
// Like Challenge, it takes the end user's UserAgent and the page's evidence
// and answers CaseCode, Reasons and RiskLevel. A refusal is a result with
// Reason (passkey_required with Detail "action" or "risk",
// phone_not_attested, blocked); a 503 risk_unavailable is an error that
// errors.Is matches to ErrRiskUnavailable.
func (o *OfflineResource) VerifyTotpWithOptions(opts OfflineTotpVerifyOptions) (*OfflineVerifyResult, error) {
	loginType := opts.Type
	if loginType == "" {
		loginType = "LOGIN"
	}
	body := map[string]interface{}{"externalUsername": opts.ExternalUsername, "code": opts.Code, "type": loginType}
	if opts.ClientIP != "" {
		body["clientIp"] = opts.ClientIP
	}
	if opts.UserAgent != "" {
		body["userAgent"] = opts.UserAgent
	}
	if opts.RequestID != "" {
		body["requestId"] = opts.RequestID
	}
	riskEvidence{
		DeviceRiskRequestID: opts.DeviceRiskRequestID, DeviceRiskRequired: opts.DeviceRiskRequired, DeviceRisk: opts.DeviceRisk,
		ClientSignals: opts.ClientSignals, SecurityChanges: opts.SecurityChanges, Context: opts.Context,
	}.addTo(body)
	if opts.PasskeyCapable {
		body["passkeyCapable"] = true
	}
	return o.notApprovedAsResult(func() (map[string]interface{}, error) {
		return o.http.post("/offline/totp/verify", body)
	})
}

func (o *OfflineResource) notApprovedAsResult(call func() (map[string]interface{}, error)) (*OfflineVerifyResult, error) {
	res, err := call()
	if err != nil {
		if apiErr, ok := err.(*APIError); ok && apiErr.StatusCode < 500 {
			r := &OfflineVerifyResult{Approved: false, AttemptsLeft: apiErr.AttemptsLeft, CaseCode: apiErr.CaseCode}
			if offlineRefusalCodes[apiErr.Code] {
				// A refusal in the API's {code, reason} shape: the code is the
				// reason, and the API's reason ("action", "risk") says what lay behind it.
				r.Reason = apiErr.Code
				if apiErr.Reason != apiErr.Code {
					r.Detail = apiErr.Reason
				}
			} else if apiErr.Reason != "" {
				r.Reason = apiErr.Reason
			} else if apiErr.Code != "" {
				r.Reason = apiErr.Code
			} else if e, ok := apiErr.Data["error"].(string); ok {
				r.Reason = e
			}
			// POST /offline/totp/verify names what refused the code in blockedBy.
			if b, ok := apiErr.Data["blockedBy"].(string); ok && b != "" {
				r.Detail = b
			}
			return r, nil
		}
		return nil, err
	}
	resp := &OfflineVerifyResult{}
	if v, ok := res["approved"].(bool); ok {
		resp.Approved = v
	}
	if v, ok := res["challengeId"].(string); ok {
		resp.ChallengeID = v
	}
	if v, ok := res["externalUsername"].(string); ok {
		resp.ExternalUsername = v
	}
	if v, ok := res["type"].(string); ok {
		resp.Type = v
	}
	resp.CaseCode, _ = res["caseCode"].(string)
	resp.Reasons = parseRiskReasons(res["reasons"])
	resp.RiskLevel, _ = res["riskLevel"].(string)
	return resp, nil
}
