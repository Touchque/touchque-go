package touchque

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"
)

// StepState is the state a headless approval is in.
type StepState string

const (
	StepWaiting         StepState = "waiting" // push sent — show Number (if any) and wait
	StepApproved        StepState = "approved"
	StepRejected        StepState = "rejected"
	StepExpired         StepState = "expired"
	StepEnroll          StepState = "enroll"           // no phone linked yet — show Enroll.QRCodeDataURL
	StepPasskeyRequired StepState = "passkey_required" // policy: approve with a passkey (browser ceremony)
	StepOffline         StepState = "offline"          // offline approval started — show Offline.QRDataURL, ask for the code
	StepBlocked         StepState = "blocked"          // refused by policy / risk / action disabled — see Reason
	StepFrozen          StepState = "frozen"           // too many rejections — see RetryAfter
	StepRateLimited     StepState = "rate_limited"     // too many requests — see RetryAfter
)

// Step is what a headless approval currently looks like — safe to
// json.Marshal and send to the browser. It never contains API secrets.
type Step struct {
	State     StepState     `json:"state"`
	RequestID string        `json:"requestId,omitempty"`
	Number    string        `json:"number,omitempty"`
	ExpiresAt string        `json:"expiresAt,omitempty"`
	Details   []LoginDetail `json:"details,omitempty"`
	Enroll    *EnrollStep   `json:"enroll,omitempty"`
	Offline   *OfflineStep  `json:"offline,omitempty"`
	Reason    string        `json:"reason,omitempty"`
	// CaseCode is the "Why?" case code of this decision (K7P-2QX): show it
	// with the step ("Tell your support team: K7P-2QX"). Safe for the browser.
	CaseCode string `json:"caseCode,omitempty"`
	// Reasons say why number matching, a passkey or a refusal (plain English,
	// a fixed list, never a score).
	Reasons    []RiskReason `json:"reasons,omitempty"`
	RetryAfter int          `json:"retryAfter,omitempty"`
	Assurance  *Assurance   `json:"assurance,omitempty"`
	// TelemetryToken is set only when the workspace collects behavioural
	// signals: it lets the browser post them for this one request
	// (@touchque/web does it when given `telemetry`). Not a credential.
	TelemetryToken string `json:"telemetryToken,omitempty"`
	// Canary (Mirror Alarm): the page showing this step loads it and beacons to
	// it (@touchque/web does it), so a phishing proxy in front of your site is
	// caught. Only on the first waiting step.
	Canary *Canary `json:"canary,omitempty"`
}

// EnrollStep is shown when the user has not linked a phone yet.
type EnrollStep struct {
	QRCodeDataURL string   `json:"qrCodeDataUrl,omitempty"`
	RecoveryCodes []string `json:"recoveryCodes,omitempty"`
	// ExpiresAt is when the QR stops working (ISO 8601). Until about 15 s
	// before it, the guard's polls answer {state: "enroll", expiresAt} without
	// Enroll: keep showing this QR. Then a poll brings a new QR with new
	// recovery codes, and the old QR and the old codes stop working.
	ExpiresAt string `json:"expiresAt,omitempty"`
}

// OfflineStep is shown while the user types the code from an offline challenge.
type OfflineStep struct {
	ChallengeID   string `json:"challengeId,omitempty"`
	QRDataURL     string `json:"qrDataUrl,omitempty"`
	ExpiresAt     string `json:"expiresAt,omitempty"`
	TotpAvailable bool   `json:"totpAvailable,omitempty"`
	AttemptsLeft  int    `json:"attemptsLeft,omitempty"`
	// ChallengeCode is the number to print under the QR when number matching
	// applies: the phone offers it among two decoys and the user taps the match.
	ChallengeCode string `json:"challengeCode,omitempty"`
}

// Approval is a request that was approved and consumed exactly once.
type Approval struct {
	RequestID     string      `json:"requestId"`
	User          string      `json:"user"`
	Action        string      `json:"action"`
	Assurance     *Assurance  `json:"assurance,omitempty"`
	ConfirmedVia  string      `json:"confirmedVia,omitempty"`
	ApprovalProof interface{} `json:"approvalProof,omitempty"`
	// Vishing Shield: Provisional means approved during a call. Let the user
	// in, but treat the session as limited: Touchque refuses their critical
	// actions until the phone re-confirms (EventApprovalReconfirmed), and
	// EventApprovalRevoked means end it.
	ShieldFields
	// Reasons is set on silent sign-ins only (Assurance.Method "silent",
	// ConfirmedVia "SILENT", RequestID "silent"): nothing was sent to the
	// phone, and these say why Touchque let this known browser in.
	Reasons []RiskReason `json:"reasons,omitempty"`
}

// StartOptions configures Start.
type StartOptions struct {
	// Details: shown on the phone and bound to the approval. Build it from server-side state.
	Details []LoginDetail
	// ReferenceID: your own transaction id, bound to the approval.
	ReferenceID string
	// IP / UserAgent: the end user's — shown on the phone, with the push or
	// as where a first-time QR was asked for.
	IP        string
	UserAgent string
	// NoEnroll: set true to get Step{State: StepEnroll, Reason:
	// "enrollment_off"} (no QR) instead of issuing one, when the user has no
	// linked phone.
	NoEnroll bool
	// BrowserProof (silent sign-ins): the browser's device-bound key proof
	// (X-Touchque-Browser), passed through untouched. Once the user approves,
	// Touchque knows this browser.
	BrowserProof string
	// Context is for your Touchque Actions only (event.context). Never shown on the phone.
	Context map[string]interface{}
	// DeviceRiskRequestID: the page's Device risk identification, as it came
	// (touchque_request_id or X-Touchque-Device), cut to 64 characters.
	// DeviceRiskRequired sends an empty one as "": the page should have
	// carried one and did not.
	DeviceRiskRequestID string
	DeviceRiskRequired  bool
	// ParentCorrelationID: the silent check (or passkey step-up) this push
	// follows: its CorrelationID.
	ParentCorrelationID string
	// PasskeyCapable: your page can run the passkey step (StepPasskeyRequired)
	// for this request.
	PasskeyCapable bool
}

// normalizeDetails matches the API's own normalization: nil in, nil out.
func normalizeDetails(details []LoginDetail) []LoginDetail {
	if len(details) == 0 {
		return nil
	}
	out := make([]LoginDetail, len(details))
	for i, d := range details {
		out[i] = LoginDetail{Label: strings.TrimSpace(d.Label), Value: strings.TrimSpace(d.Value)}
	}
	return out
}

// NormalizeDetails trims each label and value the way the API does (nil in,
// nil out): the details a guard token and an approval are bound to.
func NormalizeDetails(details []LoginDetail) []LoginDetail { return normalizeDetails(details) }

func detailsDigest(details []LoginDetail) string {
	norm := normalizeDetails(details)
	if len(norm) == 0 {
		return ""
	}
	parts := make([]string, len(norm))
	for i, d := range norm {
		parts[i] = d.Label + "\x1f" + d.Value
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x1e")))
	return hex.EncodeToString(sum[:])
}

// Start starts an approval for action — never waits. When the risk check gave
// no verdict and the workspace refuses then, it returns the 503 *APIError that
// matches ErrRiskUnavailable (Retryable, RetryAfter, CaseCode); the guards
// answer it as 503 unavailable with retryAfter.
func (c *Client) Start(action, user string, opts StartOptions) (*Step, error) {
	if user == "" {
		return nil, &ConfigError{Message: "touchque: Start() needs the user id"}
	}
	norm := normalizeDetails(opts.Details)
	res, err := c.Login.RequestWithOptions(LoginRequestOptions{
		ExternalUsername: user, Type: action, ReferenceID: opts.ReferenceID,
		ClientIP: opts.IP, UserAgent: opts.UserAgent, Details: norm, BrowserProof: opts.BrowserProof,
		Context:             opts.Context,
		DeviceRiskRequestID: opts.DeviceRiskRequestID, DeviceRiskRequired: opts.DeviceRiskRequired,
		ParentCorrelationID: opts.ParentCorrelationID, PasskeyCapable: opts.PasskeyCapable,
	})
	if err == nil {
		var canary *Canary
		if res.Canary != nil && res.Canary.URL != "" {
			canary = &Canary{URL: res.Canary.URL}
		}
		if res.RequiresPasskey {
			return &Step{State: StepPasskeyRequired, RequestID: res.RequestID, ExpiresAt: res.ExpiresAt, Details: norm, Canary: canary,
				CaseCode: res.CaseCode, Reasons: res.Reasons}, nil
		}
		return &Step{State: StepWaiting, RequestID: res.RequestID, Number: res.ChallengeCode, ExpiresAt: res.ExpiresAt, Details: norm, TelemetryToken: res.TelemetryToken, Canary: canary,
			CaseCode: res.CaseCode, Reasons: res.Reasons}, nil
	}

	apiErr, ok := err.(*APIError)
	if !ok {
		return nil, err
	}
	switch {
	case apiErr.StatusCode == 404 && (apiErr.Code == "device_not_linked" || strings.Contains(strings.ToLower(apiErr.Message), "linked device")):
		if opts.NoEnroll {
			// No phone, and this guard may not show a QR: say so, so the page stops polling.
			return &Step{State: StepEnroll, Reason: "enrollment_off"}, nil
		}
		return enrollStep(c, user, opts.IP, opts.UserAgent)
	case apiErr.StatusCode == 423:
		return &Step{State: StepFrozen, RetryAfter: apiErr.RetryAfter, CaseCode: apiErr.CaseCode}, nil
	case apiErr.StatusCode == 429:
		return &Step{State: StepRateLimited, RetryAfter: apiErr.RetryAfter, CaseCode: apiErr.CaseCode}, nil
	case apiErr.StatusCode == 400 && (apiErr.Code == "unknown_action" || strings.Contains(strings.ToLower(apiErr.Message), "invalid action type")):
		return nil, &ConfigError{Message: "touchque: unknown action \"" + action + "\". Create it once with client.ActionTypes.Define(\"" + action + "\", ...) or in the Dashboard (Action Types)."}
	case apiErr.StatusCode == 403:
		reason := apiErr.Reason
		if reason == "" && (apiErr.Code == "passkey_not_registered" || dataError(apiErr) == "phishing_resistant_required") {
			reason = "passkey_not_registered"
		}
		if reason == "" && apiErr.Code == "action_disabled" {
			reason = "action_disabled"
		}
		if reason == "" {
			reason = apiErr.Code
		}
		if reason == "" {
			reason = "blocked"
		}
		return &Step{State: StepBlocked, Reason: reason, CaseCode: apiErr.CaseCode}, nil
	}
	return nil, err
}

func dataError(err *APIError) string {
	if err.Data == nil {
		return ""
	}
	if v, ok := err.Data["error"].(string); ok {
		return v
	}
	return ""
}

// enrollStep issues a first-time-linking QR, with the end user's ip and
// userAgent (as on the push) for the setup context the phone shows. Never
// unlinks a phone: a secret is only re-issued when the account is confirmed
// NOT linked.
func enrollStep(c *Client, user, ip, userAgent string) (*Step, error) {
	gen, err := c.Auth.GenerateSecretWithOptions(GenerateSecretOptions{ExternalUsername: user, ClientIP: ip, UserAgent: userAgent})
	if err == nil {
		return enrollQR(gen.QRCodeDataURL, gen.RecoveryCodes, gen.ExpiresAt, gen.TTLMs), nil
	}
	apiErr, ok := err.(*APIError)
	if !ok || apiErr.StatusCode != 409 {
		return nil, err
	}
	current, cerr := c.Auth.GetUser(user)
	if cerr == nil && (current.Used || current.DeviceID != "") {
		return &Step{State: StepEnroll, Reason: "already_linked"}, nil
	}
	reset, err := c.Auth.ResetSecretWithOptions(ResetSecretOptions{ExternalUsername: user, ClientIP: ip, UserAgent: userAgent})
	if err != nil {
		return nil, err
	}
	return enrollQR(reset.QRCodeDataURL, reset.RecoveryCodes, reset.ExpiresAt, reset.TTLMs), nil
}

// enrollQR is the first-time QR step. Its ExpiresAt is the API's expiresAt
// when it is ISO 8601, else now + ttlMs when positive, else empty; the guard
// binds it to its token (claim Ee), so polls keep this QR instead of making
// a new one.
func enrollQR(qr string, recoveryCodes []string, expiresAt string, ttlMs int) *Step {
	if _, ok := isoMs(expiresAt); !ok {
		expiresAt = ""
		if ttlMs > 0 {
			expiresAt = isoFromMs(nowMs() + int64(ttlMs))
		}
	}
	return &Step{State: StepEnroll, Enroll: &EnrollStep{QRCodeDataURL: qr, RecoveryCodes: recoveryCodes, ExpiresAt: expiresAt}}
}

// isoMs reads an ISO 8601 date-time (no zone means UTC) as ms since the epoch.
func isoMs(s string) (int64, bool) {
	if s == "" {
		return 0, false
	}
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UnixMilli(), true
		}
	}
	return 0, false
}

// isoFromMs writes ms since the epoch as ISO 8601 in UTC, like JavaScript's toISOString().
func isoFromMs(ms int64) string {
	return time.UnixMilli(ms).UTC().Format("2006-01-02T15:04:05.000Z")
}

var stepStateMap = map[string]StepState{
	"PENDING": StepWaiting, "CONFIRMED": StepApproved, "REJECTED": StepRejected, "EXPIRED": StepExpired,
}

// Check reports where a started approval is now, with the request's live
// ExpiresAt when the API gives it (a Vishing Shield escalation to a passkey
// extends it).
func (c *Client) Check(requestID string) (*Step, error) {
	s, err := c.Login.Status(requestID)
	if err != nil {
		return nil, err
	}
	state := stepStateMap[s.Status]
	if state == "" {
		state = StepWaiting
	}
	if s.Status == "PENDING" && s.RequiresPasskey {
		state = StepPasskeyRequired
	}
	step := &Step{State: state, RequestID: requestID, ExpiresAt: s.ExpiresAt}
	if state == StepApproved && s.Assurance != nil {
		step.Assurance = s.Assurance
	}
	return step, nil
}

// CompleteExpect is what Complete checks the approval is for.
type CompleteExpect struct {
	Details     []LoginDetail
	ReferenceID string
}

// Complete uses an approved request exactly once, after checking it is for
// this user, action and transaction. Call it right before doing the
// protected thing.
func (c *Client) Complete(requestID, user, action string, expect CompleteExpect) (*Approval, error) {
	res, err := c.Login.Consume(requestID)
	if err != nil {
		return nil, err
	}
	sameUser := strings.EqualFold(res.ExternalUsername, user)
	sameDetails := detailsDigest(expect.Details) == detailsDigest(res.Details)
	sameRef := res.ReferenceID == expect.ReferenceID
	if !sameUser || res.Type != action || !sameDetails || !sameRef {
		return nil, &ConfigError{Message: "touchque: this approval is for a different user, action or transaction."}
	}
	return &Approval{
		RequestID: requestID, User: res.ExternalUsername, Action: res.Type,
		Assurance: res.Assurance, ConfirmedVia: res.ConfirmedVia, ApprovalProof: res.ApprovalProof,
		ShieldFields: res.ShieldFields,
	}, nil
}

// ── Guard token ──────────────────────────────────────────────────────────
// The browser echoes this back while it waits. It is signed with a key
// derived from the API secret and binds the approval to one user, action and
// transaction, so it cannot be replayed for another user, amount or route.

// GuardTokenClaims are what a guard token carries (SignGuardToken /
// VerifyGuardToken): the user, action, details and reference id it is bound
// to, the step it was issued for and the request behind it.
type GuardTokenClaims struct {
	U   string `json:"u"`             // user
	A   string `json:"a"`             // action
	D   string `json:"d"`             // details digest (DetailsDigest)
	R   string `json:"r"`             // reference id
	St  string `json:"st"`            // step state (StepWaiting …)
	Rid string `json:"rid,omitempty"` // request id
	N   string `json:"n,omitempty"`   // matching number
	Oc  string `json:"oc,omitempty"`  // offline challenge id
	Cc  string `json:"cc,omitempty"`  // "Why?" case code, shown while waiting
	Ee  int64  `json:"ee,omitempty"`  // the first-time QR's expiry, ms since the epoch (enroll steps)
	Rx  int64  `json:"rx,omitempty"`  // the request's expiry, ms since the epoch (waiting / passkey_required steps)
	Exp int64  `json:"exp"`           // expiry, ms since the epoch
}

// guardClaims is the guard's own name for GuardTokenClaims.
type guardClaims = GuardTokenClaims

func nowMs() int64 { return time.Now().UnixMilli() }

func tokenKey(apiSecret string) []byte {
	mac := hmac.New(sha256.New, []byte(apiSecret))
	mac.Write([]byte("touchque-guard-token-v1"))
	return mac.Sum(nil)
}

func b64u(b []byte) string {
	return strings.TrimRight(base64.URLEncoding.EncodeToString(b), "=")
}

func fromB64u(s string) ([]byte, error) {
	if m := len(s) % 4; m != 0 {
		s += strings.Repeat("=", 4-m)
	}
	return base64.URLEncoding.DecodeString(s)
}

func signGuardToken(apiSecret string, claims guardClaims) string {
	body, _ := json.Marshal(claims)
	bodyB64 := b64u(body)
	mac := hmac.New(sha256.New, tokenKey(apiSecret))
	mac.Write([]byte(bodyB64))
	return "v1." + bodyB64 + "." + b64u(mac.Sum(nil))
}

func verifyGuardToken(apiSecret, token string) *guardClaims {
	if token == "" || len(token) > 4096 {
		return nil
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] != "v1" {
		return nil
	}
	mac := hmac.New(sha256.New, tokenKey(apiSecret))
	mac.Write([]byte(parts[1]))
	expected := b64u(mac.Sum(nil))
	if !hmac.Equal([]byte(expected), []byte(parts[2])) {
		return nil
	}
	raw, err := fromB64u(parts[1])
	if err != nil {
		return nil
	}
	var claims guardClaims
	if err := json.Unmarshal(raw, &claims); err != nil {
		return nil
	}
	if claims.Exp < time.Now().UnixMilli() {
		return nil
	}
	return &claims
}

// SignGuardToken signs claims into a guard token ("v1.<body>.<mac>") with a
// key derived from apiSecret, for a guard you build yourself (RunGuard and
// Require issue their own). Set Exp: RunGuard's tokens live 10 minutes.
func SignGuardToken(apiSecret string, claims GuardTokenClaims) string {
	return signGuardToken(apiSecret, claims)
}

// VerifyGuardToken returns the claims of a guard token signed with apiSecret,
// or nil when it is malformed, signed with another key or expired. Compare U,
// A, D and R with the current request before you trust it.
func VerifyGuardToken(apiSecret, token string) *GuardTokenClaims {
	return verifyGuardToken(apiSecret, token)
}
