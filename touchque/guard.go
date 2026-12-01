package touchque

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
)

// Guard header names the browser sends back while it waits.
const (
	GuardTokenHeader    = "X-Touchque-Token"
	GuardOfflineHeader  = "X-Touchque-Offline"
	GuardCodeHeader     = "X-Touchque-Code"
	GuardCodeTypeHeader = "X-Touchque-Code-Type"
	// GuardBrowserHeader carries the browser's device-bound key proof
	// (silent sign-ins). Require and the relay read it only when their
	// SilentSignIn option is on.
	GuardBrowserHeader = "X-Touchque-Browser"
	// GuardDeviceHeader carries the page's Device risk identification
	// (@touchque/web sends it). Adapters that have the parsed body read its
	// DeviceRiskField first.
	GuardDeviceHeader = "X-Touchque-Device"
)

// DeviceRiskField is the form or JSON field the Device risk tag fills with the
// page's identification.
const DeviceRiskField = "touchque_request_id"

// maxBrowserProof: a real proof is a few hundred characters; anything far
// larger is not one and is neither checked nor passed on.
const maxBrowserProof = 4096

var guardStatus = map[StepState]int{
	StepWaiting: 202, StepEnroll: 202, StepPasskeyRequired: 202, StepOffline: 202,
	StepApproved: 200, StepRejected: 403, StepBlocked: 403, StepExpired: 408, StepFrozen: 423, StepRateLimited: 429,
}

// GuardInput is what RunGuard needs from the current request — the same
// shape http_middleware.go's Require builds from a *http.Request.
type GuardInput struct {
	User string
	// NoEnroll: never issue a first-time linking QR (and recovery codes) for a
	// user without a phone. Set it whenever User is not proven by your own
	// sign-in, e.g. a typed username before the password step: the QR would
	// let anyone link their own phone to that account. Such a user gets 202
	// {"touchque": {"state": "enroll", "reason": "enrollment_off"}}: stop polling.
	NoEnroll    bool
	Action      string
	Details     []LoginDetail
	ReferenceID string
	IP          string
	UserAgent   string
	Token       string
	Offline     bool
	Code        string
	CodeType    string
	// BrowserProof (silent sign-ins): the browser's device-bound key proof
	// (X-Touchque-Browser), passed through untouched. Attached to the push,
	// so its approval makes the browser known.
	BrowserProof string
	// SilentSignIn (default off): a new attempt that carries BrowserProof
	// first asks Touchque (Risk.Check); when it answers prompt: false the
	// guard approves at once, with no push (Assurance.Method "silent",
	// ConfirmedVia "SILENT", RequestID "silent", Reasons). Otherwise, and on
	// any error, the usual push starts.
	SilentSignIn bool
	// SilentSignInMaxAgeSeconds is your own limit on how long ago the last
	// phone approval in this browser may be (0 = always ask). nil leaves it
	// to Touchque, which never goes beyond its own limit (7 days).
	SilentSignInMaxAgeSeconds *int
	// Context is for your Touchque Actions only (event.context). Never shown on the phone.
	Context map[string]interface{}
	// DeviceRisk is the page's Device risk identification, as it came: the
	// tag's touchque_request_id field or the X-Touchque-Device header. A new
	// attempt sends it as deviceRiskRequestId on the push and on the silent
	// check; polls start nothing and send nothing. The push after a silent
	// check that asked names the check's CorrelationID as its
	// ParentCorrelationID.
	DeviceRisk string
	// DeviceRiskRequired: the page carries (or should carry) the Device risk
	// tag, so an empty DeviceRisk is sent as "": the page should have carried
	// an identification and did not (device_identification_missing, measured
	// only). False: an empty DeviceRisk is left out (the page has no tag).
	DeviceRiskRequired bool
	// PasskeyCapable: your page can run the passkey step (StepPasskeyRequired,
	// e.g. @touchque/web with the relay mounted). Sent as passkeyCapable: when
	// Touchque's risk check asks for a phishing-resistant approval and the
	// user has a passkey, the step is the passkey instead of a push.
	PasskeyCapable bool
	// BeforeStart is for a rate limit in front of the guard. It is called at
	// most once, only for a first-time-QR token (an enroll step with its
	// expiry), right before the guard starts anything instead of keeping the
	// QR: a silent check or a push now that the phone is linked, or a new QR
	// (the old one expired, is about to, or is gone). Return a result to
	// answer it instead (your 429), or nil to go on. The relay charges its
	// per-user limit here, as for a fresh attempt.
	BeforeStart func() *GuardResult
}

// GuardError is the machine-readable error alongside a refusal's body.
type GuardError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// GuardBody is the JSON sent to the browser for every response except a
// successful approval.
type GuardBody struct {
	Touchque Step        `json:"touchque"`
	Token    string      `json:"token,omitempty"`
	Error    *GuardError `json:"error,omitempty"`
}

// GuardResult is the outcome of one RunGuard call: either Approved is set
// (run the protected action) or Body/Status describe what to send instead
// (WriteGuardResult sends them).
type GuardResult struct {
	Approved *Approval
	Status   int
	Body     *GuardBody

	// logger is where WriteGuardResult reports an ErrorBody that failed: the
	// client's Config.Logger (Require's Logger for Require's answers).
	logger *slog.Logger
}

const tokenTTLMs = 10 * 60 * 1000

// enrollQRMarginMs: a first-time QR this close to its expiry is not kept; the
// next poll shows a new one.
const enrollQRMarginMs = 15 * 1000

// isStatusPoll reports whether this request only polls an approval that is
// already on its way: a valid token bound to this user/action/details, still
// waiting (or showing the first-time QR while it is up: more than 15 s before
// its expiry), and no offline switch or typed code. Relays do not count it
// against the per-user push limit (with a 1.5 s poll the 6th poll was refused
// after 7.5 s). The poll that renews an expiring QR, and a replayed old token,
// still count; a first-time-QR poll that starts something after all (the
// phone got linked, the QR expired meanwhile) is charged through
// GuardInput.BeforeStart, so only pure link-state reads stay free. A nil c
// is the default client (see RunGuard): false while it cannot be built.
func isStatusPoll(c *Client, in GuardInput) bool {
	if in.User == "" || in.Token == "" || in.Offline || in.Code != "" {
		return false
	}
	if c == nil {
		if c = defaultClient.get(nil); c == nil {
			return false
		}
	}
	t := verifyGuardToken(c.apiSecret, in.Token)
	if t == nil || t.U != in.User || t.A != in.Action || t.D != detailsDigest(in.Details) || t.R != in.ReferenceID {
		return false
	}
	if t.St == string(StepEnroll) {
		return t.Ee > 0 && nowMs() < t.Ee-enrollQRMarginMs
	}
	return t.Rid != "" && (t.St == string(StepWaiting) || t.St == string(StepPasskeyRequired) || t.St == string(StepOffline))
}

// IsStatusPoll reports whether in only polls an approval already on its way,
// or keeps the first-time QR (see RunGuard), so a rate limit you put in front
// of RunGuard may let it through; set GuardInput.BeforeStart to charge the
// polls that start something after all. A nil c is the default client, as
// for RunGuard: false while it cannot be built.
func IsStatusPoll(c *Client, in GuardInput) bool { return isStatusPoll(c, in) }

// RunGuard is the step-up guard behind Require and the relay, for a framework
// without an adapter (gin, echo, chi …) or inside your handler, after your own
// checks: build in from the request and its X-Touchque-* headers
// (GuardTokenHeader …), then run the protected action when Approved is set,
// else send the answer with WriteGuardResult (Status, the headers and Body as
// JSON). Same contract as Require; ctx (the request's) cancels the silent
// sign-in check. It never panics for Touchque: API errors answer 503
// unavailable, a missing setup 500 misconfigured.
//
// A nil c is the default client: built from TQ_API_KEY / TQ_API_SECRET /
// TQ_API_URL (New) on first use and shared with Require(nil, …) once built,
// so the environment is read once per process unless SetDefaultClient resets
// it. While it cannot be built, RunGuard answers 500 misconfigured (401
// without a user) and the next call tries again. The default client built
// from the environment logs nothing: SetDefaultClient a client with
// Config.Logger to hear the guard's lines.
func RunGuard(ctx context.Context, c *Client, in GuardInput) GuardResult {
	return runGuardContext(ctx, c, in, nil)
}

// runGuard is the framework-agnostic step-up guard shared by every net/http
// adapter (see Require). Contract, the same in every Touchque server SDK:
//
//	1st request            -> 202 {"touchque": step, "token": ...}   show the step in your UI
//	repeat with the token   -> 202 while waiting, then the protected action runs once
//	refused                 -> 403 / 408 / 423 / 429 {"touchque": {"state": ..., ...}}
//	not set up / API down   -> 500 misconfigured / 503 unavailable
//	                           (with retryAfter and caseCode when the risk check gave no
//	                           verdict and the workspace refuses then: risk_unavailable)
//
// While the first-time QR is up, polls answer {"touchque": {"state": "enroll",
// "expiresAt": ...}} without "enroll": keep showing the QR you have. About
// 15 s before it expires, a poll brings a new QR in enroll.qrCodeDataUrl with
// new recovery codes; the old QR and the old codes stop working.
//
// While a push waits, every poll carries the request's expiresAt in the
// "waiting" / "passkey_required" step: the live one from the status answer
// (a passkey escalation extends it), else the one in the token (claim Rx).
//
// NoEnroll: a user with no phone gets {"state": "enroll", "reason":
// "enrollment_off"} (still 202), never a QR. Stop polling.
func runGuard(c *Client, in GuardInput) GuardResult {
	return runGuardContext(context.Background(), c, in, nil)
}

// runGuardContext is runGuard bound to ctx (the incoming request's): it
// cancels the silent sign-in check, which then falls back to the usual start.
// logger, when not nil, hears the guard's lines instead of the client's
// Config.Logger (Require(nil, …) passes its Logger); the result carries it for
// WriteGuardResult.
func runGuardContext(ctx context.Context, c *Client, in GuardInput, logger *slog.Logger) (res GuardResult) {
	if c == nil {
		c = defaultClient.get(logger) // nil while TQ_API_KEY / TQ_API_SECRET are not set: the next call tries again
	}
	if logger == nil && c != nil {
		logger = c.logger // the default client's too (SetDefaultClient)
	}
	defer func() { res.logger = logger }()
	if in.User == "" {
		return GuardResult{Status: 401, Body: &GuardBody{
			Touchque: Step{State: StepBlocked, Reason: "unauthenticated"},
			Error:    &GuardError{Code: "unauthenticated", Message: "Sign in first."},
		}}
	}
	if c == nil {
		return misconfiguredResult()
	}

	norm := normalizeDetails(in.Details)
	base := guardClaims{U: in.User, A: in.Action, D: detailsDigest(in.Details), R: in.ReferenceID}

	issue := func(step Step, extra guardClaims) GuardResult {
		if len(norm) > 0 && step.Details == nil && step.State != StepBlocked {
			step.Details = norm
		}
		claims := base
		claims.St = string(step.State)
		claims.Rid = step.RequestID
		claims.N = step.Number
		claims.Cc = step.CaseCode
		if step.Offline != nil {
			claims.Oc = step.Offline.ChallengeID
		}
		if step.State == StepEnroll && step.Enroll != nil && step.Enroll.QRCodeDataURL != "" {
			// The first-time QR's expiry: polls keep it until then.
			if ee, ok := isoMs(step.Enroll.ExpiresAt); ok {
				claims.Ee = ee
			}
		}
		if step.State == StepWaiting || step.State == StepPasskeyRequired {
			// The request's expiry: every poll repeats it.
			if rx, ok := isoMs(step.ExpiresAt); ok {
				claims.Rx = rx
			}
		}
		if extra.Ee != 0 {
			claims.Ee = extra.Ee
		}
		if extra.Rx != 0 {
			claims.Rx = extra.Rx
		}
		if extra.N != "" {
			claims.N = extra.N
		}
		if extra.Oc != "" {
			claims.Oc = extra.Oc
		}
		if extra.Rid != "" {
			claims.Rid = extra.Rid
		}
		claims.Exp = nowMs() + tokenTTLMs
		return GuardResult{Status: guardStatus[step.State], Body: &GuardBody{Touchque: step, Token: signGuardToken(c.apiSecret, claims)}}
	}

	bound := verifyGuardToken(c.apiSecret, in.Token)
	if bound != nil && (bound.U != base.U || bound.A != base.A || bound.D != base.D || bound.R != base.R) {
		bound = nil
	}

	// Offline: the user typed the code from the phone.
	if bound != nil && in.Code != "" && (bound.St == string(StepOffline) || in.CodeType == "totp") {
		isTotp := in.CodeType == "totp"
		var res *OfflineVerifyResult
		var err error
		if isTotp {
			res, err = c.Offline.VerifyTotpFor(in.User, in.Code, in.Action, in.IP, bound.Rid)
		} else {
			res, err = c.Offline.Verify(bound.Oc, in.Code)
		}
		if err != nil {
			return errorResult(logger, err)
		}
		forThis := (res.ExternalUsername == "" || strings.EqualFold(res.ExternalUsername, in.User)) && (res.Type == "" || res.Type == in.Action)
		if res.Approved && forThis {
			method := "offline_code"
			via := "OFFLINE_CODE"
			if isTotp {
				method, via = "offline_totp", "OFFLINE_TOTP"
			}
			reqID := bound.Oc
			if reqID == "" {
				reqID = "offline-totp"
			}
			return GuardResult{Status: 200, Approved: &Approval{
				RequestID: reqID, User: in.User, Action: in.Action,
				Assurance: &Assurance{PhishingResistant: false, Method: method}, ConfirmedVia: via,
			}}
		}
		if res.Reason == "invalid_code" && !isTotp {
			return issue(Step{State: StepOffline, Offline: &OfflineStep{ChallengeID: bound.Oc, AttemptsLeft: res.AttemptsLeft}}, guardClaims{Oc: bound.Oc, Rid: bound.Rid, N: bound.N, Rx: bound.Rx})
		}
		if res.Reason == "invalid_code" {
			return issue(Step{State: StepOffline, Reason: "invalid_code"}, guardClaims{Oc: bound.Oc, Rid: bound.Rid, N: bound.N, Rx: bound.Rx})
		}
		// The phone rejected the push this QR belongs to: the whole sign-in is over.
		if res.Reason == "request_rejected" {
			return issue(Step{State: StepRejected, RequestID: bound.Rid, Reason: "request_rejected"}, guardClaims{})
		}
		// The push now waits for a passkey (Vishing Shield): no code may finish it.
		if res.Reason == "passkey_required" && bound.Rid != "" {
			return issue(Step{State: StepPasskeyRequired, RequestID: bound.Rid, Number: bound.N, ExpiresAt: requestExpiry(bound, "")}, guardClaims{N: bound.N})
		}
		state := StepBlocked
		if res.Reason == "expired" {
			state = StepExpired
		}
		reason := res.Reason
		if reason == "" {
			reason = "offline_failed"
		}
		return issue(Step{State: state, Reason: reason}, guardClaims{})
	}

	if in.Offline {
		// Link the QR to the push it follows: a phone-side rejection kills it, and a push that asked
		// for number matching makes the QR ask for the same number.
		rid, rx := "", int64(0)
		if bound != nil {
			rid, rx = bound.Rid, bound.Rx
		}
		ch, err := c.Offline.Challenge(OfflineChallengeOptions{
			ExternalUsername: in.User, Type: in.Action, Details: norm, ClientIP: in.IP, UserAgent: in.UserAgent, RequestID: rid,
		})
		if err != nil {
			if apiErr, ok := err.(*APIError); ok && apiErr.StatusCode == 409 && (apiErr.Code == "request_rejected" || dataError(apiErr) == "request_rejected") {
				return issue(Step{State: StepRejected, RequestID: rid, Reason: "request_rejected"}, guardClaims{})
			}
			// The push it would follow now waits for a passkey (Vishing Shield): no QR, run the passkey.
			if apiErr, ok := err.(*APIError); ok && rid != "" && (apiErr.Code == "passkey_required" || dataError(apiErr) == "passkey_required") {
				return issue(Step{State: StepPasskeyRequired, RequestID: rid, Number: bound.N, ExpiresAt: requestExpiry(bound, "")}, guardClaims{N: bound.N})
			}
			if apiErr, ok := err.(*APIError); ok && apiErr.StatusCode < 500 {
				reason := apiErr.Code
				if reason == "" {
					reason = dataError(apiErr)
				}
				if reason == "" {
					reason = "offline_unavailable"
				}
				return issue(Step{State: StepBlocked, Reason: reason}, guardClaims{})
			}
			return errorResult(logger, err)
		}
		n := ch.ChallengeCode
		if n == "" && bound != nil {
			n = bound.N
		}
		return issue(Step{State: StepOffline, Offline: &OfflineStep{
			ChallengeID: ch.ChallengeID, QRDataURL: ch.QRDataURL, ExpiresAt: ch.ExpiresAt, TotpAvailable: ch.TotpAvailable,
			ChallengeCode: ch.ChallengeCode,
		}}, guardClaims{Rid: rid, N: n, Rx: rx})
	}

	// Waiting on a push / passkey — or showing the offline QR next to a push that is still open: poll, and run
	// the action once it is approved. While the QR is up a phone-side REJECT ends the attempt at once.
	if bound != nil && bound.Rid != "" && (bound.St == string(StepWaiting) || bound.St == string(StepPasskeyRequired) || bound.St == string(StepOffline)) {
		now, err := c.Check(bound.Rid)
		if err != nil {
			return errorResult(logger, err)
		}
		if now.State == StepApproved {
			approval, cerr := c.Complete(bound.Rid, in.User, in.Action, CompleteExpect{Details: in.Details, ReferenceID: in.ReferenceID})
			if cerr != nil {
				if apiErr, ok := cerr.(*APIError); ok && apiErr.StatusCode == 409 {
					reason := apiErr.Code
					if reason == "" {
						reason = "already_used"
					}
					return issue(Step{State: StepExpired, Reason: reason}, guardClaims{})
				}
				return errorResult(logger, cerr)
			}
			return GuardResult{Status: 200, Approved: approval}
		}
		// The request's live expiry (a passkey escalation extends it), else the token's Rx.
		expiresAt := requestExpiry(bound, now.ExpiresAt)
		// The push behind the QR was moved to a passkey after a tap during a call
		// (Vishing Shield): the QR's code would be refused now, so switch to the passkey.
		if bound.St == string(StepOffline) && now.State == StepPasskeyRequired {
			return issue(Step{State: StepPasskeyRequired, RequestID: bound.Rid, Number: bound.N, ExpiresAt: expiresAt}, guardClaims{N: bound.N})
		}
		if bound.St == string(StepOffline) && (now.State == StepWaiting || now.State == StepExpired) {
			// Still (or no longer) pending: nothing changed for the user — keep showing the QR they have.
			return issue(Step{State: StepOffline, Offline: &OfflineStep{ChallengeID: bound.Oc}}, guardClaims{Oc: bound.Oc, Rid: bound.Rid, N: bound.N, Rx: requestExpiryMs(bound, now.ExpiresAt)})
		}
		if now.State == StepWaiting || now.State == StepPasskeyRequired {
			// Every poll carries the request's expiresAt, so a page reading the latest answer stops in time.
			return issue(Step{State: now.State, RequestID: bound.Rid, Number: bound.N, ExpiresAt: expiresAt, CaseCode: bound.Cc}, guardClaims{N: bound.N})
		}
		return issue(Step{State: now.State, RequestID: bound.Rid}, guardClaims{})
	}

	// The first-time QR is on screen: while the phone is not linked and the QR still works, answer
	// without a new one (each new QR would replace the one being scanned, and its recovery codes).
	if bound != nil && bound.St == string(StepEnroll) && bound.Ee > 0 {
		gone, err := linkedOrQRGone(c, in.User)
		if err != nil {
			return errorResult(logger, err)
		}
		if !gone && nowMs() < bound.Ee-enrollQRMarginMs {
			return issue(Step{State: StepEnroll, ExpiresAt: isoFromMs(bound.Ee)}, guardClaims{Ee: bound.Ee})
		}
		// About to start (a push now that the phone is linked, or a new QR): a rate limit in front of the
		// guard charges it here like a fresh attempt, so a replayed token cannot start on a poll budget.
		if in.BeforeStart != nil {
			if answer := in.BeforeStart(); answer != nil {
				return *answer
			}
		}
	}

	// Anything else (no/foreign token, enrollment finished, the QR expired, new attempt): start.
	browserProof := ""
	if len(in.BrowserProof) <= maxBrowserProof {
		browserProof = in.BrowserProof
	}
	// The silent check's CorrelationID: the push that follows is the same sign-in.
	parentCorrelationID := ""
	if in.SilentSignIn && browserProof != "" {
		approval, correlationID := silentApproval(ctx, c, in, browserProof)
		if approval != nil {
			return GuardResult{Status: 200, Approved: approval}
		}
		parentCorrelationID = correlationID
	}
	step, err := c.Start(in.Action, in.User, StartOptions{
		Details: norm, ReferenceID: in.ReferenceID, IP: in.IP, UserAgent: in.UserAgent, NoEnroll: in.NoEnroll,
		BrowserProof: browserProof, Context: in.Context,
		DeviceRiskRequestID: in.DeviceRisk, DeviceRiskRequired: in.DeviceRiskRequired,
		ParentCorrelationID: parentCorrelationID, PasskeyCapable: in.PasskeyCapable,
	})
	if err != nil {
		return errorResult(logger, err)
	}
	return issue(*step, guardClaims{})
}

// silentApproval asks Touchque whether this known browser may sign in
// without the phone. It fails closed: only an answer of exactly
// prompt: false approves; any error (network, 4xx, 5xx, a server without
// silent sign-ins) returns nil, which means "ask as usual". When it asks, it
// returns the check's CorrelationID, for the push that follows.
func silentApproval(ctx context.Context, c *Client, in GuardInput, browserProof string) (*Approval, string) {
	res, err := c.Risk.Check(ctx, RiskCheckOptions{
		ExternalUsername: in.User, Type: in.Action, ClientIP: in.IP, UserAgent: in.UserAgent,
		BrowserProof: browserProof, MaxAgeSeconds: in.SilentSignInMaxAgeSeconds, Context: in.Context,
		DeviceRiskRequestID: in.DeviceRisk, DeviceRiskRequired: in.DeviceRiskRequired,
	})
	if err != nil || res == nil {
		return nil, ""
	}
	if res.Prompt {
		return nil, res.CorrelationID
	}
	return &Approval{
		RequestID: "silent", User: in.User, Action: in.Action,
		Assurance: &Assurance{PhishingResistant: false, Method: "silent"}, ConfirmedVia: "SILENT",
		Reasons: res.Reasons,
	}, ""
}

// deviceRiskInput is the page's Device risk identification an adapter
// forwards (GuardInput.DeviceRisk and DeviceRiskRequired):
//   - own (the adapter's DeviceRisk option) set: what it returns;
//   - otherwise the first non-empty of field (the parsed body's
//     touchque_request_id, when the adapter has one) and the
//     X-Touchque-Device header; one that came empty is sent as "".
//
// required (the route's pages always carry the tag): an identification that
// is absent is sent as "" (device_identification_missing, measured only).
func deviceRiskInput(r *http.Request, own func(*http.Request) string, required bool, field interface{}) (string, bool) {
	if own != nil {
		return own(r), required
	}
	present := false
	if v, ok := field.(string); ok {
		if v != "" {
			return v, true
		}
		present = true
	}
	if values := r.Header.Values(GuardDeviceHeader); len(values) > 0 {
		if values[0] != "" {
			return values[0], true
		}
		present = true
	}
	return "", present || required
}

// withSilentSignIn adds what an adapter passes for silent sign-ins: the
// X-Touchque-Browser header, read only when the option is on.
func withSilentSignIn(in GuardInput, header func(string) string, on bool, maxAgeSeconds *int) GuardInput {
	if !on {
		return in
	}
	in.SilentSignIn = true
	in.SilentSignInMaxAgeSeconds = maxAgeSeconds
	in.BrowserProof = header(GuardBrowserHeader)
	return in
}

// requestExpiryMs is the bound request's expiry, ms since the epoch: live,
// the status answer's expiresAt, when it parses (a Vishing Shield escalation
// to a passkey extends it), else the token's claim Rx; 0 when neither (a 5.1
// token).
func requestExpiryMs(bound *guardClaims, live string) int64 {
	if ms, ok := isoMs(live); ok {
		return ms
	}
	if bound == nil {
		return 0
	}
	return bound.Rx
}

// requestExpiry is requestExpiryMs as the expiresAt of a waiting /
// passkey_required step ("" when unknown). The token issued for the step
// keeps it as its claim Rx.
func requestExpiry(bound *guardClaims, live string) string {
	if ms := requestExpiryMs(bound, live); ms > 0 {
		return isoFromMs(ms)
	}
	return ""
}

// linkedOrQRGone reports whether user linked a phone (Used, or a DeviceID) or
// their first-time QR is gone (404). Other errors are returned.
func linkedOrQRGone(c *Client, user string) (bool, error) {
	u, err := c.Auth.GetUser(user)
	if err != nil {
		if apiErr, ok := err.(*APIError); ok && apiErr.StatusCode == 404 {
			return true, nil
		}
		return false, err
	}
	return u.Used || u.DeviceID != "", nil
}

func misconfiguredResult() GuardResult {
	return GuardResult{Status: 500, Body: &GuardBody{
		Touchque: Step{State: StepBlocked, Reason: "misconfigured"},
		Error:    &GuardError{Code: "misconfigured", Message: "Two-factor approval is not configured correctly."},
	}}
}

func errorResult(logger *slog.Logger, err error) GuardResult {
	if _, ok := err.(*ConfigError); ok {
		sdkLog(logger, slog.LevelError, "[Touchque] misconfigured", "error", errorText(err))
		return misconfiguredResult()
	}
	var apiErr *APIError
	if errors.As(err, &apiErr) && errors.Is(apiErr, ErrRiskUnavailable) {
		// The risk check gave no verdict and the workspace refuses then: nothing reached
		// the phone. Same answer as an outage, plus when to try again and the case code.
		wait := apiErr.RetryAfter
		if wait <= 0 {
			wait = 30
		}
		return GuardResult{Status: 503, Body: &GuardBody{
			Touchque: Step{State: StepBlocked, Reason: "unavailable", RetryAfter: wait, CaseCode: apiErr.CaseCode},
			Error:    &GuardError{Code: "unavailable", Message: "Two-factor approval is temporarily unavailable."},
		}}
	}
	sdkLog(logger, slog.LevelError, "[Touchque] approval failed", "error", errorText(err))
	return GuardResult{Status: 503, Body: &GuardBody{
		Touchque: Step{State: StepBlocked, Reason: "unavailable"},
		Error:    &GuardError{Code: "unavailable", Message: "Two-factor approval is temporarily unavailable."},
	}}
}
