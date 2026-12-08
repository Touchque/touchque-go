package touchque

import (
	"errors"
	"fmt"
)

// APIError represents an error returned by the Touchque API (status >= 400).
type APIError struct {
	StatusCode int
	Message    string
	// Code is the machine-readable error code (e.g. "device_not_linked",
	// "unknown_action"), when the API sent one; see the ErrorCode constants.
	Code string
	// Reason: offline sign — why a code was not approved. With Code
	// passkey_required or blocked: what lies behind it ("action": one of your
	// Touchque Actions, "risk"…).
	Reason string
	// AttemptsLeft: offline sign only — wrong codes left before the challenge locks.
	AttemptsLeft int
	// RetryAfter: seconds to wait before retrying (429 / 423, and 503
	// risk_unavailable, 30 when the API names none).
	RetryAfter int
	// CaseCode is the code to show the user ("Tell support: OR-7K2P-9QXM"): a
	// refusal's "Why?" case code (K7P-2QX), or a 5xx error's case code (TQ-…,
	// OR-…); your team opens it in the dashboard. Empty when the answer has none.
	CaseCode string
	// RequestID is the call's X-Request-Id (Touchque's answer header, else the
	// body's, else the one sent): log it; your team can search it in the dashboard.
	RequestID string
	// Feature is the catalog id (device_risk, ai_agents, mobile_sdk, ciam…) of
	// a feature refusal; see ErrFeatureNotInPlan. Empty for other errors.
	Feature string
	Data    map[string]interface{}
}

func (e *APIError) Error() string {
	return fmt.Sprintf("Touchque API Error (HTTP %d): %s", e.StatusCode, e.Message)
}

// The organization behind your workspace cannot use a feature here (HTTP
// 403). An *APIError matches one of these with errors.Is, and ErrFeature for
// any of the three; its Feature field names the feature:
//   - ErrFeatureNotInPlan: not in its plan (feature_not_in_plan); an owner or
//     admin adds it in the Touchque dashboard;
//   - ErrFeatureReadOnly: being turned off (feature_read_only); reads still
//     work for 14 days, changes are refused;
//   - ErrFeatureOff: switched off on this Touchque deployment (feature_off).
var (
	ErrFeature          = errors.New("touchque: feature not available")
	ErrFeatureNotInPlan = errors.New("touchque: feature not in the organization's plan")
	ErrFeatureReadOnly  = errors.New("touchque: feature is being turned off (read-only)")
	ErrFeatureOff       = errors.New("touchque: feature switched off on this deployment")
)

var featureErrors = map[string]error{
	"feature_not_in_plan": ErrFeatureNotInPlan,
	"feature_read_only":   ErrFeatureReadOnly,
	"feature_off":         ErrFeatureOff,
}

// Refusal codes a risk-aware integration branches on: APIError.Code, and the
// Reason of an offline code that was not approved (OfflineVerifyResult). Others
// exist: treat a code you do not know as a refusal. New codes are added in
// minor versions.
const (
	// ErrorCodeRiskUnavailable (503): Touchque's risk check could not answer
	// and your workspace's setting for that (riskCheckUnavailable) refuses this
	// sign-in. Retryable: see ErrRiskUnavailable.
	ErrorCodeRiskUnavailable = "risk_unavailable"
	// ErrorCodePhoneNotAttested (403): your workspace accepts only a phone that
	// proved it runs the genuine app (attestation) here.
	ErrorCodePhoneNotAttested = "phone_not_attested"
	// ErrorCodePasskeyRequired (403): only a passkey may approve this; Reason
	// "action" (one of your Touchque Actions) or "risk" (the risk check).
	ErrorCodePasskeyRequired = "passkey_required"
	// ErrorCodeBlocked (403): refused; Reason says by what: "action" (one of
	// your Touchque Actions), "risk", "geo_policy", "access_policy",
	// "provisional"…
	ErrorCodeBlocked = "blocked"
	// ErrorCodeRequestedByNotAllowed (400): requestedBy is for Touchque's own
	// platform only; this SDK never sends it.
	ErrorCodeRequestedByNotAllowed = "requested_by_not_allowed"
)

// ErrRiskUnavailable matches (errors.Is) the 503 risk_unavailable *APIError:
// Touchque's risk check could not answer and your workspace's "When the risk
// check cannot answer" setting (refuse, or refuse for critical actions)
// refuses this sign-in. Nothing was sent to the phone. The same call can
// succeed later (APIError.Retryable): try again after its RetryAfter seconds,
// and show its CaseCode if it keeps happening.
var ErrRiskUnavailable = errors.New("touchque: the risk check could not answer and the workspace refuses this sign-in")

// riskUnavailable reports the 503 risk_unavailable refusal, by its code or its error.
func (e *APIError) riskUnavailable() bool {
	errCode, _ := e.Data["error"].(string)
	return e.Code == ErrorCodeRiskUnavailable || errCode == ErrorCodeRiskUnavailable
}

// Retryable reports whether the same call can succeed when tried again later:
// true for the 503 risk_unavailable refusal (wait RetryAfter seconds), false
// for every other API error.
func (e *APIError) Retryable() bool {
	return e.riskUnavailable()
}

// Is lets errors.Is match the feature sentinels and ErrRiskUnavailable.
func (e *APIError) Is(target error) bool {
	if target == ErrRiskUnavailable {
		return e.riskUnavailable()
	}
	code, _ := e.Data["error"].(string)
	sentinel, ok := featureErrors[code]
	if !ok {
		return false
	}
	return target == ErrFeature || target == sentinel
}

// NetworkError means the request never reached the API (DNS, connection, timeout).
type NetworkError struct {
	Message string
	// RequestID is the X-Request-Id the SDK sent, when the request got that far: log it.
	RequestID string
}

func (e *NetworkError) Error() string {
	return e.Message
}

// ConfigError means invalid or missing configuration, or an undefined action type.
type ConfigError struct {
	Message string
}

func (e *ConfigError) Error() string {
	return e.Message
}

// TimeoutError represents a timeout during a polling operation, or a request
// that expired before it was approved.
type TimeoutError struct {
	Message string
}

func (e *TimeoutError) Error() string {
	return e.Message
}

// RejectedError represents an explicit rejection by the user.
type RejectedError struct {
	Message string
}

func (e *RejectedError) Error() string {
	return e.Message
}

// WebhookSignatureError represents an invalid or replayed webhook.
type WebhookSignatureError struct {
	Message string
}

func (e *WebhookSignatureError) Error() string {
	return e.Message
}

// WebhookReplayError means a correctly signed webhook with this `jti` was
// already accepted (see WebhookResource.VerifyWithOptions).
type WebhookReplayError struct {
	JTI string
}

func (e *WebhookReplayError) Error() string {
	return "Webhook was already accepted (replayed jti)"
}

// PasskeyRequiredError means this request must be approved with a passkey.
// Reason is "" or "policy" when a phishing-resistant policy requires it (no
// push was sent), or "step_up" when the user tapped Approve on the phone
// during a call (Vishing Shield) and the request, still open, now waits for a
// passkey in the browser.
type PasskeyRequiredError struct {
	RequestID string
	Reason    string
}

func (e *PasskeyRequiredError) Error() string {
	if e.Reason == "step_up" {
		return fmt.Sprintf("Touchque: request %q must now be approved with a passkey: the user approved on the phone during a call.", e.RequestID)
	}
	return fmt.Sprintf("Touchque: request %q must be approved with a passkey (phishing-resistant policy); no push was sent.", e.RequestID)
}

// ApprovalError means an AI agent's approval ended without a usable approval:
// Status is rejected, blocked, revoked, expired, stale (approved too long ago)
// or redeemed (already used).
type ApprovalError struct {
	ApprovalID string
	Status     string
	Reason     string
}

func (e *ApprovalError) Error() string {
	if e.Reason != "" {
		return fmt.Sprintf("Touchque: approval %q is %s (%s)", e.ApprovalID, e.Status, e.Reason)
	}
	return fmt.Sprintf("Touchque: approval %q is %s", e.ApprovalID, e.Status)
}

// ApprovalMismatchError means an approval token does not say what you are
// about to execute (another person, action type, amount, recipient…), or it
// is not a valid token from Touchque. Do not execute.
type ApprovalMismatchError struct {
	Message string
}

func (e *ApprovalMismatchError) Error() string { return "Touchque: " + e.Message }
