package touchque

import (
	"context"
	"errors"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"
)

// The risk-fit contract against the shared fake Touchque API (a real, signed
// HTTP round trip): what each call sends (read back from the fake's records)
// and what the SDK makes of the answers: RiskLevel, correlation ids, the page's
// Device risk identification ("" with DeviceRiskRequired, cut to 64), the
// evidence of the offline QR and code, passkey sign-in and recovery, and the
// new refusals. Same scenarios as the Node SDK's riskFit.contract tests.

const rfUser = "jane@acme.com"

var (
	rfLongID        = "dre_" + strings.Repeat("z", 90)
	rfCorrelationID = regexp.MustCompile(`^[A-Za-z0-9._:-]{8,128}$`)
)

func rfStart(t *testing.T) (*fakeAPI, *Client) {
	t.Helper()
	api := startFakeAPI(t)
	api.link(rfUser)
	return api, api.client(t)
}

func rfSame(t *testing.T, what string, got, want interface{}) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%s:\n got %#v\nwant %#v", what, got, want)
	}
}

func rfAPIError(t *testing.T, err error) *APIError {
	t.Helper()
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("want an *APIError, got %T (%v)", err, err)
	}
	return apiErr
}

func TestRiskFitThePagesIdentificationGoesWhenGivenEmptyWhenRequiredALongOneCut(t *testing.T) {
	api, tq := rfStart(t)
	sent, err := tq.Login.RequestWithOptions(LoginRequestOptions{ExternalUsername: rfUser, DeviceRiskRequired: true})
	if err != nil {
		t.Fatal(err)
	}
	rfSame(t, "body", api.lastBody("/login/request"), map[string]interface{}{"externalUsername": rfUser, "type": "LOGIN", "deviceRiskRequestId": ""})
	rfSame(t, "taken", []interface{}{sent.RiskLevel, api.lastRequest()["deviceRiskRequestId"]}, []interface{}{RiskLevelLow, ""})
	if _, err := tq.Login.RequestWithOptions(LoginRequestOptions{ExternalUsername: rfUser, DeviceRiskRequestID: rfLongID}); err != nil {
		t.Fatal(err)
	}
	rfSame(t, "cut", api.lastRequest()["deviceRiskRequestId"], rfLongID[:64])
	// Without the tag an empty one is left out, as before.
	if _, err := tq.Login.RequestWithOptions(LoginRequestOptions{ExternalUsername: rfUser}); err != nil {
		t.Fatal(err)
	}
	rfSame(t, "no tag", api.lastBody("/login/request"), map[string]interface{}{"externalUsername": rfUser, "type": "LOGIN"})
	if _, err := tq.Risk.Check(context.Background(), RiskCheckOptions{ExternalUsername: rfUser, DeviceRiskRequired: true}); err != nil {
		t.Fatal(err)
	}
	rfSame(t, "check", api.lastCheck(), map[string]interface{}{"externalUsername": rfUser, "deviceRiskRequestId": ""})
}

func TestRiskFitTheSilentChecksCorrelationIDLinksThePushThatFollowsAndAMadeUpOneIsIgnored(t *testing.T) {
	api, tq := rfStart(t)
	ctx := context.Background()
	risk, err := tq.Risk.Check(ctx, RiskCheckOptions{ExternalUsername: rfUser, BrowserProof: "p"})
	if err != nil || !risk.Prompt || !rfCorrelationID.MatchString(risk.CorrelationID) {
		t.Fatalf("check: %+v %v", risk, err)
	}
	if _, err := tq.Login.RequestWithOptions(LoginRequestOptions{ExternalUsername: rfUser, ParentCorrelationID: risk.CorrelationID, PasskeyCapable: true}); err != nil {
		t.Fatal(err)
	}
	rfSame(t, "body", api.lastBody("/login/request"), map[string]interface{}{
		"externalUsername": rfUser, "type": "LOGIN", "parentCorrelationId": risk.CorrelationID, "passkeyCapable": true,
	})
	last := api.lastRequest()
	rfSame(t, "linked", []interface{}{last["parentCorrelationId"], last["passkeyCapable"]}, []interface{}{risk.CorrelationID, true})
	if _, err := tq.Login.RequestWithOptions(LoginRequestOptions{ExternalUsername: rfUser, ParentCorrelationID: "not-one-of-mine-0001"}); err != nil {
		t.Fatal(err)
	}
	last = api.lastRequest()
	rfSame(t, "made up", []interface{}{last["parentCorrelationId"], last["passkeyCapable"]}, []interface{}{nil, false})
	// Another user's check does not link this user's push.
	api.link("bob@acme.com")
	bobs, err := tq.Risk.Check(ctx, RiskCheckOptions{ExternalUsername: "bob@acme.com"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tq.Login.RequestWithOptions(LoginRequestOptions{ExternalUsername: rfUser, ParentCorrelationID: bobs.CorrelationID}); err != nil {
		t.Fatal(err)
	}
	rfSame(t, "another user's", api.lastRequest()["parentCorrelationId"], nil)
}

func TestRiskFitRiskLevelIsOnTheAnswerAndOnTheStatus(t *testing.T) {
	api, tq := rfStart(t)
	api.opts(map[string]interface{}{"riskLevel": "high"})
	sent, err := tq.Login.RequestWithOptions(LoginRequestOptions{ExternalUsername: rfUser})
	if err != nil {
		t.Fatal(err)
	}
	status, err := tq.Login.Status(sent.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	rfSame(t, "levels", []string{sent.RiskLevel, status.RiskLevel}, []string{RiskLevelHigh, RiskLevelHigh})
}

func TestRiskFitNoVerdictRefusesThePushRetryablyAndTheSilentCheckAsks(t *testing.T) {
	api, tq := rfStart(t)
	api.opts(map[string]interface{}{"riskUnavailable": true})
	_, err := tq.Login.RequestWithOptions(LoginRequestOptions{ExternalUsername: rfUser})
	apiErr := rfAPIError(t, err)
	if !errors.Is(err, ErrRiskUnavailable) || errors.Is(err, ErrFeature) || !apiErr.Retryable() {
		t.Fatalf("risk_unavailable must match ErrRiskUnavailable only and be retryable: %v", err)
	}
	rfSame(t, "refusal", []interface{}{apiErr.StatusCode, apiErr.Code, apiErr.RetryAfter, apiErr.CaseCode},
		[]interface{}{503, ErrorCodeRiskUnavailable, 30, "REF-USE"})
	risk, err := tq.Risk.Check(context.Background(), RiskCheckOptions{ExternalUsername: rfUser})
	if err != nil || !risk.Prompt || len(risk.Reasons) != 1 || risk.Reasons[0].Code != "checks_incomplete" || risk.CorrelationID == "" {
		t.Fatalf("the silent check asks: %+v %v", risk, err)
	}
}

func TestRiskFitAnActionsRefusalIsBlockedWithReasonAction(t *testing.T) {
	api, tq := rfStart(t)
	api.opts(map[string]interface{}{"actionDeny": true})
	_, err := tq.Login.RequestWithOptions(LoginRequestOptions{ExternalUsername: rfUser})
	apiErr := rfAPIError(t, err)
	if errors.Is(err, ErrRiskUnavailable) || apiErr.Retryable() {
		t.Fatalf("an Action's refusal is not retryable: %v", err)
	}
	rfSame(t, "refusal", []interface{}{apiErr.StatusCode, apiErr.Code, apiErr.Reason, apiErr.CaseCode},
		[]interface{}{403, ErrorCodeBlocked, "action", "REF-USE"})
}

func TestRiskFitTheOfflineQRAndCodeCarryThePagesEvidenceAndAnswerTheDecision(t *testing.T) {
	api, tq := rfStart(t)
	ch, err := tq.Offline.Challenge(OfflineChallengeOptions{
		ExternalUsername: rfUser, Type: "SEND_MONEY", Details: []LoginDetail{{Label: "Amount", Value: "5"}}, RequireNumberMatch: true,
		DeviceRiskRequired: true, ClientSignals: "cs1", DeviceRisk: "REPORT",
		SecurityChanges: &SecurityChanges{Password: time.Date(2026, 11, 20, 8, 0, 0, 0, time.UTC)},
		Context:         map[string]interface{}{"plan": "pro"}, PasskeyCapable: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	rfSame(t, "challenge body", api.lastBody("/offline/challenge"), map[string]interface{}{
		"externalUsername": rfUser, "type": "SEND_MONEY", "details": []interface{}{map[string]interface{}{"label": "Amount", "value": "5"}},
		"requireNumberMatch": true, "deviceRiskRequestId": "", "clientSignals": "cs1", "deviceRisk": "REPORT",
		"securityChanges": map[string]interface{}{"password": "2026-11-20T08:00:00Z"}, "context": map[string]interface{}{"plan": "pro"},
		"passkeyCapable": true,
	})
	if ch.ChallengeCode != "47" || ch.CaseCode != "QRC-2QX" || ch.RiskLevel != RiskLevelLow || len(ch.Reasons) != 1 || ch.Reasons[0].Code != "critical_action" {
		t.Fatalf("challenge: %+v", ch)
	}
	ok, err := tq.Offline.VerifyTotpWithOptions(OfflineTotpVerifyOptions{ExternalUsername: rfUser, Code: "123456", UserAgent: "UA", DeviceRiskRequestID: rfLongID})
	if err != nil {
		t.Fatal(err)
	}
	rfSame(t, "code body", api.lastBody("/offline/totp/verify"), map[string]interface{}{
		"externalUsername": rfUser, "code": "123456", "type": "LOGIN", "userAgent": "UA", "deviceRiskRequestId": rfLongID[:64],
	})
	rfSame(t, "code", *ok, OfflineVerifyResult{Approved: true, ExternalUsername: rfUser, CaseCode: "TTP-2QX", RiskLevel: RiskLevelLow})
}

func TestRiskFitTheOfflineRefusalsNameWhatAskedAndNoVerdictIsAnError(t *testing.T) {
	api, tq := rfStart(t)
	code := OfflineTotpVerifyOptions{ExternalUsername: rfUser, Code: "123456"}
	qr := OfflineChallengeOptions{ExternalUsername: rfUser}

	api.opts(map[string]interface{}{"passkeyRequired": "action"})
	res, err := tq.Offline.VerifyTotpWithOptions(code)
	if err != nil {
		t.Fatal(err)
	}
	rfSame(t, "passkey_required", *res, OfflineVerifyResult{Reason: ErrorCodePasskeyRequired, Detail: "action", CaseCode: "REF-USE"})
	_, err = tq.Offline.Challenge(qr)
	apiErr := rfAPIError(t, err)
	rfSame(t, "qr passkey_required", []interface{}{apiErr.StatusCode, apiErr.Code, apiErr.Reason}, []interface{}{403, ErrorCodePasskeyRequired, "action"})

	api.opts(map[string]interface{}{"passkeyRequired": nil, "phoneNotAttested": true})
	if res, err = tq.Offline.VerifyTotpWithOptions(code); err != nil {
		t.Fatal(err)
	}
	rfSame(t, "phone_not_attested", *res, OfflineVerifyResult{Reason: ErrorCodePhoneNotAttested})
	_, err = tq.Offline.Challenge(qr)
	rfSame(t, "qr phone_not_attested", rfAPIError(t, err).Code, ErrorCodePhoneNotAttested)
	_, err = tq.Offline.IssueDevicePack(OfflineDevicePackOptions{ExternalUsername: rfUser, Scope: OfflineDeviceScope{ID: "pc-1", Name: "LAPTOP"}, Account: "jane"})
	rfSame(t, "pack phone_not_attested", rfAPIError(t, err).Code, ErrorCodePhoneNotAttested)

	api.opts(map[string]interface{}{"phoneNotAttested": nil, "actionDeny": true})
	if res, err = tq.Offline.VerifyTotpWithOptions(code); err != nil {
		t.Fatal(err)
	}
	rfSame(t, "blocked", []string{res.Reason, res.Detail}, []string{ErrorCodeBlocked, "action"})

	api.opts(map[string]interface{}{"actionDeny": nil, "riskUnavailable": true})
	if _, err = tq.Offline.VerifyTotpWithOptions(code); !errors.Is(err, ErrRiskUnavailable) {
		t.Fatalf("code: want ErrRiskUnavailable, got %v", err)
	}
	_, err = tq.Offline.Challenge(qr)
	if apiErr = rfAPIError(t, err); !errors.Is(err, ErrRiskUnavailable) || apiErr.RetryAfter != 30 || apiErr.CaseCode != "REF-USE" {
		t.Fatalf("qr: %+v", apiErr)
	}
}

func TestRiskFitAPasskeySignInSendsTheEvidenceAndAStepUpNamesItsCorrelationIDForThePush(t *testing.T) {
	api, tq := rfStart(t)
	credentialID := api.passkey(rfUser)
	first, err := tq.WebAuthn.PrimaryOptions(rfUser)
	if err != nil {
		t.Fatal(err)
	}
	signedIn, err := tq.WebAuthn.PrimaryVerifyWithOptions(WebAuthnPrimaryVerifyOptions{
		AttemptID: first.AttemptID, Response: map[string]interface{}{"id": credentialID}, ClientIP: "203.0.113.7", UserAgent: "UA",
		DeviceRiskRequestID: "dre_x", ClientSignals: "cs1",
	})
	if err != nil {
		t.Fatal(err)
	}
	rfSame(t, "body", api.lastBody("/webauthn/authenticate/primary/verify"), map[string]interface{}{
		"attemptId": first.AttemptID, "response": map[string]interface{}{"id": credentialID}, "clientIp": "203.0.113.7", "userAgent": "UA",
		"deviceRiskRequestId": "dre_x", "clientSignals": "cs1",
	})
	if !signedIn.Success || signedIn.ExternalUsername != rfUser || signedIn.RiskLevel != RiskLevelLow || signedIn.CaseCode != "PKY-2QX" || signedIn.CorrelationID != "" {
		t.Fatalf("signed in: %+v", signedIn)
	}
	if status, err := tq.Login.Status(signedIn.RequestID); err != nil || status.Status != "CONFIRMED" {
		t.Fatalf("status: %+v %v", status, err)
	}

	api.opts(map[string]interface{}{"passkeyStepUp": true})
	autofill, err := tq.WebAuthn.PrimaryOptions("")
	if err != nil {
		t.Fatal(err)
	}
	stepUp, err := tq.WebAuthn.PrimaryVerify(autofill.AttemptID, map[string]interface{}{"id": credentialID})
	if err != nil {
		t.Fatal(err)
	}
	if stepUp.Success || !stepUp.RequiresStepUp || stepUp.RiskLevel != RiskLevelMedium || !rfCorrelationID.MatchString(stepUp.CorrelationID) ||
		len(stepUp.Reasons) != 1 || stepUp.Reasons[0].Code != "number_match_requested" {
		t.Fatalf("step-up: %+v", stepUp)
	}
	if _, err := tq.Login.RequestWithOptions(LoginRequestOptions{ExternalUsername: stepUp.ExternalUsername, ParentCorrelationID: stepUp.CorrelationID}); err != nil {
		t.Fatal(err)
	}
	rfSame(t, "linked", api.lastRequest()["parentCorrelationId"], stepUp.CorrelationID)
	// An attempt is used once.
	_, err = tq.WebAuthn.PrimaryVerify(autofill.AttemptID, map[string]interface{}{"id": credentialID})
	rfSame(t, "used once", rfAPIError(t, err).StatusCode, 400)
}

func TestRiskFitRecoveryStartSendsTheResetPagesEvidenceAndRefusesLikeASignIn(t *testing.T) {
	api, tq := rfStart(t)
	ctx := context.Background()
	api.link("v1@acme.com")
	api.link("v2@acme.com")
	started, err := tq.Recovery.Start(ctx, StartRecoveryOptions{
		ExternalUsername: rfUser, FallbackVouchers: []string{"v1@acme.com", "v2@acme.com"}, DeviceRiskRequired: true,
		Context: map[string]interface{}{"ticket": "T-1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	rfSame(t, "body", api.lastBody("/recovery/start"), map[string]interface{}{
		"externalUsername": rfUser, "fallbackVouchers": []interface{}{"v1@acme.com", "v2@acme.com"}, "deviceRiskRequestId": "",
		"context": map[string]interface{}{"ticket": "T-1"},
	})
	rfSame(t, "started", []string{started.CaseCode, started.RiskLevel, started.Status}, []string{"RCV-2QX", RiskLevelLow, "AWAITING_DEVICE"})
	api.opts(map[string]interface{}{"riskUnavailable": true})
	if _, err := tq.Recovery.Start(ctx, StartRecoveryOptions{ExternalUsername: rfUser}); !errors.Is(err, ErrRiskUnavailable) {
		t.Fatalf("want ErrRiskUnavailable, got %v", err)
	}
	api.opts(map[string]interface{}{"riskUnavailable": nil, "actionDeny": true})
	_, err = tq.Recovery.Start(ctx, StartRecoveryOptions{ExternalUsername: rfUser})
	apiErr := rfAPIError(t, err)
	rfSame(t, "blocked", []string{apiErr.Code, apiErr.Reason}, []string{ErrorCodeBlocked, "action"})
}

func TestRiskFitTheCodesRefusalsNameWhatRefusedItInBlockedBy(t *testing.T) {
	api, tq := rfStart(t)
	api.opts(map[string]interface{}{"passkeyRequired": "risk"})
	res, err := tq.Offline.VerifyTotpWithOptions(OfflineTotpVerifyOptions{ExternalUsername: rfUser, Code: "123456", PasskeyCapable: true})
	if err != nil {
		t.Fatal(err)
	}
	rfSame(t, "passkey_required risk", []string{res.Reason, res.Detail}, []string{ErrorCodePasskeyRequired, "risk"})

	refuse := func(body map[string]interface{}) *OfflineVerifyResult {
		r, err := (&OfflineResource{}).notApprovedAsResult(func() (map[string]interface{}, error) {
			reason, _ := body["reason"].(string)
			code, _ := body["code"].(string)
			return nil, &APIError{StatusCode: 403, Code: code, Reason: reason, Data: body}
		})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	rfSame(t, "blocked geo_policy", *refuse(map[string]interface{}{"approved": false, "reason": "blocked", "blockedBy": "geo_policy"}),
		OfflineVerifyResult{Reason: ErrorCodeBlocked, Detail: "geo_policy"})
	// The risk engine's own refusal names nothing.
	rfSame(t, "blocked by the engine", *refuse(map[string]interface{}{"approved": false, "reason": "blocked"}), OfflineVerifyResult{Reason: ErrorCodeBlocked})
}
