package touchque

import "net/url"

// WebAuthnResource is the WebAuthn / FIDO2 (passkey) approval path, alongside
// the push + device flow (Login.Verify).
//
// Server-to-server, like every other resource here: the passkey ceremony runs
// in the browser (navigator.credentials.create()/.get(), or @touchque/web);
// your backend collects that JSON and relays it through these methods. There is
// no client-side ceremony in this SDK.
type WebAuthnResource struct {
	http *httpClient
}

func newWebAuthnResource(http *httpClient) *WebAuthnResource {
	return &WebAuthnResource{http: http}
}

// RegisterOptions is step 1 of registering a passkey — options for
// navigator.credentials.create(). discoverable=true registers a resident
// credential (forced UV), the shape a passwordless-primary login uses.
// The raw options object is returned as-is for the browser.
func (w *WebAuthnResource) RegisterOptions(externalUsername string, discoverable bool) (map[string]interface{}, error) {
	body := map[string]interface{}{"externalUsername": externalUsername}
	if discoverable {
		body["discoverable"] = true
	}
	return w.http.post("/webauthn/register/options", body)
}

// RegisterOptionsWithApproval is RegisterOptions for a user with a linked
// phone (the API answers 403 enrollment_approval_required otherwise):
// approvalRequestID is a PASSKEY_ENROLL request the user approved on the
// phone, at most 10 minutes old, used once. The relay's
// /passkey/register/options runs that approval for you.
func (w *WebAuthnResource) RegisterOptionsWithApproval(externalUsername string, discoverable bool, approvalRequestID string) (map[string]interface{}, error) {
	body := map[string]interface{}{"externalUsername": externalUsername, "approvalRequestId": approvalRequestID}
	if discoverable {
		body["discoverable"] = true
	}
	return w.http.post("/webauthn/register/options", body)
}

// RegisterVerify is step 2 — verify the browser's registration response and
// store the credential.
func (w *WebAuthnResource) RegisterVerify(externalUsername string, response map[string]interface{}, label string) (*WebAuthnRegisterVerifyResponse, error) {
	body := map[string]interface{}{"externalUsername": externalUsername, "response": response}
	if label != "" {
		body["label"] = label
	}
	res, err := w.http.post("/webauthn/register/verify", body)
	if err != nil {
		return nil, err
	}
	resp := &WebAuthnRegisterVerifyResponse{}
	if v, ok := res["verified"].(bool); ok {
		resp.Verified = v
	}
	if id, ok := res["credentialId"].(string); ok {
		resp.CredentialID = id
	}
	return resp, nil
}

// AuthenticateOptions is step 1 of approving a pending login with a passkey —
// options for navigator.credentials.get(), scoped to requestID.
func (w *WebAuthnResource) AuthenticateOptions(requestID string) (map[string]interface{}, error) {
	return w.http.post("/webauthn/login/options", map[string]interface{}{"requestId": requestID})
}

// AuthenticateVerify is step 2 — verify the assertion, approving the LoginRequest.
func (w *WebAuthnResource) AuthenticateVerify(requestID string, response map[string]interface{}) (*WebAuthnAuthenticateVerifyResponse, error) {
	res, err := w.http.post("/webauthn/login/verify", map[string]interface{}{"requestId": requestID, "response": response})
	if err != nil {
		return nil, err
	}
	resp := &WebAuthnAuthenticateVerifyResponse{}
	if v, ok := res["success"].(bool); ok {
		resp.Success = v
	}
	if m, ok := res["message"].(string); ok {
		resp.Message = m
	}
	if s, ok := res["externalUsername"].(string); ok {
		resp.ExternalUsername = s
	}
	if s, ok := res["requestId"].(string); ok {
		resp.RequestID = s
	}
	return resp, nil
}

// PrimaryAvailability says whether passkey sign-in
// (TenantPolicy.passwordlessLoginEnabled) is on for your workspace. Ask before
// your sign-in page shows its passkey button and passkey autofill: when it is
// off, PrimaryOptions answers 403 passwordless_login_disabled. Read-only.
func (w *WebAuthnResource) PrimaryAvailability() (*WebAuthnPrimaryAvailability, error) {
	res, err := w.http.get("/webauthn/authenticate/primary/availability")
	if err != nil {
		return nil, err
	}
	out := &WebAuthnPrimaryAvailability{}
	if on, ok := res["enabled"].(bool); ok && on {
		out.Enabled = true
		if uv, ok := res["userVerification"].(string); ok && (uv == "required" || uv == "preferred") {
			out.UserVerification = uv
		}
	}
	return out, nil
}

// PrimaryOptions is step 1 of a passwordless-primary login. Requires
// TenantPolicy.passwordlessLoginEnabled. A 404 no_passkey_registered means the
// user has no passkey — fall back to password login.
//
// An empty externalUsername asks for options that accept any passkey of your
// site (passkey autofill, where nobody has typed an email yet); PrimaryVerify
// then names the user the passkey belongs to.
func (w *WebAuthnResource) PrimaryOptions(externalUsername string) (*WebAuthnPrimaryOptionsResponse, error) {
	body := map[string]interface{}{}
	if externalUsername != "" {
		body["externalUsername"] = externalUsername
	}
	res, err := w.http.post("/webauthn/authenticate/primary/options", body)
	if err != nil {
		return nil, err
	}
	resp := &WebAuthnPrimaryOptionsResponse{}
	if id, ok := res["attemptId"].(string); ok {
		resp.AttemptID = id
	}
	if o, ok := res["options"].(map[string]interface{}); ok {
		resp.Options = o
	}
	return resp, nil
}

// PrimaryVerify is step 2 of a passwordless-primary login.
// PrimaryVerifyWithOptions also sends the end user and the page's evidence.
func (w *WebAuthnResource) PrimaryVerify(attemptID string, response map[string]interface{}) (*WebAuthnPrimaryVerifyResponse, error) {
	return w.PrimaryVerifyWithOptions(WebAuthnPrimaryVerifyOptions{AttemptID: attemptID, Response: response})
}

// WebAuthnPrimaryVerifyOptions holds every POST
// /webauthn/authenticate/primary/verify field.
type WebAuthnPrimaryVerifyOptions struct {
	// AttemptID is PrimaryOptions' AttemptID.
	AttemptID string
	// Response is the AuthenticationResponseJSON navigator.credentials.get() returned.
	Response map[string]interface{}
	// ClientIP is the end user's address: the risk engine and your country and access rules read it.
	ClientIP string
	// UserAgent is the end user's browser, for the risk engine.
	UserAgent string

	// What the page sent and what your system knows, as LoginRequestOptions
	// takes them (DeviceRiskRequestID cut to 64 characters; DeviceRiskRequired
	// sends an empty one as "").
	DeviceRiskRequestID string
	DeviceRiskRequired  bool
	DeviceRisk          string
	ClientSignals       string
	SecurityChanges     *SecurityChanges
	Context             map[string]interface{}
}

// PrimaryVerifyWithOptions is step 2 of a passwordless-primary login, with the
// end user's ClientIP and UserAgent and what the page sent, as you would pass
// them to Login.RequestWithOptions. On Success the RequestID is a CONFIRMED
// LoginRequest. On !Success with RequiresStepUp, start the normal
// Login.RequestWithOptions flow with the answer's CorrelationID as its
// ParentCorrelationID. A 503 risk_unavailable is an *APIError that errors.Is
// matches to ErrRiskUnavailable.
//
//	r, err := tq.WebAuthn.PrimaryVerifyWithOptions(touchque.WebAuthnPrimaryVerifyOptions{AttemptID: id, Response: resp, ClientIP: ip, UserAgent: ua})
//	if err == nil && r.RequiresStepUp {
//		tq.Login.RequestWithOptions(touchque.LoginRequestOptions{ExternalUsername: r.ExternalUsername, ParentCorrelationID: r.CorrelationID})
//	}
func (w *WebAuthnResource) PrimaryVerifyWithOptions(opts WebAuthnPrimaryVerifyOptions) (*WebAuthnPrimaryVerifyResponse, error) {
	body := map[string]interface{}{"attemptId": opts.AttemptID, "response": opts.Response}
	if opts.ClientIP != "" {
		body["clientIp"] = opts.ClientIP
	}
	if opts.UserAgent != "" {
		body["userAgent"] = opts.UserAgent
	}
	riskEvidence{
		DeviceRiskRequestID: opts.DeviceRiskRequestID, DeviceRiskRequired: opts.DeviceRiskRequired, DeviceRisk: opts.DeviceRisk,
		ClientSignals: opts.ClientSignals, SecurityChanges: opts.SecurityChanges, Context: opts.Context,
	}.addTo(body)
	res, err := w.http.post("/webauthn/authenticate/primary/verify", body)
	if err != nil {
		return nil, err
	}
	resp := &WebAuthnPrimaryVerifyResponse{}
	if v, ok := res["success"].(bool); ok {
		resp.Success = v
	}
	if v, ok := res["requiresStepUp"].(bool); ok {
		resp.RequiresStepUp = v
	}
	if s, ok := res["externalUsername"].(string); ok {
		resp.ExternalUsername = s
	}
	if s, ok := res["riskScore"].(float64); ok {
		resp.RiskScore = s
	}
	if s, ok := res["requestId"].(string); ok {
		resp.RequestID = s
	}
	resp.RiskLevel, _ = res["riskLevel"].(string)
	resp.CorrelationID, _ = res["correlationId"].(string)
	resp.CaseCode, _ = res["caseCode"].(string)
	resp.Reasons = parseRiskReasons(res["reasons"])
	return resp, nil
}

// ListCredentials returns a user's registered credentials (metadata only).
func (w *WebAuthnResource) ListCredentials(externalUsername string) ([]WebAuthnCredentialSummary, error) {
	res, err := w.http.get("/webauthn/credentials?externalUsername=" + url.QueryEscape(externalUsername))
	if err != nil {
		return nil, err
	}
	out := []WebAuthnCredentialSummary{}
	raw, ok := res["credentials"].([]interface{})
	if !ok {
		return out, nil
	}
	for _, item := range raw {
		m, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		c := WebAuthnCredentialSummary{}
		if s, ok := m["id"].(string); ok {
			c.ID = s
		}
		if s, ok := m["credentialId"].(string); ok {
			c.CredentialID = s
		}
		if s, ok := m["deviceType"].(string); ok {
			c.DeviceType = s
		}
		if b, ok := m["backedUp"].(bool); ok {
			c.BackedUp = b
		}
		if s, ok := m["label"].(string); ok {
			c.Label = s
		}
		if s, ok := m["createdAt"].(string); ok {
			c.CreatedAt = s
		}
		if s, ok := m["lastUsedAt"].(string); ok {
			c.LastUsedAt = s
		}
		out = append(out, c)
	}
	return out, nil
}

// DeleteCredential removes a registered credential.
//
// Deprecated: since API 3.3.0 the user is required and this call is refused
// (400). Use DeleteCredentialForUser.
func (w *WebAuthnResource) DeleteCredential(credentialRecordID string) (*WebAuthnDeleteCredentialResponse, error) {
	return w.deleteCredential(credentialRecordID, "")
}

// DeleteCredentialForUser removes a registered credential, scoped to
// externalUsername (recommended over DeleteCredential: without a scope, any
// credential id your API key can reach is deletable).
func (w *WebAuthnResource) DeleteCredentialForUser(credentialRecordID, externalUsername string) (*WebAuthnDeleteCredentialResponse, error) {
	return w.deleteCredential(credentialRecordID, externalUsername)
}

func (w *WebAuthnResource) deleteCredential(credentialRecordID, externalUsername string) (*WebAuthnDeleteCredentialResponse, error) {
	path := "/webauthn/credentials/" + url.PathEscape(credentialRecordID)
	if externalUsername != "" {
		path += "?externalUsername=" + url.QueryEscape(externalUsername)
	}
	res, err := w.http.delete(path)
	if err != nil {
		return nil, err
	}
	resp := &WebAuthnDeleteCredentialResponse{}
	if v, ok := res["deleted"].(bool); ok {
		resp.Deleted = v
	}
	return resp, nil
}
