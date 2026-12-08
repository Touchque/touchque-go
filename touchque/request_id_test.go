package touchque

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"testing"
)

func (f *fakeAPI) sentRequestIDs() []string {
	f.t.Helper()
	resp, err := http.Get(f.baseURL + "/__test/request-ids")
	if err != nil {
		f.t.Fatalf("request-ids: %v", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var rows []struct {
		RequestID string `json:"requestId"`
	}
	_ = json.Unmarshal(raw, &rows)
	out := make([]string, len(rows))
	for i, r := range rows {
		out[i] = r.RequestID
	}
	return out
}

var generatedID = regexp.MustCompile(`^rq_[a-z2-7]{16}$`)

func TestEveryRequestSendsAGeneratedRequestID(t *testing.T) {
	api := startFakeAPI(t)
	api.link("jane@acme.com")
	c := api.client(t)
	for i := 0; i < 2; i++ {
		if _, err := c.Login.Request("jane@acme.com", "LOGIN", "", "", "", false, false); err != nil {
			t.Fatal(err)
		}
	}
	ids := api.sentRequestIDs()
	if len(ids) != 2 || !generatedID.MatchString(ids[0]) || !generatedID.MatchString(ids[1]) || ids[0] == ids[1] {
		t.Fatalf("ids = %v", ids)
	}
}

func TestTheCallersOwnRequestIDIsSent(t *testing.T) {
	api := startFakeAPI(t)
	api.link("jane@acme.com")
	c := api.client(t)
	if _, err := c.WithRequestID("req-abc.123_X").Login.Request("jane@acme.com", "LOGIN", "", "", "", false, false); err != nil {
		t.Fatal(err)
	}
	if _, err := c.WithRequestID("has space").Login.Request("jane@acme.com", "LOGIN", "", "", "", false, false); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{APIKey: "tq_test_key", APISecret: "test_secret", BaseURL: api.baseURL, TimeoutMs: 5000,
		RequestID: func(context.Context) string { panic("no request in scope") }}
	if _, err := NewClient(cfg).Login.Request("jane@acme.com", "LOGIN", "", "", "", false, false); err != nil {
		t.Fatal(err)
	}
	ids := api.sentRequestIDs()
	if len(ids) != 3 || ids[0] != "req-abc.123_X" || !generatedID.MatchString(ids[1]) || !generatedID.MatchString(ids[2]) {
		t.Fatalf("ids = %v", ids)
	}
}

func TestA5xxCarriesTheCaseCodeAndTheAnsweredRequestID(t *testing.T) {
	api := startFakeAPI(t)
	api.link("jane@acme.com")
	api.opts(map[string]interface{}{"serverError": true})
	_, err := api.client(t).WithRequestID("mine-1").Login.Request("jane@acme.com", "LOGIN", "", "", "", false, false)
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != 500 || apiErr.CaseCode != "OR-7K2P-9QXM" || apiErr.RequestID != "mine-1" {
		t.Fatalf("err = %#v", err)
	}
}

func TestA4xxCarriesTheRequestID(t *testing.T) {
	api := startFakeAPI(t)
	_, err := api.client(t).Login.Request("nobody@acme.com", "LOGIN", "", "", "", false, false)
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode < 400 || apiErr.RequestID == "" || apiErr.RequestID != api.sentRequestIDs()[0] {
		t.Fatalf("err = %#v", err)
	}
}

func TestANetworkErrorCarriesTheRequestIDSent(t *testing.T) {
	c := NewClient(&Config{APIKey: "tq_test_key", APISecret: "test_secret", BaseURL: "http://127.0.0.1:1", TimeoutMs: 2000})
	_, err := c.WithRequestID("mine-2").Login.Request("jane@acme.com", "LOGIN", "", "", "", false, false)
	var netErr *NetworkError
	if !errors.As(err, &netErr) || netErr.RequestID != "mine-2" {
		t.Fatalf("err = %#v", err)
	}
}
