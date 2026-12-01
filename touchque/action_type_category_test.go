package touchque

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// categoryAPI follows the API's category contract for POST/GET /action-types:
// omitted keeps, null or "" clears, a known
// value (any case) is stored lower-case, anything else is 400 invalid_request
// with field "category".
func categoryAPI(t *testing.T) (*Client, func() []map[string]interface{}) {
	t.Helper()
	var mu sync.Mutex
	var bodies []map[string]interface{}
	stored := map[string]interface{}{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.URL.Path == "/action-types" && r.Method == http.MethodPost:
			var b map[string]interface{}
			_ = json.NewDecoder(r.Body).Decode(&b)
			bodies = append(bodies, b)
			typ, _ := b["type"].(string)
			if raw, sent := b["category"]; sent {
				switch v := raw.(type) {
				case nil:
					stored[typ] = nil
				case string:
					c := strings.ToLower(strings.TrimSpace(v))
					known := c == ""
					for _, k := range ActionTypeCategories {
						known = known || c == k
					}
					if !known {
						w.WriteHeader(http.StatusBadRequest)
						_, _ = w.Write([]byte(`{"code":"invalid_request","field":"category","error":"category must be one of sign_in, payment, transfer, account, security, data_access, admin, other, or null"}`))
						return
					}
					if c == "" {
						stored[typ] = nil
					} else {
						stored[typ] = c
					}
				default:
					w.WriteHeader(http.StatusBadRequest)
					_, _ = w.Write([]byte(`{"code":"invalid_request","field":"category","error":"category must be one of sign_in, payment, transfer, account, security, data_access, admin, other, or null"}`))
					return
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"id": "a1", "type": typ, "name": b["name"], "critical": false, "active": true, "category": stored[typ]})
		case r.URL.Path == "/action-types" && r.Method == http.MethodGet:
			rows := []map[string]interface{}{}
			for typ, c := range stored {
				rows = append(rows, map[string]interface{}{"id": "a1", "type": typ, "name": typ, "active": true, "category": c})
			}
			_ = json.NewEncoder(w).Encode(rows)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	c := NewClient(&Config{APIKey: "tq_test_key", APISecret: "test_secret", BaseURL: srv.URL, TimeoutMs: 5000})
	return c, func() []map[string]interface{} {
		mu.Lock()
		defer mu.Unlock()
		return append([]map[string]interface{}(nil), bodies...)
	}
}

func strPtr(s string) *string { return &s }

func TestActionTypeCategories(t *testing.T) {
	want := []string{"sign_in", "payment", "transfer", "account", "security", "data_access", "admin", "other"}
	if strings.Join(ActionTypeCategories, ",") != strings.Join(want, ",") {
		t.Fatalf("ActionTypeCategories = %v", ActionTypeCategories)
	}
}

func TestDefineCategory(t *testing.T) {
	c, bodies := categoryAPI(t)

	// Sent as given; the API stores it lower-case and the answer parses it.
	at, err := c.ActionTypes.Define("PAYOUT", DefineOptions{Name: "Payout", Category: strPtr("Payment")})
	if err != nil {
		t.Fatal(err)
	}
	if got := bodies()[0]["category"]; got != "Payment" {
		t.Fatalf("category sent = %v", got)
	}
	if at.Category != "payment" {
		t.Fatalf("category = %q", at.Category)
	}

	// Omitted: not sent, the stored one stays.
	at, err = c.ActionTypes.Define("PAYOUT", DefineOptions{Name: "Payout"})
	if err != nil {
		t.Fatal(err)
	}
	if _, sent := bodies()[1]["category"]; sent {
		t.Fatal("category sent although it was not set")
	}
	if at.Category != "payment" {
		t.Fatalf("category not kept: %q", at.Category)
	}
	list, err := c.ActionTypes.List()
	if err != nil || len(list) != 1 || list[0].Category != "payment" {
		t.Fatalf("list = %+v, %v", list, err)
	}

	// A pointer to "" clears it: sent as null.
	at, err = c.ActionTypes.Define("PAYOUT", DefineOptions{Name: "Payout", Category: strPtr("")})
	if err != nil {
		t.Fatal(err)
	}
	if v, sent := bodies()[2]["category"]; !sent || v != nil {
		t.Fatalf("clear sent %v (sent: %v), want null", v, sent)
	}
	if at.Category != "" {
		t.Fatalf("category not cleared: %q", at.Category)
	}
	list, err = c.ActionTypes.List()
	if err != nil || len(list) != 1 || list[0].Category != "" {
		t.Fatalf("list after clear = %+v, %v", list, err)
	}

	// An unknown value: the API's 400, field category.
	_, err = c.ActionTypes.Define("PAYOUT", DefineOptions{Name: "Payout", Category: strPtr("shopping")})
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("err = %v, want *APIError", err)
	}
	if apiErr.StatusCode != 400 || apiErr.Code != "invalid_request" || apiErr.Data["field"] != "category" {
		t.Fatalf("apiErr = %+v", apiErr)
	}
}

func TestParseActionTypeCategory(t *testing.T) {
	if got := parseActionType(map[string]interface{}{"type": "LOGIN", "category": "sign_in"}).Category; got != "sign_in" {
		t.Fatalf("category = %q", got)
	}
	if got := parseActionType(map[string]interface{}{"type": "LOGIN", "category": nil}).Category; got != "" {
		t.Fatalf("null category = %q", got)
	}
	if got := parseActionType(map[string]interface{}{"type": "LOGIN"}).Category; got != "" {
		t.Fatalf("missing category = %q", got)
	}
}
