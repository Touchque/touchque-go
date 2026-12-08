package touchque

import (
	"context"
	"crypto/rand"
	"net/http"
	"regexp"
)

// RequestIDHeader is the header every API request carries and Touchque answers with.
const RequestIDHeader = "X-Request-Id"

var validRequestID = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

const requestIDAlphabet = "abcdefghijklmnopqrstuvwxyz234567"

// WithRequestID returns a client whose API calls send id as X-Request-Id, so
// Touchque's error reports and your logs share one id: call it once per
// incoming request (tq.WithRequestID(r.Header.Get("X-Request-Id")).Login…).
// The copy shares the configuration and connection pool. An id that is not
// 1-64 of A-Z a-z 0-9 . _ - is ignored: its calls send a new "rq_" id.
func (c *Client) WithRequestID(id string) *Client {
	if c.config == nil {
		return c
	}
	cp := *c.config
	cp.RequestID = func(context.Context) string { return id }
	return newClient(&cp)
}

// IsValidRequestID reports whether Touchque keeps id as sent: 1-64 of A-Z a-z 0-9 . _ -.
func IsValidRequestID(id string) bool {
	return validRequestID.MatchString(id)
}

// NewRequestID returns a new id: "rq_" and 16 random lowercase base32 characters.
func NewRequestID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	out := make([]byte, 0, 19)
	out = append(out, "rq_"...)
	for _, c := range b {
		out = append(out, requestIDAlphabet[c&31])
	}
	return string(out)
}

// outgoingRequestID is the id to send: Config.RequestID's when valid, else a new one.
func outgoingRequestID(ctx context.Context, cfg *Config) string {
	if cfg != nil && cfg.RequestID != nil {
		if id := safeRequestID(ctx, cfg.RequestID); IsValidRequestID(id) {
			return id
		}
	}
	return NewRequestID()
}

func safeRequestID(ctx context.Context, f func(context.Context) string) (id string) {
	defer func() {
		if recover() != nil {
			id = ""
		}
	}()
	if ctx == nil {
		ctx = context.Background()
	}
	return f(ctx)
}

// answeredRequestID is the id Touchque answered with: the response header,
// else (on a 5xx only) the body's requestId, else the one sent. A 4xx body's
// requestId is an approval request's id.
func answeredRequestID(resp *http.Response, body map[string]interface{}) string {
	if resp != nil {
		if h := resp.Header.Get(RequestIDHeader); h != "" {
			return h
		}
	}
	if s, ok := body["requestId"].(string); ok && s != "" && resp != nil && resp.StatusCode >= 500 {
		return s
	}
	if resp != nil && resp.Request != nil {
		return resp.Request.Header.Get(RequestIDHeader)
	}
	return ""
}
