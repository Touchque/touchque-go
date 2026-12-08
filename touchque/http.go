package touchque

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"time"
)

const sdkVersion = "6.3.0"

type httpClient struct {
	config *Config
	client *http.Client
}

func newHTTPClient(config *Config) *httpClient {
	return &httpClient{
		config: config,
		client: &http.Client{
			Timeout: time.Duration(config.TimeoutMs) * time.Millisecond,
			// An API endpoint should never redirect; following one could
			// replay the signed auth headers to another host.
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

// buildQuery returns a deterministic query string: keys sorted, `?`-prefixed (or "").
func buildQuery(params map[string]string) string {
	if len(params) == 0 {
		return ""
	}
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	v := url.Values{}
	for _, k := range keys {
		v.Set(k, params[k])
	}
	return "?" + v.Encode()
}

func (h *httpClient) post(endpoint string, body interface{}) (map[string]interface{}, error) {
	return h.postCtx(context.Background(), endpoint, body)
}

// postCtx is post bound to ctx: cancelling ctx aborts the request.
func (h *httpClient) postCtx(ctx context.Context, endpoint string, body interface{}) (map[string]interface{}, error) {
	var bodyBytes []byte
	var err error
	if body != nil {
		bodyBytes, err = json.Marshal(body)
		if err != nil {
			return nil, err
		}
	} else {
		bodyBytes = []byte("{}")
	}
	return h.sendCtx(ctx, "POST", endpoint, bodyBytes)
}

// put and patch send a JSON body like post.
func (h *httpClient) put(endpoint string, body interface{}) (map[string]interface{}, error) {
	return h.sendJSON("PUT", endpoint, body)
}

func (h *httpClient) patch(endpoint string, body interface{}) (map[string]interface{}, error) {
	return h.sendJSON("PATCH", endpoint, body)
}

func (h *httpClient) sendJSON(method, endpoint string, body interface{}) (map[string]interface{}, error) {
	bodyBytes := []byte("{}")
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		bodyBytes = b
	}
	return h.send(method, endpoint, bodyBytes)
}

func (h *httpClient) get(endpoint string) (map[string]interface{}, error) {
	return h.getWithQuery(endpoint, nil)
}

func (h *httpClient) getWithQuery(endpoint string, params map[string]string) (map[string]interface{}, error) {
	return h.getWithQueryCtx(context.Background(), endpoint, params)
}

// getWithQueryCtx is getWithQuery bound to ctx: cancelling ctx aborts the request.
func (h *httpClient) getWithQueryCtx(ctx context.Context, endpoint string, params map[string]string) (map[string]interface{}, error) {
	return h.sendCtx(ctx, "GET", endpoint+buildQuery(params), nil)
}

// getText is a GET whose answer is a file (CSV or JSON lines), returned as text.
func (h *httpClient) getText(endpoint string) (string, error) {
	_, respBody, resp, err := h.do("GET", endpoint, nil)
	if err != nil {
		return "", err
	}
	if resp.StatusCode >= 400 {
		var result map[string]interface{}
		_ = json.Unmarshal(respBody, &result)
		return "", apiErrorFrom(resp, result)
	}
	return string(respBody), nil
}

func (h *httpClient) delete(endpoint string) (map[string]interface{}, error) {
	return h.send("DELETE", endpoint, nil)
}

func (h *httpClient) send(method, pathWithQuery string, bodyBytes []byte) (map[string]interface{}, error) {
	return h.sendCtx(context.Background(), method, pathWithQuery, bodyBytes)
}

func (h *httpClient) sendCtx(ctx context.Context, method, pathWithQuery string, bodyBytes []byte) (map[string]interface{}, error) {
	_, respBody, resp, err := h.doCtx(ctx, method, pathWithQuery, bodyBytes)
	if err != nil {
		return nil, err
	}

	var result map[string]interface{}
	if len(respBody) > 0 {
		if err := json.Unmarshal(respBody, &result); err != nil {
			result = make(map[string]interface{})
		}
	}
	if resp.StatusCode >= 400 {
		return nil, apiErrorFrom(resp, result)
	}
	return result, nil
}

// sendArray is for endpoints whose success body is a bare JSON array (e.g.
// GET /action-types), which send()/map[string]interface{} can't represent.
func (h *httpClient) sendArray(method, pathWithQuery string, bodyBytes []byte) ([]map[string]interface{}, error) {
	_, respBody, resp, err := h.do(method, pathWithQuery, bodyBytes)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 400 {
		var errResult map[string]interface{}
		_ = json.Unmarshal(respBody, &errResult)
		return nil, apiErrorFrom(resp, errResult)
	}
	var result []map[string]interface{}
	if len(respBody) > 0 {
		if err := json.Unmarshal(respBody, &result); err != nil {
			return nil, &NetworkError{Message: "touchque: could not decode the response: " + err.Error()}
		}
	}
	return result, nil
}

func (h *httpClient) do(method, pathWithQuery string, bodyBytes []byte) (int, []byte, *http.Response, error) {
	return h.doCtx(context.Background(), method, pathWithQuery, bodyBytes)
}

func (h *httpClient) doCtx(ctx context.Context, method, pathWithQuery string, bodyBytes []byte) (int, []byte, *http.Response, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	reqURL := h.config.BaseURL + pathWithQuery

	var reader io.Reader
	if bodyBytes != nil {
		reader = bytes.NewBuffer(bodyBytes)
	}
	req, err := http.NewRequestWithContext(ctx, method, reqURL, reader)
	if err != nil {
		return 0, nil, nil, err
	}

	timestamp := strconv.FormatInt(time.Now().UnixMilli(), 10)
	// 16 bytes / 32 hex chars — the API requires at least 16 hex chars.
	nonceBytes := make([]byte, 16)
	if _, err := rand.Read(nonceBytes); err != nil {
		return 0, nil, nil, &ConfigError{Message: "touchque: could not generate a nonce: " + err.Error()}
	}
	nonce := hex.EncodeToString(nonceBytes)

	signature := h.signRequest(method, pathWithQuery, bodyBytes, timestamp, nonce)

	requestID := outgoingRequestID(ctx, h.config)
	req.Header.Set(RequestIDHeader, requestID)
	req.Header.Set("x-api-key", h.config.APIKey)
	req.Header.Set("x-signature", signature)
	req.Header.Set("x-timestamp", timestamp)
	req.Header.Set("x-nonce", nonce)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "touchque-go-sdk/"+sdkVersion)

	resp, err := h.client.Do(req)
	if err != nil {
		return 0, nil, nil, &NetworkError{Message: "Network error: " + err.Error(), RequestID: requestID}
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, nil, nil, &NetworkError{Message: "Network error: could not read the response body: " + err.Error(), RequestID: requestID}
	}
	return resp.StatusCode, respBody, resp, nil
}

func apiErrorFrom(resp *http.Response, result map[string]interface{}) *APIError {
	errMsg := "Unknown API Error"
	if msg, ok := result["error"].(string); ok && msg != "" {
		errMsg = msg
	} else if msg, ok := result["message"].(string); ok && msg != "" {
		errMsg = msg
	}
	apiErr := &APIError{StatusCode: resp.StatusCode, Message: errMsg, Data: result}
	if c, ok := result["code"].(string); ok {
		apiErr.Code = c
	}
	if r, ok := result["reason"].(string); ok {
		apiErr.Reason = r
	}
	if cc, ok := result["caseCode"].(string); ok {
		apiErr.CaseCode = cc
	}
	apiErr.RequestID = answeredRequestID(resp, result)
	if f, ok := result["feature"].(string); ok {
		apiErr.Feature = f
	}
	if a, ok := result["attemptsLeft"].(float64); ok {
		apiErr.AttemptsLeft = int(a)
	}
	if ra, ok := result["retryAfter"].(float64); ok {
		apiErr.RetryAfter = int(ra)
	} else if h := resp.Header.Get("Retry-After"); h != "" {
		if n, err := strconv.Atoi(h); err == nil {
			apiErr.RetryAfter = n
		}
	}
	// risk_unavailable is retryable: 30 seconds when the API names no wait.
	if apiErr.riskUnavailable() && apiErr.RetryAfter <= 0 {
		apiErr.RetryAfter = 30
	}
	return apiErr
}

func (h *httpClient) signRequest(method string, pathWithQuery string, body []byte, timestamp string, nonce string) string {
	hasher := sha256.New()
	hasher.Write(body)
	bodyHash := hex.EncodeToString(hasher.Sum(nil))

	message := method + ":" + pathWithQuery + ":" + timestamp + ":" + nonce + ":" + bodyHash

	mac := hmac.New(sha256.New, []byte(h.config.APISecret))
	mac.Write([]byte(message))
	return hex.EncodeToString(mac.Sum(nil))
}
