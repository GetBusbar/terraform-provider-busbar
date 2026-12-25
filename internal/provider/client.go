package provider

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

// adminPrefix is the frozen v1 admin resource prefix every operation hangs off.
const adminPrefix = "/api/v1/admin"

// providerData is the shared handle the provider hands to every data source and
// resource via Configure: one admin client carrying the endpoint, credential and
// TLS settings. Its wire types are checked against the vendored admin contract
// (api/openapi.json) by contract_test.go.
type providerData struct {
	Admin *adminClient
}

// adminClient is a minimal admin-API HTTP client: it prefixes the admin path,
// sends the admin credential as Authorization: Bearer on every request (the only
// scheme busbar 1.6.0 accepts), and returns the status and response body.
type adminClient struct {
	httpClient        *http.Client
	baseURL           string // includes the admin API prefix
	authorization     string
	configMutation    chan struct{}
	configTransitions map[string]configTransition
	configHeads       map[string]string
	fullConfigGens    map[string][]uint64
	hookMutationGens  map[string]map[string][]uint64
	hookNamesETag     string
	hookNames         map[string]struct{}
	retrySleep        func(context.Context, time.Duration) error
	retryBaseDelay    time.Duration
}

type configTransition struct {
	next     string
	hookName string // Empty for full config applies or when the scope is unknown.
}

func newAdminClient(endpoint, token string, httpClient *http.Client) *adminClient {
	return &adminClient{
		httpClient:        httpClient,
		baseURL:           strings.TrimRight(endpoint, "/") + adminPrefix,
		authorization:     "Bearer " + token,
		configMutation:    make(chan struct{}, 1),
		configTransitions: make(map[string]configTransition),
		configHeads:       make(map[string]string),
		fullConfigGens:    make(map[string][]uint64),
		hookMutationGens:  make(map[string]map[string][]uint64),
	}
}

// lockConfigMutation serializes mutations of the gateway's shared config generation.
// Config refresh also takes this gate when checking acknowledged transitions.
func (c *adminClient) lockConfigMutation(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return adminRequestError(err)
	}
	select {
	case <-ctx.Done():
		return adminRequestError(ctx.Err())
	case c.configMutation <- struct{}{}:
		if err := ctx.Err(); err != nil {
			c.unlockConfigMutation()
			return adminRequestError(err)
		}
		return nil
	}
}

func (c *adminClient) unlockConfigMutation() {
	<-c.configMutation
}

// resolveConfigETag follows only this client's acknowledged mutations.
// The caller must hold the config mutation lock when accessing the chain.
func (c *adminClient) resolveConfigETag(etag string) string {
	head := etag
	hops := 0
	for ; ; hops++ {
		next := c.configHeads[head]
		if next == "" {
			break
		}
		if hops == len(c.configHeads) {
			return etag
		}
		head = next
	}
	// Compress the lookup path while retaining every transition for hook proof.
	for node := etag; hops > 1; hops-- {
		next := c.configHeads[node]
		c.configHeads[node] = head
		node = next
	}
	return head
}

// resolveHookSettingsETag advances proof only across writes to other hooks.
// The caller must hold the config mutation lock.
func (c *adminClient) resolveHookSettingsETag(saved, hookName string) string {
	head := c.resolveConfigETag(saved)
	dep, savedGen, okSaved := parseConfigETag(saved)
	headDep, headGen, okHead := parseConfigETag(head)
	if !okSaved || !okHead || dep != headDep || headGen <= savedGen {
		return saved
	}
	stopGen := headGen
	if gen, found := firstGenInRange(c.fullConfigGens[dep], savedGen, stopGen); found {
		stopGen = gen
	}
	if byHook := c.hookMutationGens[dep]; byHook != nil {
		if gen, found := firstGenInRange(byHook[hookName], savedGen, stopGen); found {
			stopGen = gen
		}
	}
	if stopGen < headGen {
		return fmt.Sprintf("%q", fmt.Sprintf("%s.%d", dep, stopGen))
	}
	return head
}

func firstGenInRange(gens []uint64, lo, hi uint64) (uint64, bool) {
	if len(gens) == 0 {
		return 0, false
	}
	idx := sort.Search(len(gens), func(i int) bool { return gens[i] >= lo })
	if idx < len(gens) && gens[idx] < hi {
		return gens[idx], true
	}
	return 0, false
}

func insertSortedGen(gens []uint64, gen uint64) []uint64 {
	n := len(gens)
	if n == 0 || gens[n-1] < gen {
		return append(gens, gen)
	}
	idx := sort.Search(n, func(i int) bool { return gens[i] >= gen })
	if idx < n && gens[idx] == gen {
		return gens
	}
	gens = append(gens, 0)
	copy(gens[idx+1:], gens[idx:])
	gens[idx] = gen
	return gens
}

func (c *adminClient) recordConfigTransition(before, after string) {
	c.recordHookTransition(before, after, "")
}

func (c *adminClient) recordHookTransition(before, after, name string) {
	if nextConfigGeneration(before, after) {
		c.configTransitions[before] = configTransition{next: after, hookName: name}
		c.configHeads[before] = after
		if dep, gen, ok := parseConfigETag(before); ok {
			if name == "" {
				c.fullConfigGens[dep] = insertSortedGen(c.fullConfigGens[dep], gen)
			} else {
				byHook := c.hookMutationGens[dep]
				if byHook == nil {
					byHook = make(map[string][]uint64)
					c.hookMutationGens[dep] = byHook
				}
				byHook[name] = insertSortedGen(byHook[name], gen)
			}
		}
	}
}

// The config mutation lock protects the registry index and its generation.
func (c *adminClient) invalidateHookNames() {
	c.hookNamesETag = ""
	c.hookNames = nil
}

func (c *adminClient) recordHookMutation(before, after, name string, created bool) {
	if !c.advanceHookNames(before, after, name) {
		return
	}
	if created {
		c.hookNames[name] = struct{}{}
	} else {
		delete(c.hookNames, name)
	}
}

func (c *adminClient) advanceHookNames(before, after, name string) bool {
	c.recordHookTransition(before, after, name)
	if c.hookNamesETag != before || !nextConfigGeneration(before, after) {
		c.invalidateHookNames()
		return false
	}
	c.hookNamesETag = after
	return true
}

func nextConfigGeneration(before, after string) bool {
	oldDeployment, oldGeneration, oldOK := parseConfigETag(before)
	newDeployment, newGeneration, newOK := parseConfigETag(after)
	return oldOK && newOK && oldDeployment == newDeployment && newGeneration > oldGeneration && newGeneration-oldGeneration == 1
}

func parseConfigETag(etag string) (string, uint64, bool) {
	if !strongETag(etag) {
		return "", 0, false
	}
	deployment, value, found := strings.Cut(etag[1:len(etag)-1], ".")
	generation, err := strconv.ParseUint(value, 10, 64)
	if !found || !validDeploymentID(deployment) || err != nil {
		return "", 0, false
	}
	return deployment, generation, true
}

func validDeploymentID(id string) bool {
	if len(id) != len("dep_")+32 || !strings.HasPrefix(id, "dep_") {
		return false
	}
	for i := len("dep_"); i < len(id); i++ {
		c := id[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func validETag(etag string) string {
	if strongETag(etag) {
		return etag
	}
	return ""
}

// adminResponse holds the status, body, and ETag of an admin call.
type adminResponse struct {
	StatusCode int
	Body       []byte
	ETag       string
}

// adminError is the frozen v1 admin error envelope {"error":{"code,reason,message}}.
type adminError struct {
	Error struct {
		Code   string `json:"code"`
		Reason string `json:"reason"`
	} `json:"error"`
}

// strongETag accepts one quoted, non-weak entity tag.
func strongETag(tag string) bool {
	if len(tag) < 3 || tag[0] != '"' || tag[len(tag)-1] != '"' {
		return false
	}
	for i := 1; i < len(tag)-1; i++ {
		if tag[i] < 0x21 || tag[i] == '"' || tag[i] == 0x7f {
			return false
		}
	}
	return true
}

func encodeETag(etag string) []byte {
	if etag == "" {
		return nil
	}
	encoded, _ := json.Marshal(etag)
	return encoded
}

// do issues an admin request with an optional JSON body and an admin-relative path.
func (c *adminClient) do(ctx context.Context, method, path string, body any) (*adminResponse, error) {
	return c.doIfMatch(ctx, method, path, body, "")
}

// doIfMatch sends an optional exact ETag precondition with a JSON request.
func (c *adminClient) doIfMatch(ctx context.Context, method, path string, body any, etag string) (*adminResponse, error) {
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("marshaling request body: %w", err)
		}
		reader = bytes.NewReader(raw)
	}

	return c.doJSONIfMatch(ctx, method, path, reader, etag)
}

func (c *adminClient) doJSONIfMatch(ctx context.Context, method, path string, body io.Reader, etag string) (*adminResponse, error) {
	return c.doJSONWithHeaders(ctx, method, path, body, etag, "")
}

const (
	maxRateLimitRetries   = 5
	maxRetryAfter         = 60 * time.Second
	defaultRetryBaseDelay = time.Second
)

func parseRetryAfter(header string, now time.Time) (time.Duration, bool) {
	header = strings.TrimSpace(header)
	if header == "" {
		return 0, false
	}
	if secs, err := strconv.ParseInt(header, 10, 64); err == nil {
		if secs < 0 {
			return 0, true
		}
		if secs > int64(maxRetryAfter/time.Second)+1 {
			return maxRetryAfter + time.Second, true
		}
		return time.Duration(secs) * time.Second, true
	}
	if when, err := http.ParseTime(header); err == nil {
		delay := when.Sub(now)
		if delay < 0 {
			return 0, true
		}
		return delay, true
	}
	return 0, false
}

func (c *adminClient) sleepForRetry(ctx context.Context, delay time.Duration) error {
	if c.retrySleep != nil {
		return c.retrySleep(ctx, delay)
	}
	if delay <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (c *adminClient) doJSONWithHeaders(ctx context.Context, method, path string, body io.Reader, etag, action string) (*adminResponse, error) {
	var bodyBytes []byte
	if body != nil {
		var err error
		bodyBytes, err = io.ReadAll(body)
		if err != nil {
			return nil, fmt.Errorf("reading request body: %w", err)
		}
	}

	baseDelay := c.retryBaseDelay
	if baseDelay <= 0 {
		baseDelay = defaultRetryBaseDelay
	}

	for attempt := 0; ; attempt++ {
		var reqBody io.Reader
		if body != nil {
			reqBody = bytes.NewReader(bodyBytes)
		}
		req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, reqBody)
		if err != nil {
			return nil, fmt.Errorf("building request: %w", err)
		}
		req.Header.Set("Authorization", c.authorization)
		if etag != "" {
			req.Header.Set("If-Match", etag)
		}
		if action != "" {
			req.Header.Set("Idempotency-Key", action)
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}

		resp, err := c.httpClient.Do(req)
		if err != nil {
			return nil, adminRequestError(err)
		}

		if resp.StatusCode == http.StatusTooManyRequests && attempt < maxRateLimitRetries {
			delay, ok := parseRetryAfter(resp.Header.Get("Retry-After"), time.Now())
			if !ok {
				delay = baseDelay << attempt
				if delay > maxRetryAfter {
					delay = maxRetryAfter
				}
			}
			if delay <= maxRetryAfter {
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
				resp.Body.Close()
				if sleepErr := c.sleepForRetry(ctx, delay); sleepErr != nil {
					return nil, adminRequestError(sleepErr)
				}
				continue
			}
		}

		result := &adminResponse{
			StatusCode: resp.StatusCode,
			ETag:       strings.Join(resp.Header.Values("ETag"), ","),
		}
		raw, readErr := readAdminBody(resp.Body)
		resp.Body.Close()
		if readErr != nil {
			// A mutation caller may still need the acknowledged status and ETag.
			return result, fmt.Errorf("reading response body: %w", readErr)
		}
		result.Body = raw
		return result, nil
	}
}

// decode unmarshals the response body into v.
func (r *adminResponse) decode(v any) error {
	if err := json.Unmarshal(r.Body, v); err != nil {
		return fmt.Errorf("decoding response (%d): invalid JSON response", r.StatusCode)
	}
	return nil
}

func (r *adminResponse) errorCode() string {
	var e adminError
	if json.Unmarshal(r.Body, &e) != nil {
		return ""
	}
	return e.Error.Code
}

func (r *adminResponse) errorReason() string {
	var e adminError
	if r == nil || json.Unmarshal(r.Body, &e) != nil {
		return ""
	}
	return strings.TrimSpace(e.Error.Reason)
}

// errorMessage exposes only recognized error codes, never untrusted response text.
func (r *adminResponse) errorMessage() string {
	switch code := r.errorCode(); code {
	case "not_found", "unauthorized", "method_not_allowed", "forbidden", "invalid_request", "version_conflict", "conflict", "rate_limited", "internal", "unpriced_class", "unavailable", "precondition_required", "request_too_large", "idempotency_mismatch", "mutation_applied", "action_in_flight":
		return code
	}
	return "admin request failed (response body omitted)"
}

func (r *adminResponse) ambiguousConflict() bool {
	if r.StatusCode != http.StatusConflict {
		return false
	}
	code := r.errorCode()
	return code == "mutation_applied" || r.errorReason() == "mutation_applied" || strings.TrimSpace(code) == ""
}

func (r *adminResponse) versionConflict() bool {
	return r != nil && (r.StatusCode == http.StatusPreconditionFailed ||
		(r.StatusCode == http.StatusConflict && r.errorMessage() == "version_conflict"))
}

const maxAdminBody = 16 << 20

func readAdminBody(body io.Reader) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(body, maxAdminBody+1))
	if err != nil {
		return nil, fmt.Errorf("failed to read admin response body")
	}
	if len(raw) > maxAdminBody {
		return nil, fmt.Errorf("admin response exceeds 16 MiB")
	}
	return raw, nil
}

// preSendRequestError marks a sanitized transport error that failed before any
// HTTP request bytes were sent (DNS resolution, TCP dial, or TLS certificate
// verification / handshake).
type preSendRequestError struct {
	msg string
}

func (e preSendRequestError) Error() string { return e.msg }

func isPreSendRequestError(err error) bool {
	var preSend preSendRequestError
	return errors.As(err, &preSend)
}

func isPreSendTransportError(err error) bool {
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return true
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Op == "dial" {
		return true
	}
	var unknownAuth x509.UnknownAuthorityError
	if errors.As(err, &unknownAuth) {
		return true
	}
	var hostErr x509.HostnameError
	if errors.As(err, &hostErr) {
		return true
	}
	var certInvalid x509.CertificateInvalidError
	if errors.As(err, &certInvalid) {
		return true
	}
	var sysRoots x509.SystemRootsError
	if errors.As(err, &sysRoots) {
		return true
	}
	var certVerify *tls.CertificateVerificationError
	if errors.As(err, &certVerify) {
		return true
	}
	var recordHeader tls.RecordHeaderError
	return errors.As(err, &recordHeader)
}

// Transport errors can contain a peer-controlled malformed status line or trailer.
func adminRequestError(err error) error {
	preSend := isPreSendTransportError(err)
	if errors.Is(err, context.Canceled) {
		return fmt.Errorf("admin request canceled")
	}
	var networkError net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &networkError) && networkError.Timeout()) {
		if preSend {
			return preSendRequestError{msg: "admin request timed out"}
		}
		return fmt.Errorf("admin request timed out")
	}
	msg := "admin request failed; check the endpoint, TLS configuration, and network connectivity"
	if preSend {
		return preSendRequestError{msg: msg}
	}
	return fmt.Errorf("%s", msg)
}
