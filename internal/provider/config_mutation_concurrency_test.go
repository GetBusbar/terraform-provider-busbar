package provider

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

type mutationTestTransport func(*http.Request) (*http.Response, error)

func (f mutationTestTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

// Observing Done establishes that the second operation has reached either the
// transaction wait or its transport, without using a sleep to infer scheduling.
type mutationWaitContext struct {
	context.Context
	observed chan struct{}
	once     sync.Once
}

func (c *mutationWaitContext) Done() <-chan struct{} {
	c.once.Do(func() { close(c.observed) })
	return c.Context.Done()
}

func TestConfigMutationWaitCancellationDoesNotBlockReads(t *testing.T) {
	ctx := context.Background()
	firstRead := make(chan struct{})
	releaseFirst := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseFirst) }) }
	defer release()
	var secondDispatched, deletionDispatched, hookPutComplete atomic.Bool
	handler := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch {
		case req.URL.Path == adminPrefix+"/hooks/first" && req.Method == http.MethodGet:
			close(firstRead)
			<-releaseFirst
			w.Header().Set("ETag", `"dep_0123456789abcdef0123456789abcdef.7"`)
			_, _ = io.WriteString(w, `{"prompt":"no","user":"no","priority":0,"on_error":"reject","on_empty":null,"timeout_ms":0,"default":false,"global":false,"fires_at":[],"attachments":[],"name":"first","kind":"tap","transport":{"kind":"plugin","target":"observer"},"phase":[],"groups":[],"signals":[],"settings_keys":[]}`)
		case req.URL.Path == adminPrefix+"/config/apply" && req.Method == http.MethodPost:
			secondDispatched.Store(true)
			if !hookPutComplete.Load() {
				t.Error("config POST reached the gateway before hook PUT completed")
			}
			if req.Header.Get("If-Match") != hookGeneration8 {
				t.Error("config apply lost the verified hook transition")
			}
			w.Header().Set("ETag", hookGeneration9)
			_, _ = io.WriteString(w, `{"applied":true,"config_version":8}`)
		case req.URL.Path == adminPrefix+"/hooks/first" && req.Method == http.MethodPut:
			defer hookPutComplete.Store(true)
			w.Header().Set("ETag", hookGeneration8)
			if req.Header.Get("If-Match") != `"dep_0123456789abcdef0123456789abcdef.7"` {
				t.Error("update lost its read ETag")
			}
			_, _ = io.WriteString(w, `{"prompt":"no","user":"no","priority":0,"on_error":"reject","on_empty":null,"timeout_ms":0,"default":false,"global":false,"fires_at":[],"groups":[],"signals":[],"settings_keys":[],"attachments":[],"name":"first","kind":"tap","transport":{"kind":"plugin","target":"observer"},"phase":[],"groups":[],"signals":[],"settings_keys":[]}`)
		case req.URL.Path == adminPrefix+"/hooks/first" && req.Method == http.MethodDelete:
			deletionDispatched.Store(true)
			if req.Header.Get("If-Match") != hookGeneration9 {
				t.Error("hook delete lost the verified config transition")
			}
			w.Header().Set("ETag", hookGeneration10)
			w.WriteHeader(http.StatusNoContent)
		case req.URL.Path == adminPrefix+"/info" && req.Method == http.MethodGet:
			_, _ = io.WriteString(w, `{}`)
		default:
			t.Errorf("unexpected request: %s %s", req.Method, req.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
		}
	})
	// No HTTP client timeout: the channels below establish ordering, and the
	// watchdog only bounds a broken implementation's deadlock. A canceled waiter
	// must never enter the transport, even if a transport ignores cancellation.
	client := newAdminClient("http://gateway.invalid", "token", &http.Client{Transport: mutationTestTransport(func(req *http.Request) (*http.Response, error) {
		if req.URL.Path == adminPrefix+"/hooks" {
			secondDispatched.Store(true)
			<-req.Context().Done()
			return nil, req.Context().Err()
		}
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, req)
		return recorder.Result(), nil
	})})
	var first, second hookResource
	var config configResource
	first.client, second.client, config.client = client, client, client
	var schemaResponse resource.SchemaResponse
	first.Schema(ctx, resource.SchemaRequest{}, &schemaResponse)
	makePlan := func(name string) (tfsdk.Plan, tfsdk.State) {
		t.Helper()
		model := hookModel{Name: types.StringValue(name), Kind: types.StringValue("tap"), Module: types.StringValue("observer"), Phase: hookPhaseValue(), Settings: types.StringValue(`{}`)}
		plan := tfsdk.Plan{Schema: schemaResponse.Schema}
		state := tfsdk.State{Schema: schemaResponse.Schema}
		if diags := plan.Set(ctx, &model); diags.HasError() {
			t.Fatal(diags)
		}
		if diags := state.Set(ctx, &model); diags.HasError() {
			t.Fatal(diags)
		}
		return plan, state
	}
	firstPlan, firstState := makePlan("first")
	secondPlan, secondState := makePlan("second")
	watchdog := time.NewTimer(10 * time.Second)
	defer watchdog.Stop()
	await := func(ch <-chan struct{}) {
		t.Helper()
		select {
		case <-ch:
		case <-watchdog.C:
			t.Fatal("operation did not make progress")
		}
	}
	firstDone := make(chan struct{})
	firstReq := resource.UpdateRequest{Plan: firstPlan, State: firstState}
	initializePrivate(&firstReq.Private)
	if diags := firstReq.Private.SetKey(ctx, hookETagState, encodeETag(hookGeneration7)); diags.HasError() {
		t.Fatal(diags)
	}
	firstResponse := resource.UpdateResponse{State: firstState}
	initializePrivate(&firstResponse.Private)
	go func() {
		defer close(firstDone)
		first.Update(ctx, firstReq, &firstResponse)
	}()
	await(firstRead)
	waitCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	observed := &mutationWaitContext{Context: waitCtx, observed: make(chan struct{})}
	secondDone := make(chan struct{})
	secondResponse := resource.CreateResponse{State: secondState}
	go func() {
		defer close(secondDone)
		second.Create(observed, resource.CreateRequest{Plan: secondPlan}, &secondResponse)
	}()
	await(observed.observed)
	cancel()
	await(secondDone)
	if !secondResponse.Diagnostics.HasError() {
		t.Error("canceled mutation must report an error")
	}
	if secondDispatched.Load() {
		t.Error("second hook mutation reached transport while the first transaction was active")
	}
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		result, err := client.do(ctx, http.MethodGet, "/info", nil)
		if err != nil || result.StatusCode != http.StatusOK {
			t.Errorf("independent read failed: response=%v error=%v", result, err)
		}
	}()
	await(readDone)
	configDone := make(chan struct{})
	configWait := &mutationWaitContext{Context: ctx, observed: make(chan struct{})}
	go func() {
		defer close(configDone)
		var diagnostics diag.Diagnostics
		if version, _, ok := config.apply(configWait, `{"config":{}}`, hookGeneration7, false, &diagnostics); !ok || version.ValueInt64() != 9 {
			t.Errorf("config apply failed: %v", diagnostics)
		}
	}()
	// A valid config apply reaches the mutation gate before its transport.
	select {
	case <-configDone:
		t.Error("config apply completed while hook GET was held")
	case <-configWait.observed:
	case <-watchdog.C:
		t.Fatal("config apply did not reach the mutation gate")
	}
	release()
	await(configDone)
	await(firstDone)
	if !secondDispatched.Load() {
		t.Error("config apply did not send its POST")
	}
	if firstResponse.Diagnostics.HasError() {
		t.Fatalf("first update failed: %v", firstResponse.Diagnostics)
	}

	// A mutation after the transaction must be admitted even though an earlier
	// waiter canceled. A deadline keeps a leaked gate from hanging the suite.
	followCtx, stop := context.WithTimeout(ctx, 10*time.Second)
	defer stop()
	deleteReq := resource.DeleteRequest{State: firstResponse.State}
	initializePrivate(&deleteReq.Private)
	if diags := deleteReq.Private.SetKey(ctx, hookETagState, encodeETag(hookGeneration7)); diags.HasError() {
		t.Fatal(diags)
	}
	var deleted resource.DeleteResponse
	first.Delete(followCtx, deleteReq, &deleted)
	if deleted.Diagnostics.HasError() || !deletionDispatched.Load() {
		t.Fatalf("subsequent hook mutation failed: %v", deleted.Diagnostics)
	}
}
