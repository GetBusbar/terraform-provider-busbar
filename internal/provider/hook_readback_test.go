package provider

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

func TestHookFallbackFieldsReadback(t *testing.T) {
	ctx := context.Background()
	var schemaResponse resource.SchemaResponse
	(&hookResource{}).Schema(ctx, resource.SchemaRequest{}, &schemaResponse)
	for _, field := range []string{"on_empty", "default"} {
		attribute := schemaResponse.Schema.Attributes[field]
		if !attribute.IsOptional() || !attribute.IsComputed() {
			t.Fatalf("%s must be optional/computed so an omitted configuration can read back the server default", field)
		}
	}
	if _, exists := schemaResponse.Schema.Attributes["signals"]; exists {
		t.Fatal("signals is outside the existing Terraform hook attribute surface")
	}

	for _, tc := range []struct {
		name        string
		fields      string
		wantOnEmpty types.String
		wantDefault types.Bool
	}{
		{"weighted", `"on_empty":"weighted","default":true`, types.StringValue("weighted"), types.BoolValue(true)},
		{"reject", `"on_empty":"reject","default":false`, types.StringValue("reject"), types.BoolValue(false)},
		{"first", `"on_empty":"first","default":true`, types.StringValue("first"), types.BoolValue(true)},
		{"defaults", `"on_empty":null,"default":false`, types.StringNull(), types.BoolValue(false)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if req.Method != http.MethodGet || req.URL.Path != adminPrefix+"/hooks/observer" {
					t.Errorf("unexpected request: %s %s", req.Method, req.URL.Path)
				}
				_, _ = io.WriteString(w, `{"prompt":"no","user":"no","priority":0,"on_error":"reject","timeout_ms":0,"global":false,"fires_at":[],"groups":[],"signals":[],"settings_keys":[],"attachments":[],"name":"observer","kind":"gate","transport":{"kind":"plugin","target":"observer"},"phase":[],`+tc.fields+`}`)
			}))
			defer server.Close()
			var r hookResource
			r.client = newAdminClient(server.URL, "token", server.Client())
			state := tfsdk.State{Schema: schemaResponse.Schema}
			// A refresh must replace prior values, including clearing a prior policy
			// when the current response reports null or the default false.
			model := hookModel{
				Name:    types.StringValue("observer"),
				Phase:   hookPhaseValue("request"),
				OnEmpty: types.StringValue("stale-policy"),
				Default: types.BoolValue(true),
			}
			if diagnostics := state.Set(ctx, &model); diagnostics.HasError() {
				t.Fatal(diagnostics)
			}
			response := resource.ReadResponse{State: state}
			r.Read(ctx, resource.ReadRequest{State: state}, &response)
			if response.Diagnostics.HasError() {
				t.Fatal(response.Diagnostics)
			}
			if diagnostics := response.State.Get(ctx, &model); diagnostics.HasError() {
				t.Fatal(diagnostics)
			}
			if !model.OnEmpty.Equal(tc.wantOnEmpty) || !model.Default.Equal(tc.wantDefault) {
				t.Fatalf("readback on_empty=%s default=%s, want on_empty=%s default=%s", model.OnEmpty, model.Default, tc.wantOnEmpty, tc.wantDefault)
			}
		})
	}
}

func TestHookReadbackDetectsSettingKeysAndKeepsExactTimeout(t *testing.T) {
	ctx := context.Background()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"prompt":"no","user":"no","priority":0,"on_error":"reject","global":false,"phase":[],"fires_at":[],"groups":[],"signals":[],"attachments":[],"name":"observer","kind":"tap","transport":{"kind":"plugin","target":"observer"},"on_empty":null,"default":false,"timeout_ms":18446744073709551615,"settings_keys":["remote"]}`)
	}))
	defer server.Close()
	var r hookResource
	r.client = newAdminClient(server.URL, "token", server.Client())
	var schemaResponse resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &schemaResponse)
	for _, settings := range []types.String{types.StringNull(), types.StringValue(`{"local":1}`), types.StringValue(`{"remote":1}`)} {
		model := nullHookModel("observer")
		model.Settings = settings
		state := tfsdk.State{Schema: schemaResponse.Schema}
		if diags := state.Set(ctx, &model); diags.HasError() {
			t.Fatal(diags)
		}
		response := resource.ReadResponse{State: state}
		r.Read(ctx, resource.ReadRequest{State: state}, &response)
		if response.Diagnostics.HasError() {
			t.Fatal(response.Diagnostics)
		}
		if diags := response.State.Get(ctx, &model); diags.HasError() {
			t.Fatal(diags)
		}
		wantSettings := settings
		if settings.ValueString() == `{"local":1}` {
			wantSettings = types.StringNull()
		}
		if !model.Settings.Equal(wantSettings) {
			t.Fatal("refresh did not preserve matching or imported settings and clear drift")
		}
		cfg, err := r.buildCfg(&model)
		if err != nil {
			t.Fatal(err)
		}
		timeout, err := json.Marshal(cfg.TimeoutMS)
		if err != nil || string(timeout) != "18446744073709551615" {
			t.Fatalf("unsigned timeout did not round-trip: %s, %v", timeout, err)
		}
	}
}

func TestHookReadClearsModuleWithoutPluginTransport(t *testing.T) {
	ctx := context.Background()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodGet || req.URL.Path != adminPrefix+"/hooks/observer" {
			t.Errorf("unexpected request: %s %s", req.Method, req.URL.Path)
		}
		_, _ = io.WriteString(w, strings.Replace(observerView, `"kind":"plugin","target":"observer"`, `"kind":"none","target":null`, 1))
	}))
	defer server.Close()

	r := hookResource{managedResource: managedResource{client: newAdminClient(server.URL, "token", server.Client())}}
	state := observerState(t, &r)
	response := resource.ReadResponse{State: state}
	r.Read(ctx, resource.ReadRequest{State: state}, &response)
	assertDiagnostic(t, response.Diagnostics, "")
	var result hookModel
	if diags := response.State.Get(ctx, &result); diags.HasError() {
		t.Fatal(diags)
	}
	if !result.Module.IsNull() {
		t.Fatalf("module = %s, want null", result.Module)
	}
}

func TestHookReadRequiresCompleteProjection(t *testing.T) {
	for _, tc := range []struct {
		name      string
		body      string
		wantError string
	}{
		{"name_only", `{"name":"observer"}`, "Incomplete hook response"},
		{"missing_nullable_on_empty", strings.Replace(observerView, `"on_empty":null,`, "", 1), "Incomplete hook response"},
		{"missing_nullable_transport_target", strings.Replace(observerView, `,"target":"observer"`, "", 1), "Incomplete hook response"},
		{"none_with_target", strings.Replace(observerView, `"kind":"plugin"`, `"kind":"none"`, 1), "Incomplete hook response"},
		{"none_with_empty_target", strings.Replace(observerView, `"kind":"plugin","target":"observer"`, `"kind":"none","target":""`, 1), "Incomplete hook response"},
		{"zero_values", strings.Replace(observerView, `"priority":9`, `"priority":0`, 1), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, tc.body)
			}))
			defer server.Close()
			var r hookResource
			r.client = newAdminClient(server.URL, "token", server.Client())
			state := observerState(t, &r)
			response := resource.ReadResponse{State: state}
			r.Read(ctx, resource.ReadRequest{State: state}, &response)
			assertDiagnostic(t, response.Diagnostics, tc.wantError)
			if tc.wantError != "" {
				if !response.State.Raw.Equal(state.Raw) {
					t.Fatalf("incomplete read changed state: %s", response.State.Raw)
				}
				return
			}
			var model hookModel
			if diags := response.State.Get(ctx, &model); diags.HasError() {
				t.Fatal(diags)
			}
			cfg, err := r.buildCfg(&model)
			if err != nil {
				t.Fatal(err)
			}
			if cfg.TimeoutMS == nil || *cfg.TimeoutMS != 0 || !model.Default.Equal(types.BoolValue(false)) ||
				!model.Global.Equal(types.BoolValue(false)) || !model.Priority.Equal(types.Int64Value(0)) ||
				!model.Phase.Equal(hookPhaseValue()) {
				t.Fatalf("zero values were not retained: %+v", model)
			}
		})
	}
}
