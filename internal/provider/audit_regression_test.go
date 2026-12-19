package provider

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	tfprovider "github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

func TestAdminRedirectDoesNotDiscloseToken(t *testing.T) {
	var received atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { received.Store(true) }))
	defer target.Close()
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer credential" {
			t.Error("admin token missing from initial request")
		}
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer source.Close()
	c, err := buildHTTPClient(busbarProviderModel{})
	if err != nil {
		t.Fatal(err)
	}
	if c.Timeout <= 0 {
		t.Fatal("admin requests need a finite timeout")
	}
	resp, err := newAdminClient(source.URL, "credential", c).do(context.Background(), http.MethodGet, "/info", nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusTemporaryRedirect || received.Load() {
		t.Fatal("admin request followed redirect")
	}
}

type repeatedByteReader struct{}

func (repeatedByteReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 'x'
	}
	return len(p), nil
}
func TestAdminResponseBound(t *testing.T) {
	if _, err := readAdminBody(io.LimitReader(repeatedByteReader{}, maxAdminBody)); err != nil {
		t.Fatal(err)
	}
	if _, err := readAdminBody(repeatedByteReader{}); err == nil {
		t.Fatal("unbounded response accepted")
	}
}
func TestAdminErrorDoesNotEchoSecrets(t *testing.T) {
	for _, body := range []string{`secret`, `{"error":{"message":"secret","code":"invalid_request"}}`, `{"error":{"message":"secret","code":"secret"}}`} {
		if strings.Contains((&adminResponse{Body: []byte(body)}).errorMessage(), "secret") {
			t.Fatal("secret echoed")
		}
	}
}
func TestKeyPoolsAndSignedTokenContract(t *testing.T) {
	empty := []string{}
	for _, tc := range []struct {
		pools *[]string
		want  string
	}{{nil, `{"name":"key"}`}, {&empty, `{"name":"key","allowed_pools":[]}`}} {
		b, err := json.Marshal(createKeyReq{Name: "key", AllowedPools: tc.pools})
		if err != nil {
			t.Fatal(err)
		}
		if string(b) != tc.want {
			t.Fatalf("got %s want %s", b, tc.want)
		}
	}
	var view keyView
	if err := json.Unmarshal([]byte(`{"token":"signed-token","allowed_pools":[]}`), &view); err != nil {
		t.Fatal(err)
	}
	if view.Token == nil || *view.Token != "signed-token" {
		t.Fatal("minted token lost")
	}
	// A configured empty allowlist reads back as the same empty list.
	m := nullKeyModel("vk_1")
	m.AllowedPools = types.ListValueMust(types.StringType, nil)
	applyKeyView(&m, &view, func(a, b string) { t.Fatal(a, b) })
	if m.AllowedPools.IsNull() || len(m.AllowedPools.Elements()) != 0 {
		t.Fatal("configured empty allowlist changed")
	}
	// Deny by default: an omitted allowlist is stored as [] and stays omitted.
	m = nullKeyModel("vk_1")
	applyKeyView(&m, &view, func(a, b string) { t.Fatal(a, b) })
	if !m.AllowedPools.IsNull() {
		t.Fatal("omitted allowlist read back as a configured list")
	}
	view.AllowedPools = []string{"*"}
	applyKeyView(&m, &view, func(a, b string) { t.Fatal(a, b) })
	if len(m.AllowedPools.Elements()) != 1 {
		t.Fatal("a server-side grant was hidden")
	}
}

// nullKeyModel is a virtual key model whose collection attributes are typed nulls.
func nullKeyModel(id string) virtualKeyModel {
	return virtualKeyModel{ID: types.StringValue(id), Name: types.StringValue("key"), AllowedPools: types.ListNull(types.StringType), Labels: types.MapNull(types.StringType)}
}

// nullHookModel is a hook model whose list attribute is a typed null.
func nullHookModel(name string) hookModel {
	return hookModel{Name: types.StringValue(name), Phase: types.ListNull(types.StringType)}
}
func TestHookRedactedSettingsPreserved(t *testing.T) {
	m := hookModel{Settings: types.StringValue(`{ "token": "sensitive" }`)}
	var view hookView
	if err := json.Unmarshal([]byte(observerView), &view); err != nil {
		t.Fatal(err)
	}
	applyHookView(&m, &view)
	if m.Settings.ValueString() != `{ "token": "sensitive" }` {
		t.Fatal("redacted read destroyed configured settings")
	}
}
func TestConfigDocumentSensitive(t *testing.T) {
	var response resource.SchemaResponse
	(&configResource{}).Schema(context.Background(), resource.SchemaRequest{}, &response)
	if !response.Schema.Attributes["document"].IsSensitive() {
		t.Fatal("config credentials exposed in plans")
	}
}

func TestUnknownTLSRefused(t *testing.T) {
	for _, cfg := range []busbarProviderModel{{Insecure: types.BoolUnknown()}, {CACertPEM: types.StringUnknown()}, {ClientCertPEM: types.StringUnknown()}, {ClientKeyPEM: types.StringUnknown()}} {
		if _, err := buildHTTPClient(cfg); err == nil {
			t.Fatal("unknown TLS configuration accepted")
		}
	}
}

func generateTestCert(t *testing.T, cn string, isCA bool, signer *x509.Certificate, signerKey *ecdsa.PrivateKey, ips []net.IP, eku []x509.ExtKeyUsage) (*x509.Certificate, *ecdsa.PrivateKey, string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           eku,
		BasicConstraintsValid: true,
		IsCA:                  isCA,
		IPAddresses:           ips,
	}
	if isCA {
		tmpl.KeyUsage |= x509.KeyUsageCertSign
	}
	parent, parentKey := tmpl, key
	if signer != nil {
		parent, parentKey = signer, signerKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
	return parsed, key, certPEM, keyPEM
}

func TestBuildHTTPClientTLSAndMTLS(t *testing.T) {
	caCert, caKey, caPEM, _ := generateTestCert(t, "test-ca", true, nil, nil, nil, nil)
	_, _, srvCertPEM, srvKeyPEM := generateTestCert(t, "127.0.0.1", false, caCert, caKey, []net.IP{net.ParseIP("127.0.0.1")}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})
	srvTLSCert, err := tls.X509KeyPair([]byte(srvCertPEM), []byte(srvKeyPEM))
	if err != nil {
		t.Fatal(err)
	}
	_, _, cliCertPEM, cliKeyPEM := generateTestCert(t, "busbar-terraform-client", false, caCert, caKey, nil, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	_, _, otherCertPEM, _ := generateTestCert(t, "other-client", false, caCert, caKey, nil, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})

	caPool := x509.NewCertPool()
	caPool.AddCert(caCert)

	// Unpaired, mismatched, or invalid TLS inputs are refused.
	for _, tc := range []struct {
		name string
		cfg  busbarProviderModel
	}{
		{"cert_without_key", busbarProviderModel{ClientCertPEM: types.StringValue(cliCertPEM)}},
		{"key_without_cert", busbarProviderModel{ClientKeyPEM: types.StringValue(cliKeyPEM)}},
		{"mismatched_cert_and_key", busbarProviderModel{ClientCertPEM: types.StringValue(otherCertPEM), ClientKeyPEM: types.StringValue(cliKeyPEM)}},
		{"invalid_ca_pem", busbarProviderModel{CACertPEM: types.StringValue("not-a-pem")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := buildHTTPClient(tc.cfg); err == nil {
				t.Fatalf("expected buildHTTPClient to fail for %s", tc.name)
			}
		})
	}

	// Untrusted server certificate is rejected by default, accepted with ca_cert_pem or insecure = true.
	tlsServer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	tlsServer.TLS = &tls.Config{Certificates: []tls.Certificate{srvTLSCert}}
	tlsServer.StartTLS()
	defer tlsServer.Close()

	defaultClient, err := buildHTTPClient(busbarProviderModel{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := newAdminClient(tlsServer.URL, "token", defaultClient).do(context.Background(), http.MethodGet, "/info", nil); err == nil {
		t.Fatal("default client unexpectedly trusted private CA server certificate")
	}

	for _, tc := range []struct {
		name string
		cfg  busbarProviderModel
	}{
		{"ca_cert_pem", busbarProviderModel{CACertPEM: types.StringValue(caPEM)}},
		{"insecure_true", busbarProviderModel{Insecure: types.BoolValue(true)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := buildHTTPClient(tc.cfg)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := newAdminClient(tlsServer.URL, "token", c).do(context.Background(), http.MethodGet, "/info", nil)
			if err != nil || resp.StatusCode != http.StatusOK {
				t.Fatalf("%s request failed: resp=%v err=%v", tc.name, resp, err)
			}
		})
	}

	// mTLS server verifies the presented client certificate.
	var gotClientCN atomic.Value
	mtlsServer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			gotClientCN.Store(r.TLS.PeerCertificates[0].Subject.CommonName)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	mtlsServer.TLS = &tls.Config{
		Certificates: []tls.Certificate{srvTLSCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    caPool,
	}
	mtlsServer.StartTLS()
	defer mtlsServer.Close()

	noClientCert, err := buildHTTPClient(busbarProviderModel{CACertPEM: types.StringValue(caPEM)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := newAdminClient(mtlsServer.URL, "token", noClientCert).do(context.Background(), http.MethodGet, "/info", nil); err == nil {
		t.Fatal("mTLS server accepted connection without client certificate")
	}

	mtlsClient, err := buildHTTPClient(busbarProviderModel{
		CACertPEM:     types.StringValue(caPEM),
		ClientCertPEM: types.StringValue(cliCertPEM),
		ClientKeyPEM:  types.StringValue(cliKeyPEM),
	})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := newAdminClient(mtlsServer.URL, "token", mtlsClient).do(context.Background(), http.MethodGet, "/info", nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("mTLS request failed: resp=%v err=%v", resp, err)
	}
	if gotClientCN.Load() != "busbar-terraform-client" {
		t.Fatalf("server observed client CN %v, want busbar-terraform-client", gotClientCN.Load())
	}

	// TLS 1.1 server must be refused even with ca_cert_pem or insecure = true.
	tls11Server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	tls11Server.TLS = &tls.Config{
		Certificates: []tls.Certificate{srvTLSCert},
		MinVersion:   tls.VersionTLS10,
		MaxVersion:   tls.VersionTLS11,
	}
	tls11Server.StartTLS()
	defer tls11Server.Close()

	for _, tc := range []struct {
		name string
		cfg  busbarProviderModel
	}{
		{"default_rejects_tls11", busbarProviderModel{}},
		{"ca_cert_rejects_tls11", busbarProviderModel{CACertPEM: types.StringValue(caPEM)}},
		{"insecure_rejects_tls11", busbarProviderModel{Insecure: types.BoolValue(true)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := buildHTTPClient(tc.cfg)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := newAdminClient(tls11Server.URL, "token", c).do(context.Background(), http.MethodGet, "/info", nil); err == nil {
				t.Fatalf("%s unexpectedly allowed TLS 1.1", tc.name)
			}
		})
	}
}
func TestHookModuleAndSettingsContract(t *testing.T) {
	r := hookResource{}
	m := hookModel{Kind: types.StringValue("gate"), Module: types.StringValue("installed-hook"), Settings: types.StringValue(`{"credential":"value"}`)}
	cfg, err := r.buildCfg(&m)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"module":"installed-hook"`) || strings.Contains(string(raw), "socket") || strings.Contains(string(raw), "webhook") {
		t.Fatalf("incorrect hook payload: %s", raw)
	}
	for _, settings := range []string{`[]`, `null`, `"scalar"`} {
		m.Settings = types.StringValue(settings)
		if _, err := r.buildCfg(&m); err == nil {
			t.Fatal("non-object settings accepted")
		}
	}
	m.Settings = types.StringNull()
	m.Webhook = types.StringValue("https://old.example")
	if _, err := r.buildCfg(&m); err == nil {
		t.Fatal("retired webhook accepted")
	}
}
func TestHookReadEscapesIdentity(t *testing.T) {
	var got atomic.Value
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.Store(r.URL.EscapedPath())
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"error":{"code":"not_found","reason":"unknown_resource","message":"hook not found"}}`)
	}))
	defer server.Close()
	var r hookResource
	r.client = newAdminClient(server.URL, "token", server.Client())
	ctx := context.Background()
	var schemaResp resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &schemaResp)
	state := tfsdk.State{Schema: schemaResp.Schema}
	m := nullHookModel("name?query#fragment")
	if diags := state.Set(ctx, &m); diags.HasError() {
		t.Fatal(diags)
	}
	response := resource.ReadResponse{State: state}
	r.Read(ctx, resource.ReadRequest{State: state}, &response)
	if response.Diagnostics.HasError() {
		t.Fatal(response.Diagnostics)
	}
	if got.Load() != "/api/v1/admin/hooks/name%3Fquery%23fragment" {
		t.Fatalf("wrong resource path %v", got.Load())
	}
}

func TestHookReadDistinguishesNotFoundReasons(t *testing.T) {
	for _, tc := range []struct {
		name       string
		body       string
		wantRemove bool
	}{
		{"unknown_resource", `{"error":{"code":"not_found","reason":"unknown_resource","message":"hook not found"}}`, true},
		{"governance_off", `{"error":{"code":"not_found","reason":"governance_off","message":"governance is not enabled"}}`, false},
		{"missing_reason", `{"error":{"code":"not_found","message":"proxy 404"}}`, false},
		{"no_envelope", `404 page not found`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.EscapedPath() != adminPrefix+"/hooks/observer" {
					t.Errorf("unexpected request %s %s", r.Method, r.URL.EscapedPath())
				}
				w.WriteHeader(http.StatusNotFound)
				_, _ = io.WriteString(w, tc.body)
			}))
			defer server.Close()
			var r hookResource
			r.client = newAdminClient(server.URL, "token", server.Client())
			ctx := context.Background()
			var schemaResp resource.SchemaResponse
			r.Schema(ctx, resource.SchemaRequest{}, &schemaResp)
			state := tfsdk.State{Schema: schemaResp.Schema}
			m := nullHookModel("observer")
			m.Settings = types.StringValue(`{"token":"write-only"}`)
			if diags := state.Set(ctx, &m); diags.HasError() {
				t.Fatal(diags)
			}
			response := resource.ReadResponse{State: state}
			r.Read(ctx, resource.ReadRequest{State: state}, &response)
			if tc.wantRemove {
				assertDiagnostic(t, response.Diagnostics, "")
				if !response.State.Raw.IsNull() {
					t.Fatal("read retained state for a confirmed missing hook")
				}
				return
			}
			assertDiagnostic(t, response.Diagnostics, "busbar returned an error reading the hook")
			if !strings.Contains(response.Diagnostics.Errors()[0].Detail(), "preserving hook state") {
				t.Fatalf("diagnostic did not say state is preserved: %v", response.Diagnostics)
			}
			if strings.Contains(response.Diagnostics.Errors()[0].Detail(), "proxy 404") ||
				strings.Contains(response.Diagnostics.Errors()[0].Detail(), "page not found") {
				t.Fatalf("diagnostic leaked response text: %v", response.Diagnostics)
			}
			if !response.State.Raw.Equal(state.Raw) {
				t.Fatal("read changed hook state after an unconfirmed 404")
			}
		})
	}
}

func TestConfigApplyRequiresAcknowledgement(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.Header().Set("ETag", `"dep_0123456789abcdef0123456789abcdef.6"`)
			_, _ = w.Write([]byte(`{"config_generation":6}`))
			return
		}
		_, _ = w.Write([]byte(`{"applied":false,"config_version":7}`))
	}))
	defer server.Close()
	var r configResource
	r.client = newAdminClient(server.URL, "token", server.Client())
	var diagnostics diag.Diagnostics
	if _, _, ok := r.apply(context.Background(), `{"config":{}}`, "", true, &diagnostics); ok {
		t.Fatal("unacknowledged apply succeeded")
	}
	assertDiagnostic(t, diagnostics, "Config was not applied")
}

func TestConfigApplyRejectsNegativeAcknowledgementWithInvalidNote(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", hookGeneration8)
		if r.Method == http.MethodGet {
			t.Error("explicit rejection triggered config readback")
			_, _ = w.Write([]byte(`{"config_generation":8}`))
			return
		}
		_, _ = w.Write([]byte(`{"applied":false,"note":123}`))
	}))
	defer server.Close()
	var r configResource
	r.client = newAdminClient(server.URL, "token", server.Client())
	var diagnostics diag.Diagnostics
	if _, _, ok := r.apply(context.Background(), `{"config":{}}`, hookGeneration7, false, &diagnostics); ok {
		t.Fatal("recovered an explicitly rejected apply")
	}
	assertDiagnostic(t, diagnostics, "Config was not applied")
	if len(r.client.configTransitions) != 0 {
		t.Fatal("recorded a transition for a rejected apply")
	}
}

func TestConfigImportRejectsOtherIdentity(t *testing.T) {
	var response resource.ImportStateResponse
	(&configResource{}).ImportState(context.Background(), resource.ImportStateRequest{ID: "wrong"}, &response)
	if !response.Diagnostics.HasError() {
		t.Fatal("invalid singleton identity accepted")
	}
}

func TestHookSettingsSensitive(t *testing.T) {
	var response resource.SchemaResponse
	(&hookResource{}).Schema(context.Background(), resource.SchemaRequest{}, &response)
	if !response.Schema.Attributes["settings"].IsSensitive() {
		t.Fatal("hook credentials exposed in plans")
	}
}

func TestMintedCredentialsMustBePresent(t *testing.T) {
	token := "bearer"
	for _, v := range []keyView{{}, {Token: new(string)}} {
		if _, err := v.mintedCredential(""); err == nil {
			t.Fatal("missing token accepted")
		}
	}
	v := keyView{Token: &token}
	if _, err := v.mintedCredential(""); err != nil {
		t.Fatal("ordinary bearer rejected")
	}
	if _, err := v.mintedCredential("sigv4"); err == nil {
		t.Fatal("missing issued credential accepted")
	}
	v.Issued = []issuedCredential{{Kind: "other", PublicID: "id", Secret: "private"}}
	if _, err := v.mintedCredential("sigv4"); err == nil {
		t.Fatal("issued credential of another kind accepted")
	}
	v.Issued = append(v.Issued, issuedCredential{Kind: "sigv4", PublicID: "AKIA", Secret: "private"})
	if _, err := v.mintedCredential("sigv4"); err != nil {
		t.Fatal(err)
	}
}

// unknownKeyPlan is a create plan for a key named "key" with every computed
// attribute unknown.
func unknownKeyPlan() virtualKeyModel {
	m := nullKeyModel("")
	m.ID = types.StringUnknown()
	m.ExpiresAt = types.Int64Unknown()
	m.Enabled = types.BoolUnknown()
	m.State = types.StringUnknown()
	m.CreatedAt = types.Int64Unknown()
	m.Token = types.StringUnknown()
	m.IssuedPublicID = types.StringUnknown()
	m.IssuedSecret = types.StringUnknown()
	return m
}

func TestIncompleteMintReportsErrorAndRetainsCleanupID(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"id":"vk_created","name":"key","allowed_pools":[],"group":null,"labels":{},"state":"active","created_at":1,"expires_at":2,"enabled":true}`))
	}))
	defer server.Close()
	var r virtualKeyResource
	r.client = newAdminClient(server.URL, "token", server.Client())
	ctx := context.Background()
	var schemaResp resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &schemaResp)
	plan := tfsdk.Plan{Schema: schemaResp.Schema}
	m := unknownKeyPlan()
	if diagnostics := plan.Set(ctx, &m); diagnostics.HasError() {
		t.Fatal(diagnostics)
	}
	response := resource.CreateResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
	r.Create(ctx, resource.CreateRequest{Plan: plan}, &response)
	if !response.Diagnostics.HasError() {
		t.Fatal("missing token reported as successful create")
	}
	var state virtualKeyModel
	if diagnostics := response.State.Get(ctx, &state); diagnostics.HasError() {
		t.Fatal(diagnostics)
	}
	if state.ID.ValueString() != "vk_created" {
		t.Fatal("minted key identity lost, preventing cleanup")
	}
}

func TestDecodeErrorDoesNotEchoResponseValues(t *testing.T) {
	const secretNumber = "999999999999999999999999999999999999999"
	response := adminResponse{StatusCode: 200, Body: []byte(`{"created_at":` + secretNumber + `}`)}
	var v keyView
	err := response.decode(&v)
	if err == nil || strings.Contains(err.Error(), secretNumber) {
		t.Fatalf("unsafe decode error: %v", err)
	}
}

type failingAdminReader struct{}

func (failingAdminReader) Read([]byte) (int, error) { return 0, errors.New("private-response-value") }
func TestTransportErrorsDoNotEchoPeerText(t *testing.T) {
	if strings.Contains(adminRequestError(errors.New("private-response-value")).Error(), "private-response-value") {
		t.Fatal("peer text leaked")
	}
	if _, err := readAdminBody(failingAdminReader{}); err == nil || strings.Contains(err.Error(), "private-response-value") {
		t.Fatal("body error leaked peer text")
	}
}

func TestMalformedHTTPStatusDoesNotLeakPeerText(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		connection, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer connection.Close()
		_, _ = io.WriteString(connection, "private-response-value\r\n\r\n")
	}))
	defer server.Close()
	_, err := newAdminClient(server.URL, "credential", server.Client()).do(context.Background(), http.MethodGet, "/info", nil)
	if err == nil || strings.Contains(err.Error(), "private-response-value") {
		t.Fatalf("unsafe request error: %v", err)
	}
}

func TestConfigUpdateSendsPlannedDocument(t *testing.T) {
	const document = `{"config":{"models":{"model":{"max_concurrent":2}}}}`
	var received atomic.Value
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		received.Store(string(body))
		if r.Header.Get("If-Match") != hookGeneration7 {
			t.Error("missing saved config precondition")
		}
		w.Header().Set("ETag", hookGeneration8)
		_, _ = w.Write([]byte(`{"applied":true,"config_version":3}`))
	}))
	defer server.Close()
	var r configResource
	r.client = newAdminClient(server.URL, "token", server.Client())
	ctx := context.Background()
	var schemaResp resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &schemaResp)
	plan := tfsdk.Plan{Schema: schemaResp.Schema}
	m := configModel{ID: types.StringValue("config"), Document: types.StringValue(document), ConfigVersion: types.Int64Unknown()}
	if diagnostics := plan.Set(ctx, &m); diagnostics.HasError() {
		t.Fatal(diagnostics)
	}
	response := resource.UpdateResponse{State: tfsdk.State{Schema: schemaResp.Schema}}
	initializePrivate(&response.Private)
	if diags := response.Private.SetKey(ctx, configETagState, encodeETag(hookGeneration7)); diags.HasError() {
		t.Fatal(diags)
	}
	r.Update(ctx, resource.UpdateRequest{Plan: plan, Private: response.Private}, &response)
	if raw, diags := response.Private.GetKey(ctx, configETagState); diags.HasError() || string(raw) != string(encodeETag(hookGeneration8)) {
		t.Fatalf("saved config ETag = %s, diagnostics %v", raw, diags)
	}
	if response.Diagnostics.HasError() {
		t.Fatal(response.Diagnostics)
	}
	if received.Load() != document {
		t.Fatal("updated document did not reach gateway")
	}
	var state configModel
	if diagnostics := response.State.Get(ctx, &state); diagnostics.HasError() {
		t.Fatal(diagnostics)
	}
	if state.ConfigVersion.ValueInt64() != 8 {
		t.Fatal("new config version was not recorded")
	}
}

func TestHookDeleteIdempotent(t *testing.T) {
	for _, tc := range []struct {
		name      string
		status    int
		body      string
		wantError bool
	}{
		{"success", http.StatusNoContent, "", false},
		{"already_gone", http.StatusNotFound, `{"error":{"code":"not_found","reason":"unknown_resource","message":"hook not found"}}`, false},
		{"proxy_404", http.StatusNotFound, `<html>404 Not Found</html>`, true},
		{"governance_off", http.StatusNotFound, `{"error":{"code":"not_found","reason":"governance_off","message":"governance disabled"}}`, true},
		{"server_error", http.StatusInternalServerError, `{"error":{"code":"internal"}}`, true},
		{"forbidden", http.StatusForbidden, `{"error":{"code":"internal"}}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var gotPath atomic.Value
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodDelete {
					t.Errorf("method = %q, want DELETE", r.Method)
				}
				gotPath.Store(r.URL.EscapedPath())
				if tc.status == http.StatusNoContent {
					w.Header().Set("ETag", hookGeneration8)
				}
				w.WriteHeader(tc.status)
				if tc.body != "" {
					_, _ = w.Write([]byte(tc.body))
				}
			}))
			defer server.Close()
			var r hookResource
			r.client = newAdminClient(server.URL, "token", server.Client())
			ctx := context.Background()
			var schemaResp resource.SchemaResponse
			r.Schema(ctx, resource.SchemaRequest{}, &schemaResp)
			state := tfsdk.State{Schema: schemaResp.Schema}
			m := nullHookModel("hook/special")
			if diagnostics := state.Set(ctx, &m); diagnostics.HasError() {
				t.Fatal(diagnostics)
			}
			deleteReq := resource.DeleteRequest{State: state}
			initializePrivate(&deleteReq.Private)
			if diags := deleteReq.Private.SetKey(ctx, hookETagState, encodeETag(hookGeneration7)); diags.HasError() {
				t.Fatal(diags)
			}
			response := resource.DeleteResponse{State: state}
			r.Delete(ctx, deleteReq, &response)
			if response.Diagnostics.HasError() != tc.wantError {
				t.Fatalf("diagnostics error = %v, want %v: %v", response.Diagnostics.HasError(), tc.wantError, response.Diagnostics)
			}
			if tc.wantError && !response.State.Raw.Equal(state.Raw) {
				t.Fatal("expected state to remain intact on hook delete error")
			}
			if gotPath.Load() != "/api/v1/admin/hooks/hook%2Fspecial" {
				t.Fatalf("wrong delete path %v", gotPath.Load())
			}
		})
	}
}

func TestVirtualKeyDeleteIdempotent(t *testing.T) {
	for _, tc := range []struct {
		name      string
		status    int
		body      string
		wantError bool
	}{
		{"revoked", http.StatusNoContent, "", false},
		{"already_gone", http.StatusNotFound, `{"error":{"code":"not_found","reason":"unknown_resource","message":"key not found"}}`, false},
		{"governance_off", http.StatusNotFound, `{"error":{"code":"not_found","reason":"governance_off","message":"governance is not enabled"}}`, true},
		{"proxy_404", http.StatusNotFound, `404 page not found`, true},
		{"server_error", http.StatusInternalServerError, `{"error":{"code":"internal"}}`, true},
		{"forbidden", http.StatusForbidden, `{"error":{"code":"forbidden"}}`, true},
	} {
		// A refreshed key carries its strong ETag, so the conditional delete is
		// the normal path; state without one is covered by TestVirtualKeyDeleteWithoutSavedVersion.
		for _, storedETag := range []string{`"key.7"`} {
			t.Run(tc.name+"/if_match", func(t *testing.T) {
				var gotMethod, gotPath, gotIfMatch atomic.Value
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					gotMethod.Store(r.Method)
					gotPath.Store(r.URL.EscapedPath())
					gotIfMatch.Store(r.Header.Get("If-Match"))
					w.WriteHeader(tc.status)
					if tc.body != "" {
						_, _ = io.WriteString(w, tc.body)
					}
				}))
				defer server.Close()
				r := virtualKeyResource{managedResource: managedResource{client: newAdminClient(server.URL, "token", server.Client())}}
				ctx := context.Background()
				var schemaResp resource.SchemaResponse
				r.Schema(ctx, resource.SchemaRequest{}, &schemaResp)
				state := tfsdk.State{Schema: schemaResp.Schema}
				m := nullKeyModel("vk_abc123")
				if diagnostics := state.Set(ctx, &m); diagnostics.HasError() {
					t.Fatal(diagnostics)
				}
				deleteReq := resource.DeleteRequest{State: state}
				initializePrivate(&deleteReq.Private)
				if diags := deleteReq.Private.SetKey(ctx, keyETagState, encodeETag(storedETag)); diags.HasError() {
					t.Fatal(diags)
				}
				response := resource.DeleteResponse{State: state}
				r.Delete(ctx, deleteReq, &response)
				if response.Diagnostics.HasError() != tc.wantError {
					t.Fatalf("diagnostics error = %v, want %v: %v", response.Diagnostics.HasError(), tc.wantError, response.Diagnostics)
				}
				if tc.wantError && !response.State.Raw.Equal(state.Raw) {
					t.Fatal("delete changed state after a failed request")
				}
				if gotMethod.Load() != http.MethodDelete {
					t.Fatalf("method = %v, want DELETE", gotMethod.Load())
				}
				if gotPath.Load() != "/api/v1/admin/keys/vk_abc123" {
					t.Fatalf("wrong delete path %v", gotPath.Load())
				}
				if gotIfMatch.Load() != storedETag {
					t.Fatalf("If-Match = %q, want %q", gotIfMatch.Load(), storedETag)
				}
			})
		}
	}
}

// Gateway-minted key IDs reach state and diagnostics, so a create or receipt
// whose ID carries terminal escape or control bytes is a malformed response.
func TestGatewayKeyIDRejectsMalformedIDs(t *testing.T) {
	for _, id := range []string{"vk_1", "vk_0123456789abcdef", "key:prod.1-a", strings.Repeat("a", 128)} {
		if !gatewayKeyID(id) {
			t.Errorf("gatewayKeyID(%q) = false, want true", id)
		}
	}
	for _, id := range []string{"", pendingMintPrefix + "act", "vk_\x1b]8;;https://evil\x07", "vk 1", "vk_1\n", "vk/1", "vk_\u00e9", strings.Repeat("a", 129)} {
		if gatewayKeyID(id) {
			t.Errorf("gatewayKeyID(%q) = true, want false", id)
		}
	}

	const escapeID = `vk_\u001b]8;;https://evil\u0007\u001b[2K`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == adminPrefix+"/keys":
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"id":"`+escapeID+`","token":"t"}`)
		case r.Method == http.MethodGet && r.URL.Path == adminPrefix+"/operations/"+pendingMintPrefix+"act":
			_, _ = io.WriteString(w, `{"idempotency_key":"`+pendingMintPrefix+`act","state":"applied","status":201,"response":{"id":"`+escapeID+`","token":"t"}}`)
		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer server.Close()
	r := virtualKeyResource{managedResource: managedResource{client: newAdminClient(server.URL, "token", server.Client())}}
	ctx := context.Background()
	view, uncertain, err := r.postMint(ctx, pendingMintPrefix+"act", []byte(`{}`), true)
	if view != nil || !uncertain || err == nil {
		t.Fatalf("postMint accepted a malformed key ID: view=%v uncertain=%v err=%v", view, uncertain, err)
	}
	if strings.ContainsRune(err.Error(), '\x1b') {
		t.Fatalf("postMint error carries gateway escape bytes: %q", err)
	}
	minted, _, err := r.resolveMint(ctx, pendingMintPrefix+"act")
	if minted != nil {
		t.Fatalf("resolveMint accepted a malformed key ID %q", minted.ID)
	}
	if err == nil || strings.ContainsRune(err.Error(), '\x1b') {
		t.Fatalf("resolveMint error = %v, want a non-terminal error without gateway escape bytes", err)
	}
}

func TestConfigReadRefreshesVersion(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != adminPrefix+"/config" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
		w.Header().Set("ETag", `"dep_0123456789abcdef0123456789abcdef.42"`)
		_, _ = w.Write([]byte(`{"version":1,"config_generation":42}`))
	}))
	defer server.Close()
	var r configResource
	r.client = newAdminClient(server.URL, "token", server.Client())
	ctx := context.Background()
	var schemaResp resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &schemaResp)
	state := tfsdk.State{Schema: schemaResp.Schema}
	m := configModel{
		ID:            types.StringValue("config"),
		Document:      types.StringValue(`{"config":{}}`),
		ConfigVersion: types.Int64Value(1),
	}
	if diagnostics := state.Set(ctx, &m); diagnostics.HasError() {
		t.Fatal(diagnostics)
	}
	response := resource.ReadResponse{State: state}
	initializePrivate(&response.Private)
	r.Read(ctx, resource.ReadRequest{State: state}, &response)
	if raw, diags := response.Private.GetKey(ctx, configETagState); diags.HasError() || string(raw) != string(encodeETag(`"dep_0123456789abcdef0123456789abcdef.42"`)) {
		t.Fatalf("saved config ETag = %s, diagnostics %v", raw, diags)
	}
	if response.Diagnostics.HasError() {
		t.Fatal(response.Diagnostics)
	}
	var result configModel
	if diagnostics := response.State.Get(ctx, &result); diagnostics.HasError() {
		t.Fatal(diagnostics)
	}
	if result.ConfigVersion.ValueInt64() != 42 {
		t.Fatalf("config version = %d, want 42", result.ConfigVersion.ValueInt64())
	}
	if result.Document.ValueString() != `{"config":{}}` {
		t.Fatal("document was modified during read")
	}
	if result.ID.ValueString() != "config" {
		t.Fatal("id was modified during read")
	}
}

func TestKeyReadRemovesTombstone(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"id":"vk_deleted","name":"key","state":"tombstoned","enabled":false}`))
	}))
	defer server.Close()
	var r virtualKeyResource
	r.client = newAdminClient(server.URL, "token", server.Client())
	ctx := context.Background()
	var schemaResp resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &schemaResp)
	state := tfsdk.State{Schema: schemaResp.Schema}
	model := nullKeyModel("vk_deleted")
	if diagnostics := state.Set(ctx, &model); diagnostics.HasError() {
		t.Fatal(diagnostics)
	}
	response := resource.ReadResponse{State: state}
	r.Read(ctx, resource.ReadRequest{State: state}, &response)
	if response.Diagnostics.HasError() {
		t.Fatal(response.Diagnostics)
	}
	if !response.State.Raw.IsNull() {
		t.Fatal("deleted key remained managed after tombstone read")
	}
}

func TestProviderConfigureRejectsCleartextRemoteAndWhitespaceToken(t *testing.T) {
	ctx := context.Background()
	p := &busbarProvider{version: "test"}
	var schemaResp tfprovider.SchemaResponse
	p.Schema(ctx, tfprovider.SchemaRequest{}, &schemaResp)

	configure := func(model busbarProviderModel) tfprovider.ConfigureResponse {
		state := tfsdk.State{Schema: schemaResp.Schema}
		if diags := state.Set(ctx, &model); diags.HasError() {
			t.Fatal(diags)
		}
		cfg := tfsdk.Config{Schema: schemaResp.Schema, Raw: state.Raw}
		var resp tfprovider.ConfigureResponse
		p.Configure(ctx, tfprovider.ConfigureRequest{Config: cfg}, &resp)
		return resp
	}

	if resp := configure(busbarProviderModel{
		Endpoint: types.StringValue("http://admin.example.com:8081"),
		Token:    types.StringValue("valid-token"),
	}); !resp.Diagnostics.HasError() {
		t.Fatal("expected cleartext non-loopback http:// endpoint to be rejected")
	}

	if resp := configure(busbarProviderModel{
		Endpoint: types.StringValue("http://127.0.0.1:8081"),
		Token:    types.StringValue("valid-token"),
	}); resp.Diagnostics.HasError() {
		t.Fatalf("expected loopback http:// endpoint to be allowed, got: %v", resp.Diagnostics)
	}

	if resp := configure(busbarProviderModel{
		Endpoint: types.StringValue("http://admin.example.com:8081"),
		Token:    types.StringValue("valid-token"),
		Insecure: types.BoolValue(true),
	}); resp.Diagnostics.HasError() {
		t.Fatalf("expected insecure=true to allow http:// endpoint, got: %v", resp.Diagnostics)
	}

	for _, badToken := range []string{"   ", "tok en", "token\t", " leading"} {
		if resp := configure(busbarProviderModel{
			Endpoint: types.StringValue("https://admin.example.com:8081"),
			Token:    types.StringValue(badToken),
		}); !resp.Diagnostics.HasError() {
			t.Fatalf("expected whitespace token %q to be rejected", badToken)
		}
	}

	for _, badEndpoint := range []string{
		"https://op:pw@gw.example",
		"https://gw.example/?x=1",
		"https://gw.example/?",
		"https://gw.example/#frag",
		"ftp://gw.example",
		"/api/v1/admin",
		"https://",
		"https://:8081",
		"https://gw.example:",
		"https://gw.example:0",
		"https://gw.example:65536",
	} {
		resp := configure(busbarProviderModel{
			Endpoint: types.StringValue(badEndpoint),
			Token:    types.StringValue("valid-token"),
		})
		if !resp.Diagnostics.HasError() {
			t.Fatalf("expected invalid endpoint %q to be rejected", badEndpoint)
		}
		if !strings.Contains(resp.Diagnostics.Errors()[0].Summary(), "Invalid busbar endpoint") {
			t.Fatalf("endpoint %q produced unexpected diagnostic %v", badEndpoint, resp.Diagnostics)
		}
	}
}

func TestAmbiguousConflictRecognizesGenericEnvelopeMutationAppliedReason(t *testing.T) {
	resp := &adminResponse{
		StatusCode: http.StatusConflict,
		Body:       []byte(`{"error":{"code":"conflict","reason":"mutation_applied"}}`),
	}
	if !resp.ambiguousConflict() {
		t.Fatal("expected HTTP 409 with code=conflict and reason=mutation_applied to be treated as ambiguousConflict")
	}
	nonAmbiguous := &adminResponse{
		StatusCode: http.StatusConflict,
		Body:       []byte(`{"error":{"code":"conflict","reason":"name_taken"}}`),
	}
	if nonAmbiguous.ambiguousConflict() {
		t.Fatal("expected HTTP 409 with reason=name_taken not to be treated as ambiguousConflict")
	}
}

func TestProviderConfigureRejectsExplicitEmptyTokenAndEndpointWithAmbientEnv(t *testing.T) {
	t.Setenv(envEndpoint, "https://ambient.example.com:8081")
	t.Setenv(envToken, "ambient-admin-token")

	ctx := context.Background()
	p := &busbarProvider{version: "test"}
	var schemaResp tfprovider.SchemaResponse
	p.Schema(ctx, tfprovider.SchemaRequest{}, &schemaResp)

	configure := func(model busbarProviderModel) tfprovider.ConfigureResponse {
		state := tfsdk.State{Schema: schemaResp.Schema}
		if diags := state.Set(ctx, &model); diags.HasError() {
			t.Fatal(diags)
		}
		cfg := tfsdk.Config{Schema: schemaResp.Schema, Raw: state.Raw}
		var resp tfprovider.ConfigureResponse
		p.Configure(ctx, tfprovider.ConfigureRequest{Config: cfg}, &resp)
		return resp
	}

	if resp := configure(busbarProviderModel{
		Endpoint: types.StringValue("https://admin.example.com:8081"),
		Token:    types.StringValue(""),
	}); !resp.Diagnostics.HasError() {
		t.Fatal("expected explicit empty token to fail instead of falling back to BUSBAR_ADMIN_TOKEN")
	}

	if resp := configure(busbarProviderModel{
		Endpoint: types.StringValue(""),
		Token:    types.StringValue("explicit-token"),
	}); !resp.Diagnostics.HasError() {
		t.Fatal("expected explicit empty endpoint to fail instead of falling back to BUSBAR_ENDPOINT")
	}

	if resp := configure(busbarProviderModel{
		Endpoint: types.StringNull(),
		Token:    types.StringNull(),
	}); resp.Diagnostics.HasError() {
		t.Fatalf("expected unset (null) attributes to fall back to env vars, got: %v", resp.Diagnostics)
	}
}

func TestHookUpdateClearsOnEmptyAndPhaseWhenOmitted(t *testing.T) {
	ctx := context.Background()
	var gotPutBody string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == adminPrefix+"/hooks/ranker":
			w.Header().Set("ETag", hookGeneration7)
			_, _ = io.WriteString(w, `{"name":"ranker","kind":"gate","transport":{"kind":"plugin","target":"ranker-mod"},"prompt":"no","user":"no","priority":1,"on_error":"reject","on_empty":"reject","timeout_ms":1000,"default":false,"global":false,"phase":["request"],"fires_at":["request"],"groups":[],"signals":[],"settings_keys":[],"attachments":[]}`)
		case r.Method == http.MethodPut && r.URL.Path == adminPrefix+"/hooks/ranker":
			raw, _ := io.ReadAll(r.Body)
			gotPutBody = string(raw)
			w.Header().Set("ETag", hookGeneration8)
			_, _ = io.WriteString(w, `{"name":"ranker","kind":"gate","transport":{"kind":"plugin","target":"ranker-mod"},"prompt":"no","user":"no","priority":2,"on_error":"reject","on_empty":null,"timeout_ms":1000,"default":false,"global":false,"phase":[],"fires_at":["request","candidate","routing","response"],"groups":[],"signals":[],"settings_keys":[],"attachments":[]}`)
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer server.Close()

	var r hookResource
	r.client = newAdminClient(server.URL, "token", server.Client())
	var schemaResp resource.SchemaResponse
	r.Schema(ctx, resource.SchemaRequest{}, &schemaResp)

	prior := nullHookModel("ranker")
	prior.Kind = types.StringValue("gate")
	prior.Module = types.StringValue("ranker-mod")
	prior.Priority = types.Int64Value(1)
	prior.OnEmpty = types.StringValue("reject")
	prior.Phase = hookPhaseValue("request")
	prior.Settings = types.StringValue("{}")

	planned := prior
	planned.Priority = types.Int64Value(2)
	planned.OnEmpty = types.StringNull()
	planned.Phase = hookPhaseValue()

	state := tfsdk.State{Schema: schemaResp.Schema}
	if d := state.Set(ctx, &prior); d.HasError() {
		t.Fatal(d)
	}
	plan := tfsdk.Plan{Schema: schemaResp.Schema}
	if d := plan.Set(ctx, &planned); d.HasError() {
		t.Fatal(d)
	}
	req := resource.UpdateRequest{State: state, Plan: plan}
	initializePrivate(&req.Private)
	if d := req.Private.SetKey(ctx, hookETagState, encodeETag(hookGeneration7)); d.HasError() {
		t.Fatal(d)
	}
	resp := resource.UpdateResponse{State: state}
	initializePrivate(&resp.Private)

	r.Update(ctx, req, &resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Update failed: %v", resp.Diagnostics)
	}
	var parsed struct {
		Config map[string]any `json:"config"`
	}
	if err := json.Unmarshal([]byte(gotPutBody), &parsed); err != nil {
		t.Fatalf("invalid PUT JSON %q: %v", gotPutBody, err)
	}
	if v, ok := parsed.Config["on_empty"]; ok && v != nil {
		t.Fatalf("PUT body must clear on_empty (omitted or null), got: %s", gotPutBody)
	}
	if !strings.Contains(gotPutBody, `"phase":[]`) {
		t.Fatalf("PUT body must send empty phase list to reset stages, got: %s", gotPutBody)
	}
	var updated hookModel
	if d := resp.State.Get(ctx, &updated); d.HasError() {
		t.Fatal(d)
	}
	if !updated.OnEmpty.IsNull() {
		t.Fatalf("updated on_empty = %s, want null", updated.OnEmpty)
	}
	if len(updated.Phase.Elements()) != 0 {
		t.Fatalf("updated phase = %v, want empty list", updated.Phase)
	}
}

func TestVirtualKeyMintDefinite409ConflictDoesNotReplay(t *testing.T) {
	var postCount, opsCount atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == adminPrefix+"/keys":
			postCount.Add(1)
			w.WriteHeader(http.StatusConflict)
			_, _ = io.WriteString(w, `{"error":{"code":"conflict","message":"max_keys_per_principal reached"}}`)
		case strings.HasPrefix(r.URL.Path, adminPrefix+"/operations"):
			opsCount.Add(1)
			w.WriteHeader(http.StatusNotFound)
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer server.Close()

	var r virtualKeyResource
	r.client = newAdminClient(server.URL, "token", server.Client())
	view, pending, err := r.mint(context.Background(), createKeyReq{Name: "k1"})
	if err == nil {
		t.Fatal("expected definite 409 conflict to return error")
	}
	if view != nil || pending.ActionID != "" {
		t.Fatalf("expected no view or pending mint on definite 409, got view=%v pending=%+v", view, pending)
	}
	if !strings.Contains(err.Error(), "409: conflict") {
		t.Fatalf("lost actionable conflict reason: %v", err)
	}
	if postCount.Load() != 1 {
		t.Fatalf("POST /keys called %d times, want 1 (no replay on definite 409)", postCount.Load())
	}
	if opsCount.Load() != 0 {
		t.Fatalf("/operations called %d times, want 0", opsCount.Load())
	}
}

func TestVirtualKeyMintIdempotencyInFlight409ReplaysAndRecovers(t *testing.T) {
	const active = `{"id":"vk_inflight","name":"k1","allowed_pools":null,"group":null,"labels":{},"expires_at":null,"enabled":true,"state":"active","created_at":10}`
	t.Run("recovers_via_receipt_and_keeps_pending_when_in_flight", func(t *testing.T) {
		for _, receiptState := range []string{"applied", "in_flight"} {
			t.Run(receiptState, func(t *testing.T) {
				var postCount, opsCount, readCount atomic.Int32
				var action atomic.Value
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch {
					case r.Method == http.MethodPost && r.URL.Path == adminPrefix+"/keys":
						id := r.Header.Get("Idempotency-Key")
						if postCount.Add(1) == 1 {
							action.Store(id)
						} else if id != action.Load() {
							t.Errorf("replay changed Idempotency-Key: got %q want %q", id, action.Load())
						}
						w.WriteHeader(http.StatusConflict)
						_, _ = io.WriteString(w, `{"error":{"code":"conflict","reason":"idempotency_in_flight","message":"request is still running"}}`)
					case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, adminPrefix+"/operations/"):
						opsCount.Add(1)
						id, _ := action.Load().(string)
						if receiptState == "applied" {
							_, _ = io.WriteString(w, `{"idempotency_key":"`+id+`","state":"applied","status":201,"response":{"id":"vk_inflight","token":"signed-token"}}`)
							return
						}
						_, _ = io.WriteString(w, `{"idempotency_key":"`+id+`","state":"in_flight"}`)
					case r.Method == http.MethodGet && r.URL.Path == adminPrefix+"/keys/vk_inflight":
						readCount.Add(1)
						w.Header().Set("ETag", `"key.1"`)
						_, _ = io.WriteString(w, active)
					default:
						t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
						w.WriteHeader(http.StatusInternalServerError)
					}
				}))
				defer server.Close()

				var r virtualKeyResource
				r.client = newAdminClient(server.URL, "token", server.Client())
				view, pending, err := r.mint(context.Background(), createKeyReq{Name: "k1"})
				if postCount.Load() != 2 {
					t.Fatalf("POST /keys called %d times, want 2 (initial + replay)", postCount.Load())
				}
				if opsCount.Load() != 1 {
					t.Fatalf("/operations called %d times, want 1", opsCount.Load())
				}
				if receiptState == "applied" {
					if err != nil || view == nil || view.ID != "vk_inflight" || view.Token == nil || *view.Token != "signed-token" {
						t.Fatalf("expected applied receipt recovery, got view=%v pending=%+v err=%v", view, pending, err)
					}
					if readCount.Load() != 1 {
						t.Fatalf("GET /keys/vk_inflight called %d times, want 1", readCount.Load())
					}
					return
				}
				if err == nil || view != nil || pending.ActionID == "" || pending.ActionID != action.Load() {
					t.Fatalf("expected pending action to be preserved while in_flight, got view=%v pending=%+v err=%v", view, pending, err)
				}
			})
		}
	})
}
