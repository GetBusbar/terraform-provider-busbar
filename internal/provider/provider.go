// Package provider implements the busbar Terraform provider for the busbar 1.6.0
// admin API. It configures one admin client (endpoint, bearer credential, TLS)
// and hands it to the data source and resources via Configure.
package provider

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// Environment-variable fallbacks for the two required attributes.
const (
	envEndpoint = "BUSBAR_ENDPOINT"
	envToken    = "BUSBAR_ADMIN_TOKEN"
)

// Ensure the provider satisfies the framework interface.
var _ provider.Provider = (*busbarProvider)(nil)

// busbarProvider is the provider implementation.
type busbarProvider struct {
	// version is set by the build (via New) and surfaced in the user agent /
	// provider metadata.
	version string
}

// busbarProviderModel maps the provider `busbar { ... }` block to Go values.
type busbarProviderModel struct {
	Endpoint      types.String `tfsdk:"endpoint"`
	Token         types.String `tfsdk:"token"`
	ClientCertPEM types.String `tfsdk:"client_cert_pem"`
	ClientKeyPEM  types.String `tfsdk:"client_key_pem"`
	CACertPEM     types.String `tfsdk:"ca_cert_pem"`
	Insecure      types.Bool   `tfsdk:"insecure"`
}

// New returns a provider factory for the given build version.
func New(version string) func() provider.Provider {
	return func() provider.Provider {
		return &busbarProvider{version: version}
	}
}

func (p *busbarProvider) Metadata(_ context.Context, _ provider.MetadataRequest, resp *provider.MetadataResponse) {
	resp.TypeName = "busbar"
	resp.Version = p.version
}

func (p *busbarProvider) Schema(_ context.Context, _ provider.SchemaRequest, resp *provider.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Manage a busbar LLM gateway through its admin API.",
		Attributes: map[string]schema.Attribute{
			"endpoint": schema.StringAttribute{
				Optional: true, // required, but env fallback means we validate in Configure
				Description: "Admin listener URL, e.g. https://busbar-admin.internal:8081. " +
					"May also be set with the " + envEndpoint + " environment variable.",
			},
			"token": schema.StringAttribute{
				Optional:  true,
				Sensitive: true,
				Description: "Operator admin token, sent as Authorization: Bearer (the only admin credential carrier busbar 1.6.0 accepts). " +
					"May also be set with the " + envToken + " environment variable.",
			},
			"client_cert_pem": schema.StringAttribute{
				Optional:    true,
				Description: "PEM-encoded client certificate for mTLS against a cert-gated admin plane.",
			},
			"client_key_pem": schema.StringAttribute{
				Optional:    true,
				Sensitive:   true,
				Description: "PEM-encoded private key for client_cert_pem.",
			},
			"ca_cert_pem": schema.StringAttribute{
				Optional:    true,
				Description: "PEM-encoded CA certificate to trust the admin server's certificate (e.g. a private CA).",
			},
			"insecure": schema.BoolAttribute{
				Optional:    true,
				Description: "Setting insecure = true skips TLS certificate verification and permits plaintext http:// requests to non-loopback hosts, sending the admin bearer token unencrypted. Development only. Never use in production.",
			},
		},
	}
}

func (p *busbarProvider) Configure(ctx context.Context, req provider.ConfigureRequest, resp *provider.ConfigureResponse) {
	var cfg busbarProviderModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}

	// Reject unknown (not-yet-computed) values with a clear message rather than
	// letting them fall through to a confusing runtime error.
	if cfg.Endpoint.IsUnknown() {
		resp.Diagnostics.AddAttributeError(path.Root("endpoint"),
			"Unknown busbar endpoint",
			"The provider cannot be configured with an unknown endpoint value.")
	}
	if cfg.Token.IsUnknown() {
		resp.Diagnostics.AddAttributeError(path.Root("token"),
			"Unknown busbar token",
			"The provider cannot be configured with an unknown token value.")
	}
	for name, unknown := range map[string]bool{"client_cert_pem": cfg.ClientCertPEM.IsUnknown(), "client_key_pem": cfg.ClientKeyPEM.IsUnknown(), "ca_cert_pem": cfg.CACertPEM.IsUnknown(), "insecure": cfg.Insecure.IsUnknown()} {
		if unknown {
			resp.Diagnostics.AddAttributeError(path.Root(name), "Unknown TLS configuration", "TLS configuration must be known before connecting to the admin API.")
		}
	}
	if resp.Diagnostics.HasError() {
		return
	}

	// Attribute value wins; fall back to the environment.
	endpoint := configuredOrEnv(cfg.Endpoint, envEndpoint)
	token := configuredOrEnv(cfg.Token, envToken)

	if endpoint == "" {
		resp.Diagnostics.AddAttributeError(path.Root("endpoint"),
			"Missing busbar endpoint",
			"Set the `endpoint` attribute or the "+envEndpoint+" environment variable.")
	}
	if token == "" {
		resp.Diagnostics.AddAttributeError(path.Root("token"),
			"Missing busbar admin token",
			"Set the `token` attribute or the "+envToken+" environment variable.")
	}
	if resp.Diagnostics.HasError() {
		return
	}

	if strings.TrimSpace(token) == "" || strings.IndexFunc(token, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) }) >= 0 {
		resp.Diagnostics.AddAttributeError(path.Root("token"), "Invalid busbar token", "The admin token must not be empty or contain control or whitespace characters.")
		return
	}
	httpClient := buildEndpointHTTPClient(endpoint, cfg, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	data := &providerData{Admin: newAdminClient(endpoint, token, httpClient)}
	resp.DataSourceData = data
	resp.ResourceData = data
}

func buildEndpointHTTPClient(endpoint string, cfg busbarProviderModel, diagnostics *diag.Diagnostics) *http.Client {
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.Hostname() == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.User != nil || parsed.RawQuery != "" || parsed.ForceQuery || strings.Contains(endpoint, "#") {
		diagnostics.AddAttributeError(path.Root("endpoint"), "Invalid busbar endpoint", "Use an absolute HTTP or HTTPS URL without credentials, query, or fragment.")
		return nil
	}
	if port := parsed.Port(); port != "" || strings.HasSuffix(parsed.Host, ":") {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			diagnostics.AddAttributeError(path.Root("endpoint"), "Invalid busbar endpoint", "The endpoint port must be between 1 and 65535.")
			return nil
		}
	}
	if parsed.Scheme == "http" && !cfg.Insecure.ValueBool() && !isLoopbackHost(parsed.Hostname()) {
		diagnostics.AddAttributeError(path.Root("endpoint"), "Insecure busbar endpoint", "Plaintext http:// endpoints are allowed only for loopback hosts unless insecure = true is set.")
		return nil
	}
	httpClient, err := buildHTTPClient(cfg)
	if err != nil {
		diagnostics.AddError("Invalid TLS configuration", err.Error())
		return nil
	}

	if parsed.Scheme == "http" && isLoopbackHost(parsed.Hostname()) {
		transport, ok := httpClient.Transport.(*http.Transport)
		if !ok {
			transport, ok = http.DefaultTransport.(*http.Transport)
		}
		if ok {
			transport = transport.Clone()
		} else {
			transport = &http.Transport{}
		}
		transport.Proxy = nil
		transport.DialContext = dialLoopback
		httpClient.Transport = transport
	}
	return httpClient
}

func (p *busbarProvider) DataSources(_ context.Context) []func() datasource.DataSource {
	return []func() datasource.DataSource{
		NewInfoDataSource,
	}
}

func (p *busbarProvider) Resources(_ context.Context) []func() resource.Resource {
	return []func() resource.Resource{
		NewVirtualKeyResource,
		NewHookResource,
		NewConfigResource,
	}
}

// buildHTTPClient assembles an *http.Client honoring mTLS, a custom CA, and the
// insecure escape hatch. When no TLS knobs are set it uses the default transport.
func buildHTTPClient(cfg busbarProviderModel) (*http.Client, error) {
	if cfg.ClientCertPEM.IsUnknown() || cfg.ClientKeyPEM.IsUnknown() || cfg.CACertPEM.IsUnknown() || cfg.Insecure.IsUnknown() {
		return nil, fmt.Errorf("TLS configuration must be known before connecting")
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	tlsConfigured := false

	if cfg.Insecure.ValueBool() {
		tlsCfg.InsecureSkipVerify = true
		tlsConfigured = true
	}

	// Client certificate for mTLS: both PEMs must be present together.
	certPEM := cfg.ClientCertPEM.ValueString()
	keyPEM := cfg.ClientKeyPEM.ValueString()
	switch {
	case certPEM != "" && keyPEM != "":
		cert, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
		if err != nil {
			return nil, fmt.Errorf("loading client certificate/key: %w", err)
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
		tlsConfigured = true
	case certPEM != "" || keyPEM != "":
		return nil, fmt.Errorf("client_cert_pem and client_key_pem must be set together")
	}

	// Custom CA to trust a private admin server certificate.
	if caPEM := cfg.CACertPEM.ValueString(); caPEM != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(caPEM)) {
			return nil, fmt.Errorf("ca_cert_pem did not contain any valid PEM certificates")
		}
		tlsCfg.RootCAs = pool
		tlsConfigured = true
	}

	if !tlsConfigured {
		return adminHTTPClient(nil), nil
	}

	var transport *http.Transport
	if dt, ok := http.DefaultTransport.(*http.Transport); ok {
		transport = dt.Clone()
	} else {
		transport = &http.Transport{}
	}
	transport.TLSClientConfig = tlsCfg
	return adminHTTPClient(transport), nil
}

func configuredOrEnv(configured types.String, environment string) string {
	if !configured.IsNull() {
		return configured.ValueString()
	}
	return os.Getenv(environment)
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(strings.TrimSuffix(host, "."), "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func dialLoopback(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	if !isLoopbackHost(host) {
		return nil, fmt.Errorf("plaintext admin endpoint must dial loopback")
	}
	dialer := net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	if ip := net.ParseIP(host); ip != nil {
		return dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
	}
	// Dial numeric addresses so a second lookup cannot change the destination.
	addresses, err := net.DefaultResolver.LookupIPAddr(ctx, "localhost")
	if err != nil {
		return nil, err
	}
	for _, address := range addresses {
		if address.IP.IsLoopback() {
			conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(address.IP.String(), port))
			if err == nil {
				return conn, nil
			}
		}
	}
	return nil, fmt.Errorf("no reachable loopback address for plaintext admin endpoint")
}

func adminHTTPClient(transport http.RoundTripper) *http.Client {
	return &http.Client{Transport: transport, Timeout: 60 * time.Second, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
}

type managedResource struct {
	client *adminClient
}

func (r *managedResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}
	data, ok := req.ProviderData.(*providerData)
	if !ok {
		resp.Diagnostics.AddError(
			"Unexpected resource configure type",
			fmt.Sprintf("Expected *providerData, got %T. This is a provider bug.", req.ProviderData),
		)
		return
	}
	r.client = data.Admin
}
