// Copyright (c) Adam Tyler
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// Ensure OrasProvider satisfies the provider.Provider interface.
var _ provider.Provider = &OrasProvider{}

// OrasProvider defines the Terraform provider implementation.
type OrasProvider struct {
	// version is set to the provider version on release, "dev" when built
	// locally, and "test" when running acceptance tests.
	version string

	// targetResolver optionally overrides the default remote RegistryClient
	// (used for in-memory unit tests).
	targetResolver TargetResolver
}

// OrasProviderModel describes the provider data model.
type OrasProviderModel struct {
	Insecure     types.Bool `tfsdk:"insecure"`
	PlainHTTP    types.Bool `tfsdk:"plain_http"`
	RegistryAuth types.List `tfsdk:"registry_auth"`
}

// RegistryAuthBlockModel describes a registry_auth configuration block.
type RegistryAuthBlockModel struct {
	Address   types.String `tfsdk:"address"`
	Username  types.String `tfsdk:"username"`
	Password  types.String `tfsdk:"password"`
	Auth      types.String `tfsdk:"auth"`
	Insecure  types.Bool   `tfsdk:"insecure"`
	PlainHTTP types.Bool   `tfsdk:"plain_http"`
}

// New returns a provider constructor function.
func New(version string) func() provider.Provider {
	return func() provider.Provider {
		return &OrasProvider{
			version: version,
		}
	}
}

// NewWithResolver returns a provider constructor backed by a custom TargetResolver
// (for example, an in-memory ORAS store in unit tests).
func NewWithResolver(version string, resolver TargetResolver) func() provider.Provider {
	return func() provider.Provider {
		return &OrasProvider{
			version:        version,
			targetResolver: resolver,
		}
	}
}

func (p *OrasProvider) Metadata(_ context.Context, _ provider.MetadataRequest, resp *provider.MetadataResponse) {
	resp.TypeName = "oras"
	resp.Version = p.version
}

func (p *OrasProvider) Schema(_ context.Context, _ provider.SchemaRequest, resp *provider.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "The ORAS provider manages OCI artifacts declaratively using `oras-go/v3`. " +
			"It supports promoting remote OCI artifacts between registries as well as packing " +
			"and pushing local files.",
		Attributes: map[string]schema.Attribute{
			"insecure": schema.BoolAttribute{
				MarkdownDescription: "Globally allow insecure TLS connections (skip certificate verification) for all registries. Defaults to `false`.",
				Optional:            true,
			},
			"plain_http": schema.BoolAttribute{
				MarkdownDescription: "Globally use plain HTTP instead of HTTPS when communicating with registries (useful for local/internal registries). Defaults to `false`.",
				Optional:            true,
			},
		},
		Blocks: map[string]schema.Block{
			"registry_auth": schema.ListNestedBlock{
				MarkdownDescription: "Explicit per-registry authentication and transport settings. Entries override credentials from `~/.docker/config.json` and credential helpers for the matching registry.",
				NestedObject: schema.NestedBlockObject{
					Attributes: map[string]schema.Attribute{
						"address": schema.StringAttribute{
							MarkdownDescription: "Registry hostname (optionally with port), e.g. `ghcr.io`, `index.docker.io`, `123456789.dkr.ecr.us-east-1.amazonaws.com`, or `localhost:5000`. Scheme prefixes (`https://`, `http://`, `oci://`) and trailing paths are normalized automatically.",
							Required:            true,
							Validators: []validator.String{
								stringvalidator.LengthAtLeast(1),
							},
						},
						"username": schema.StringAttribute{
							MarkdownDescription: "Username for registry authentication. Must be specified together with `password` and conflicts with `auth`.",
							Optional:            true,
							Validators: []validator.String{
								stringvalidator.AlsoRequires(path.MatchRelative().AtParent().AtName("password")),
								stringvalidator.ConflictsWith(path.MatchRelative().AtParent().AtName("auth")),
							},
						},
						"password": schema.StringAttribute{
							MarkdownDescription: "Password or token for registry authentication. Must be specified together with `username` and conflicts with `auth`.",
							Optional:            true,
							Sensitive:           true,
							Validators: []validator.String{
								stringvalidator.AlsoRequires(path.MatchRelative().AtParent().AtName("username")),
								stringvalidator.ConflictsWith(path.MatchRelative().AtParent().AtName("auth")),
							},
						},
						"auth": schema.StringAttribute{
							MarkdownDescription: "Base64-encoded `username:password` credentials string (e.g. from `aws_ecr_authorization_token`). Conflicts with `username` and `password`.",
							Optional:            true,
							Sensitive:           true,
							Validators: []validator.String{
								stringvalidator.ConflictsWith(
									path.MatchRelative().AtParent().AtName("username"),
									path.MatchRelative().AtParent().AtName("password"),
								),
							},
						},
						"insecure": schema.BoolAttribute{
							MarkdownDescription: "Allow insecure TLS connections (skip certificate verification) for this registry. Overrides the provider-level `insecure` setting.",
							Optional:            true,
						},
						"plain_http": schema.BoolAttribute{
							MarkdownDescription: "Use plain HTTP instead of HTTPS for this registry. Overrides the provider-level `plain_http` setting.",
							Optional:            true,
						},
					},
				},
			},
		},
	}
}

func (p *OrasProvider) Configure(ctx context.Context, req provider.ConfigureRequest, resp *provider.ConfigureResponse) {
	var data OrasProviderModel

	resp.Diagnostics.Append(req.Config.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	if p.targetResolver != nil {
		resp.DataSourceData = p.targetResolver
		resp.ResourceData = p.targetResolver
		return
	}

	if data.Insecure.IsUnknown() || data.PlainHTTP.IsUnknown() || data.RegistryAuth.IsUnknown() {
		resp.Diagnostics.AddError(
			"Unknown Provider Configuration Value",
			"The provider cannot configure an ORAS registry client because one or more provider configuration values are unknown. "+
				"Apply the dependencies producing these values first or set concrete values.",
		)
		return
	}

	var authBlocks []RegistryAuthBlockModel
	if !data.RegistryAuth.IsNull() {
		resp.Diagnostics.Append(data.RegistryAuth.ElementsAs(ctx, &authBlocks, false)...)
		if resp.Diagnostics.HasError() {
			return
		}
	}

	cfg := ClientConfig{
		UserAgent:     fmt.Sprintf("terraform-provider-oras/%s", p.version),
		Insecure:      !data.Insecure.IsNull() && data.Insecure.ValueBool(),
		PlainHTTP:     !data.PlainHTTP.IsNull() && data.PlainHTTP.ValueBool(),
		RegistryAuths: make([]RegistryAuthConfig, 0, len(authBlocks)),
	}

	for _, ra := range authBlocks {
		if ra.Address.IsUnknown() || ra.Username.IsUnknown() || ra.Password.IsUnknown() || ra.Auth.IsUnknown() ||
			ra.Insecure.IsUnknown() || ra.PlainHTTP.IsUnknown() {
			resp.Diagnostics.AddError(
				"Unknown Registry Configuration Value",
				"The provider cannot configure an ORAS registry client because one or more registry_auth values are unknown. "+
					"Apply the dependencies producing these values first or set concrete values.",
			)
			return
		}

		entry := RegistryAuthConfig{
			Address:  ra.Address.ValueString(),
			Username: ra.Username.ValueString(),
			Password: ra.Password.ValueString(),
			Auth:     ra.Auth.ValueString(),
		}
		if !ra.Insecure.IsNull() {
			v := ra.Insecure.ValueBool()
			entry.Insecure = &v
		}
		if !ra.PlainHTTP.IsNull() {
			v := ra.PlainHTTP.ValueBool()
			entry.PlainHTTP = &v
		}
		cfg.RegistryAuths = append(cfg.RegistryAuths, entry)
	}

	client, err := NewRegistryClient(cfg)
	if err != nil {
		resp.Diagnostics.AddError(
			"Unable to Create ORAS Registry Client",
			fmt.Sprintf("An error occurred while initializing the ORAS registry client: %s", err),
		)
		return
	}

	if warn := client.CredentialStoreWarning(); warn != "" {
		resp.Diagnostics.AddWarning("Docker Credential Store Unavailable", warn)
	}

	resp.DataSourceData = client
	resp.ResourceData = client
}

func (p *OrasProvider) Resources(_ context.Context) []func() resource.Resource {
	return []func() resource.Resource{
		NewArtifactResource,
	}
}

func (p *OrasProvider) DataSources(_ context.Context) []func() datasource.DataSource {
	return nil
}
