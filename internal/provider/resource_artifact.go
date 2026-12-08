// Copyright (c) Adam Tyler
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"github.com/hashicorp/terraform-plugin-framework-validators/boolvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/mapvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/oras-project/oras-go/v3/errdef"
	"github.com/oras-project/oras-go/v3/registry/remote/properties"
)

// Ensure ArtifactResource satisfies the required Terraform Plugin Framework interfaces.
var (
	_ resource.Resource                   = &ArtifactResource{}
	_ resource.ResourceWithConfigure      = &ArtifactResource{}
	_ resource.ResourceWithValidateConfig = &ArtifactResource{}
	_ resource.ResourceWithModifyPlan     = &ArtifactResource{}
)

// ArtifactResource manages an OCI artifact declaratively at a destination
// repository, populated from either an upstream OCI source or local files.
type ArtifactResource struct {
	resolver TargetResolver
}

// ArtifactResourceModel describes the Terraform state/plan model for oras_artifact.
type ArtifactResourceModel struct {
	// Shared inputs
	Destination     types.String `tfsdk:"destination"`
	DeleteOnDestroy types.Bool   `tfsdk:"delete_on_destroy"`

	// Mode A — Registry Copy Inputs
	Source          types.String `tfsdk:"source"`
	CopyReferrers   types.Bool   `tfsdk:"copy_referrers"`
	CopyTagSuffixes types.List   `tfsdk:"copy_tag_suffixes"`

	// Mode B — Local File Push Inputs
	Files        types.List   `tfsdk:"files"`
	ArtifactType types.String `tfsdk:"artifact_type"`
	Annotations  types.Map    `tfsdk:"annotations"`
	Subject      types.String `tfsdk:"subject"`

	// Computed Outputs
	ID              types.String `tfsdk:"id"`
	Digest          types.String `tfsdk:"digest"`
	MediaType       types.String `tfsdk:"media_type"`
	ReferrerDigests types.List   `tfsdk:"referrer_digests"`
	LayerDigests    types.List   `tfsdk:"layer_digests"`
}

// ArtifactFileModel represents an entry in the files attribute.
type ArtifactFileModel struct {
	Path      types.String `tfsdk:"path"`
	MediaType types.String `tfsdk:"media_type"`
	Name      types.String `tfsdk:"name"`
}

// NewArtifactResource constructs an oras_artifact resource instance.
func NewArtifactResource() resource.Resource {
	return &ArtifactResource{}
}

func (r *ArtifactResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_artifact"
}

func (r *ArtifactResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	defaultSuffixValues := make([]attr.Value, 0, len(DefaultCopyTagSuffixes))
	for _, s := range DefaultCopyTagSuffixes {
		defaultSuffixValues = append(defaultSuffixValues, types.StringValue(s))
	}
	defaultSuffixList, _ := types.ListValue(types.StringType, defaultSuffixValues)

	resp.Schema = schema.Schema{
		MarkdownDescription: "Declaratively manages an OCI artifact at `destination`, populated either by copying an " +
			"existing remote artifact (`source`, including OCI 1.1 referrers and legacy Cosign tag attachments) " +
			"or by packing and pushing local `files` (with optional OCI 1.1 `subject` attachment).",
		Attributes: map[string]schema.Attribute{
			// Shared inputs
			"destination": schema.StringAttribute{
				MarkdownDescription: "Target OCI artifact reference (`registry/repo:tag` or `registry/repo@sha256:...`). " +
					"In `files` mode with `subject` set, `registry/repo` without a tag is also accepted to push an untagged OCI 1.1 referrer.",
				Required: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
				Validators: []validator.String{
					ociReferenceValidator{allowUntagged: true},
				},
			},
			"delete_on_destroy": schema.BoolAttribute{
				MarkdownDescription: "Whether `terraform destroy` deletes the destination tag/manifest from the registry (`true`) or only removes the resource from Terraform state (`false`). Defaults to `false`.",
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(false),
			},

			// Mode A — Registry Copy Inputs
			"source": schema.StringAttribute{
				MarkdownDescription: "Upstream OCI artifact reference (`registry/repo:tag` or `registry/repo@sha256:...`) to copy to `destination`. Exactly one of `source` or `files` must be specified.",
				Optional:            true,
				Validators: []validator.String{
					stringvalidator.ExactlyOneOf(path.MatchRoot("files")),
					ociReferenceValidator{allowUntagged: false},
				},
			},
			"copy_referrers": schema.BoolAttribute{
				MarkdownDescription: "Recursively copy all OCI 1.1 `subject` referrers (and OCI referrer tag-schema fallbacks) alongside the root manifest. Only valid in `source` mode. Defaults to `true`.",
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(true),
				Validators: []validator.Bool{
					boolvalidator.ConflictsWith(path.MatchRoot("files")),
				},
			},
			"copy_tag_suffixes": schema.ListAttribute{
				MarkdownDescription: "Legacy Cosign-style tag suffixes (`sha256-<digest><suffix>`) to copy if present in the source repository. Only valid in `source` mode. Defaults to `[\".sig\", \".sbom\", \".att\"]`.",
				ElementType:         types.StringType,
				Optional:            true,
				Computed:            true,
				Default:             listdefault.StaticValue(defaultSuffixList),
				Validators: []validator.List{
					listvalidator.ConflictsWith(path.MatchRoot("files")),
				},
			},

			// Mode B — Local File Push Inputs
			"files": schema.ListNestedAttribute{
				MarkdownDescription: "Local files (or directories) to pack into an OCI 1.1 artifact and push to `destination`. Exactly one of `source` or `files` must be specified.",
				Optional:            true,
				Validators: []validator.List{
					listvalidator.ExactlyOneOf(path.MatchRoot("source")),
					listvalidator.SizeAtLeast(1),
				},
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"path": schema.StringAttribute{
							MarkdownDescription: "Local filesystem path to the file or directory.",
							Required:            true,
							Validators: []validator.String{
								stringvalidator.LengthAtLeast(1),
							},
						},
						"media_type": schema.StringAttribute{
							MarkdownDescription: "OCI layer media type for the file. When omitted, inferred from the filename extension or defaults to `application/vnd.oci.image.layer.v1.tar`.",
							Optional:            true,
						},
						"name": schema.StringAttribute{
							MarkdownDescription: "Override the `org.opencontainers.image.title` annotation for this layer. Defaults to the base filename of `path`.",
							Optional:            true,
						},
					},
				},
			},
			"artifact_type": schema.StringAttribute{
				MarkdownDescription: "OCI artifact media type set on the packed manifest. Only valid in `files` mode. Defaults to `application/vnd.unknown.artifact.v1`.",
				Optional:            true,
				Computed:            true,
				Default:             stringdefault.StaticString(DefaultArtifactType),
				Validators: []validator.String{
					stringvalidator.ConflictsWith(path.MatchRoot("source")),
				},
			},
			"annotations": schema.MapAttribute{
				MarkdownDescription: "Top-level OCI manifest annotations set on the packed artifact. Only valid in `files` mode.",
				ElementType:         types.StringType,
				Optional:            true,
				Validators: []validator.Map{
					mapvalidator.ConflictsWith(path.MatchRoot("source")),
				},
			},
			"subject": schema.StringAttribute{
				MarkdownDescription: "Reference (`registry/repo@sha256:...` or `registry/repo:tag`) to an existing artifact in the destination repository to attach this packed artifact to as an OCI 1.1 referrer. Only valid in `files` mode.",
				Optional:            true,
				Validators: []validator.String{
					stringvalidator.ConflictsWith(path.MatchRoot("source")),
					ociReferenceValidator{allowUntagged: false},
				},
			},

			// Computed outputs
			"id": schema.StringAttribute{
				MarkdownDescription: "Deterministic identifier combining the destination reference and resolved digest.",
				Computed:            true,
			},
			"digest": schema.StringAttribute{
				MarkdownDescription: "Resolved `sha256:...` digest of the root artifact at `destination`.",
				Computed:            true,
			},
			"media_type": schema.StringAttribute{
				MarkdownDescription: "Manifest/artifact media type at `destination`.",
				Computed:            true,
			},
			"referrer_digests": schema.ListAttribute{
				MarkdownDescription: "Sorted list of digests of attached referrers copied in `source` mode (empty in `files` mode).",
				ElementType:         types.StringType,
				Computed:            true,
			},
			"layer_digests": schema.ListAttribute{
				MarkdownDescription: "Ordered list of digests of packed file layers in `files` mode (used for local file drift detection; empty in `source` mode).",
				ElementType:         types.StringType,
				Computed:            true,
			},
		},
	}
}

func (r *ArtifactResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}

	resolver, ok := req.ProviderData.(TargetResolver)
	if !ok {
		resp.Diagnostics.AddError(
			"Unexpected Resource Configure Type",
			fmt.Sprintf("Expected TargetResolver, got: %T. Please report this issue to the provider developers.", req.ProviderData),
		)
		return
	}

	r.resolver = resolver
}

func (r *ArtifactResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var data ArtifactResourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	if data.Destination.IsNull() || data.Destination.IsUnknown() {
		return
	}

	dstRef, err := properties.NewReference(data.Destination.ValueString())
	if err != nil {
		return // already reported by ociReferenceValidator
	}

	// Untagging destination is only permitted in files mode with a subject (untagged OCI 1.1 referrer).
	if dstRef.GetReference() == "" {
		if data.Subject.IsNull() {
			resp.Diagnostics.AddAttributeError(
				path.Root("destination"),
				"Missing Tag or Digest in Destination Reference",
				fmt.Sprintf("Destination %q must include a tag (`:tag`) or digest (`@sha256:...`), unless `subject` is set in `files` mode to push an untagged OCI 1.1 referrer.", data.Destination.ValueString()),
			)
		}
	}

	// If subject is known, verify it resides in the same registry/repository as destination.
	if !data.Subject.IsNull() && !data.Subject.IsUnknown() {
		subjRef, subjErr := properties.NewReference(data.Subject.ValueString())
		if subjErr == nil {
			if normalizeRegistryAddress(subjRef.Registry) != normalizeRegistryAddress(dstRef.Registry) ||
				subjRef.Repository != dstRef.Repository {
				resp.Diagnostics.AddAttributeError(
					path.Root("subject"),
					"Subject Repository Mismatch",
					fmt.Sprintf(
						"OCI 1.1 referrers must reside in the same repository as their subject. Got subject %q (%s/%s) and destination %q (%s/%s).",
						data.Subject.ValueString(), subjRef.Registry, subjRef.Repository,
						data.Destination.ValueString(), dstRef.Registry, dstRef.Repository,
					),
				)
			}
		}
	}

	// If files are known, verify effective layer names (org.opencontainers.image.title) are unique.
	if !data.Files.IsNull() && !data.Files.IsUnknown() {
		localFiles, anyUnknown := extractLocalFiles(ctx, data.Files, &resp.Diagnostics)
		if resp.Diagnostics.HasError() || anyUnknown {
			return
		}
		seenNames := make(map[string]struct{}, len(localFiles))
		for i, f := range localFiles {
			name := f.Name
			if name == "" {
				name = filepath.Base(f.Path)
			}
			if _, exists := seenNames[name]; exists {
				resp.Diagnostics.AddAttributeError(
					path.Root("files").AtListIndex(i),
					"Duplicate File Layer Name",
					fmt.Sprintf("Multiple entries in `files` resolve to the same layer title %q. Set distinct `name` values for files that share a base filename.", name),
				)
			}
			seenNames[name] = struct{}{}
		}
	}
}

func (r *ArtifactResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var data ArtifactResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	res, diags := r.applyArtifact(ctx, &data)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	r.populateOutputs(ctx, &data, res, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *ArtifactResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state ArtifactResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	dstRef, err := properties.NewReference(state.Destination.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Invalid Destination Reference", err.Error())
		return
	}

	dstTarget, err := r.resolver.Repository(ctx, dstRef)
	if err != nil {
		resp.Diagnostics.AddError("Failed to Open Destination Repository", err.Error())
		return
	}

	resolveKey := dstRef.GetReference()
	if resolveKey == "" {
		resolveKey = state.Digest.ValueString()
	}
	if resolveKey == "" {
		resp.State.RemoveResource(ctx)
		return
	}

	dstDesc, err := dstTarget.Resolve(ctx, resolveKey)
	if err != nil {
		if errors.Is(err, errdef.ErrNotFound) {
			// Artifact was removed from the destination registry; trigger recreation.
			resp.State.RemoveResource(ctx)
			return
		}
		resp.Diagnostics.AddError(
			"Failed to Resolve Destination Artifact",
			fmt.Sprintf("Could not resolve %q: %s", state.Destination.ValueString(), err),
		)
		return
	}

	state.Digest = types.StringValue(dstDesc.Digest.String())
	state.MediaType = types.StringValue(dstDesc.MediaType)
	state.ID = types.StringValue(buildArtifactID(state.Destination.ValueString(), dstDesc.Digest.String()))

	if isSourceMode(&state) {
		suffixes := extractStringList(ctx, state.CopyTagSuffixes, &resp.Diagnostics)
		if resp.Diagnostics.HasError() {
			return
		}
		copyReferrers := !state.CopyReferrers.IsNull() && state.CopyReferrers.ValueBool()

		liveReferrers, err := CollectReferrerDigests(ctx, dstTarget, dstDesc, copyReferrers, suffixes)
		if err != nil {
			resp.Diagnostics.AddError(
				"Failed to Query Destination Referrers",
				fmt.Sprintf("Could not query referrers for %q: %s", state.Destination.ValueString(), err),
			)
			return
		}

		refList, listDiags := stringSliceToList(ctx, liveReferrers)
		resp.Diagnostics.Append(listDiags...)
		if resp.Diagnostics.HasError() {
			return
		}
		state.ReferrerDigests = refList

		emptyLayers, layerDiags := stringSliceToList(ctx, []string{})
		resp.Diagnostics.Append(layerDiags...)
		if resp.Diagnostics.HasError() {
			return
		}
		state.LayerDigests = emptyLayers
	} else {
		// Files mode: inspect the deployed remote manifest to observe its actual layers.
		inspected, err := InspectManifest(ctx, dstTarget, dstDesc)
		if err != nil {
			resp.Diagnostics.AddError(
				"Failed to Inspect Destination Manifest",
				fmt.Sprintf("Could not inspect manifest %s at %q: %s", dstDesc.Digest, state.Destination.ValueString(), err),
			)
			return
		}

		layerList, layerDiags := stringSliceToList(ctx, inspected.LayerDigests)
		resp.Diagnostics.Append(layerDiags...)
		if resp.Diagnostics.HasError() {
			return
		}
		state.LayerDigests = layerList

		emptyRefs, refDiags := stringSliceToList(ctx, []string{})
		resp.Diagnostics.Append(refDiags...)
		if resp.Diagnostics.HasError() {
			return
		}
		state.ReferrerDigests = emptyRefs
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *ArtifactResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	// Skip on destroy or initial creation.
	if req.Plan.Raw.IsNull() || req.State.Raw.IsNull() {
		return
	}
	if r.resolver == nil {
		return
	}

	var state, plan ArtifactResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	if isSourceMode(&plan) {
		r.modifyPlanSourceMode(ctx, &state, &plan, resp)
	} else {
		r.modifyPlanFilesMode(ctx, &state, &plan, resp)
	}
}

func (r *ArtifactResource) modifyPlanSourceMode(
	ctx context.Context,
	state *ArtifactResourceModel,
	plan *ArtifactResourceModel,
	resp *resource.ModifyPlanResponse,
) {
	emptyLayers, layerDiags := stringSliceToList(ctx, []string{})
	resp.Diagnostics.Append(layerDiags...)
	if resp.Diagnostics.HasError() {
		return
	}
	plan.LayerDigests = emptyLayers

	if plan.Source.IsUnknown() || plan.CopyReferrers.IsUnknown() || plan.CopyTagSuffixes.IsUnknown() || plan.Destination.IsUnknown() {
		plan.ID = types.StringUnknown()
		plan.Digest = types.StringUnknown()
		plan.MediaType = types.StringUnknown()
		plan.ReferrerDigests = types.ListUnknown(types.StringType)
		resp.Diagnostics.Append(resp.Plan.Set(ctx, plan)...)
		return
	}

	srcRef, err := properties.NewReference(plan.Source.ValueString())
	if err != nil {
		return
	}
	srcTarget, err := r.resolver.Repository(ctx, srcRef)
	if err != nil {
		resp.Diagnostics.AddError("Failed to Open Source Repository", err.Error())
		return
	}

	srcDesc, err := srcTarget.Resolve(ctx, srcRef.GetReference())
	if err != nil {
		if errors.Is(err, errdef.ErrNotFound) {
			// Source may be created/recreated in the same apply; defer to apply time.
			plan.ID = types.StringUnknown()
			plan.Digest = types.StringUnknown()
			plan.MediaType = types.StringUnknown()
			plan.ReferrerDigests = types.ListUnknown(types.StringType)
			resp.Diagnostics.Append(resp.Plan.Set(ctx, plan)...)
			return
		}
		resp.Diagnostics.AddError(
			"Failed to Resolve Source Artifact",
			fmt.Sprintf("Could not resolve source %q during plan: %s", plan.Source.ValueString(), err),
		)
		return
	}

	suffixes := extractStringList(ctx, plan.CopyTagSuffixes, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	copyReferrers := !plan.CopyReferrers.IsNull() && plan.CopyReferrers.ValueBool()

	expectedReferrers, err := CollectReferrerDigests(ctx, srcTarget, srcDesc, copyReferrers, suffixes)
	if err != nil {
		resp.Diagnostics.AddError(
			"Failed to Query Source Referrers",
			fmt.Sprintf("Could not query referrers for source %q during plan: %s", plan.Source.ValueString(), err),
		)
		return
	}

	stateReferrers := extractStringList(ctx, state.ReferrerDigests, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	digestDrifted := state.Digest.ValueString() != srcDesc.Digest.String()
	// CopyArtifact is additive, so only missing expected referrers constitute drift.
	referrersDrifted := !containsAllStrings(stateReferrers, expectedReferrers)
	modeSwitched := !isSourceMode(state)
	configChanged := !plan.Source.Equal(state.Source) ||
		!plan.CopyReferrers.Equal(state.CopyReferrers) ||
		!plan.CopyTagSuffixes.Equal(state.CopyTagSuffixes) ||
		!plan.Destination.Equal(state.Destination)

	if digestDrifted || referrersDrifted || modeSwitched || configChanged {
		// Mark computed outputs unknown so an update is planned while allowing
		// upstream dependencies (e.g. a subject referrer pushed earlier in the
		// same apply) to finalize the exact digest/referrers during apply without
		// causing an inconsistent final plan error.
		plan.ID = types.StringUnknown()
		plan.Digest = types.StringUnknown()
		plan.MediaType = types.StringUnknown()
		plan.ReferrerDigests = types.ListUnknown(types.StringType)
	} else {
		plan.ID = state.ID
		plan.Digest = state.Digest
		plan.MediaType = state.MediaType
		plan.ReferrerDigests = state.ReferrerDigests
	}

	resp.Diagnostics.Append(resp.Plan.Set(ctx, plan)...)
}

func (r *ArtifactResource) modifyPlanFilesMode(
	ctx context.Context,
	state *ArtifactResourceModel,
	plan *ArtifactResourceModel,
	resp *resource.ModifyPlanResponse,
) {
	emptyRefs, refDiags := stringSliceToList(ctx, []string{})
	resp.Diagnostics.Append(refDiags...)
	if resp.Diagnostics.HasError() {
		return
	}
	plan.ReferrerDigests = emptyRefs

	if plan.Destination.IsUnknown() || plan.ArtifactType.IsUnknown() || plan.Annotations.IsUnknown() || plan.Subject.IsUnknown() {
		plan.ID = types.StringUnknown()
		plan.Digest = types.StringUnknown()
		plan.MediaType = types.StringUnknown()
		plan.LayerDigests = types.ListUnknown(types.StringType)
		resp.Diagnostics.Append(resp.Plan.Set(ctx, plan)...)
		return
	}

	localFiles, anyUnknown := extractLocalFiles(ctx, plan.Files, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	if anyUnknown {
		plan.ID = types.StringUnknown()
		plan.Digest = types.StringUnknown()
		plan.MediaType = types.StringUnknown()
		plan.LayerDigests = types.ListUnknown(types.StringType)
		resp.Diagnostics.Append(resp.Plan.Set(ctx, plan)...)
		return
	}

	localLayers, err := ComputeLocalFileDescriptors(ctx, localFiles)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			// File may be created/recreated earlier in the same apply; defer to apply time.
			plan.LayerDigests = types.ListUnknown(types.StringType)
			plan.ID = types.StringUnknown()
			plan.Digest = types.StringUnknown()
			plan.MediaType = types.StringUnknown()
			resp.Diagnostics.Append(resp.Plan.Set(ctx, plan)...)
			return
		}
		resp.Diagnostics.AddError(
			"Failed to Read Local Artifact Files",
			fmt.Sprintf("Could not compute digests for local files during plan: %s", err),
		)
		return
	}

	localDigests := make([]string, 0, len(localLayers))
	for _, l := range localLayers {
		localDigests = append(localDigests, l.Digest.String())
	}

	stateLayers := extractStringList(ctx, state.LayerDigests, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	layersDrifted := !slices.Equal(stateLayers, localDigests)
	modeSwitched := isSourceMode(state)
	configChanged := !plan.Destination.Equal(state.Destination) ||
		!plan.ArtifactType.Equal(state.ArtifactType) ||
		!plan.Annotations.Equal(state.Annotations) ||
		!plan.Subject.Equal(state.Subject) ||
		!plan.Files.Equal(state.Files)

	// Check whether subject or remote manifest metadata drifted at destination.
	subjectOrMetaDrifted := false
	if !layersDrifted && !modeSwitched && !configChanged && !state.Digest.IsNull() && !state.Digest.IsUnknown() {
		drifted, driftErr := r.checkFilesRemoteDrift(ctx, state, plan, localLayers)
		if driftErr != nil {
			resp.Diagnostics.AddError("Failed to Verify Destination Artifact Drift", driftErr.Error())
			return
		}
		subjectOrMetaDrifted = drifted
	}

	if layersDrifted || modeSwitched || configChanged || subjectOrMetaDrifted {
		plan.LayerDigests = types.ListUnknown(types.StringType)
		plan.ID = types.StringUnknown()
		plan.Digest = types.StringUnknown()
		plan.MediaType = types.StringUnknown()
	} else {
		plan.ID = state.ID
		plan.Digest = state.Digest
		plan.MediaType = state.MediaType
		plan.LayerDigests = state.LayerDigests
	}

	resp.Diagnostics.Append(resp.Plan.Set(ctx, plan)...)
}

func (r *ArtifactResource) checkFilesRemoteDrift(
	ctx context.Context,
	state *ArtifactResourceModel,
	plan *ArtifactResourceModel,
	wantLayers []ocispec.Descriptor,
) (bool, error) {
	dstRef, err := properties.NewReference(plan.Destination.ValueString())
	if err != nil {
		return false, err
	}
	dstTarget, err := r.resolver.Repository(ctx, dstRef)
	if err != nil {
		return false, err
	}

	resolveKey := dstRef.GetReference()
	if resolveKey == "" {
		resolveKey = state.Digest.ValueString()
	}
	if resolveKey == "" {
		return true, nil
	}
	dstDesc, err := dstTarget.Resolve(ctx, resolveKey)
	if err != nil {
		if errors.Is(err, errdef.ErrNotFound) {
			return true, nil
		}
		return false, err
	}

	inspected, err := InspectManifest(ctx, dstTarget, dstDesc)
	if err != nil {
		return false, err
	}

	var wantSubjectDigest string
	if !plan.Subject.IsNull() && plan.Subject.ValueString() != "" {
		subjRef, err := properties.NewReference(plan.Subject.ValueString())
		if err != nil {
			return false, err
		}
		subjDesc, err := dstTarget.Resolve(ctx, subjRef.GetReference())
		if err != nil {
			if errors.Is(err, errdef.ErrNotFound) {
				// Subject is missing at destination — mark drift.
				return true, nil
			}
			return false, err
		}
		wantSubjectDigest = subjDesc.Digest.String()
	}

	wantArtifactType := plan.ArtifactType.ValueString()
	if wantArtifactType == "" {
		wantArtifactType = DefaultArtifactType
	}

	var wantAnnotations map[string]string
	if !plan.Annotations.IsNull() {
		wantAnnotations = make(map[string]string)
		if diags := plan.Annotations.ElementsAs(ctx, &wantAnnotations, false); diags.HasError() {
			return false, fmt.Errorf("failed to decode planned annotations")
		}
	}

	return !ManifestMatchesPackSpec(inspected, wantLayers, wantArtifactType, wantSubjectDigest, wantAnnotations), nil
}

func (r *ArtifactResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var state, plan ArtifactResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	// If only delete_on_destroy changed and no content/drift update is planned,
	// persist the flag change without unnecessarily re-packing/re-pushing.
	if !plan.ID.IsUnknown() &&
		!plan.Digest.IsUnknown() &&
		!plan.MediaType.IsUnknown() &&
		plan.Digest.Equal(state.Digest) &&
		plan.ReferrerDigests.Equal(state.ReferrerDigests) &&
		plan.LayerDigests.Equal(state.LayerDigests) &&
		plan.Destination.Equal(state.Destination) &&
		plan.Source.Equal(state.Source) &&
		plan.CopyReferrers.Equal(state.CopyReferrers) &&
		plan.CopyTagSuffixes.Equal(state.CopyTagSuffixes) &&
		plan.ArtifactType.Equal(state.ArtifactType) &&
		plan.Annotations.Equal(state.Annotations) &&
		plan.Subject.Equal(state.Subject) &&
		plan.Files.Equal(state.Files) {
		resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
		return
	}

	res, diags := r.applyArtifact(ctx, &plan)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	r.populateOutputs(ctx, &plan, res, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *ArtifactResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state ArtifactResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	if state.DeleteOnDestroy.IsNull() || !state.DeleteOnDestroy.ValueBool() {
		return
	}

	dstRef, err := properties.NewReference(state.Destination.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Invalid Destination Reference", err.Error())
		return
	}

	dstTarget, err := r.resolver.Repository(ctx, dstRef)
	if err != nil {
		resp.Diagnostics.AddError("Failed to Open Destination Repository", err.Error())
		return
	}

	var desc ocispec.Descriptor
	if !state.Digest.IsNull() && state.Digest.ValueString() != "" {
		if d, parseErr := digest.Parse(state.Digest.ValueString()); parseErr == nil {
			desc.Digest = d
		}
	}
	if !state.MediaType.IsNull() {
		desc.MediaType = state.MediaType.ValueString()
	}

	if err := DeleteArtifact(ctx, dstTarget, dstRef, desc); err != nil {
		resp.Diagnostics.AddError(
			"Failed to Delete Destination Artifact",
			fmt.Sprintf("Could not delete %q: %s", state.Destination.ValueString(), err),
		)
	}
}

func (r *ArtifactResource) applyArtifact(ctx context.Context, data *ArtifactResourceModel) (*ArtifactResult, diag.Diagnostics) {
	var diags diag.Diagnostics

	dstRef, err := properties.NewReference(data.Destination.ValueString())
	if err != nil {
		diags.AddError("Invalid Destination Reference", err.Error())
		return nil, diags
	}

	dstTarget, err := r.resolver.Repository(ctx, dstRef)
	if err != nil {
		diags.AddError("Failed to Open Destination Repository", err.Error())
		return nil, diags
	}

	if isSourceMode(data) {
		srcRef, err := properties.NewReference(data.Source.ValueString())
		if err != nil {
			diags.AddError("Invalid Source Reference", err.Error())
			return nil, diags
		}
		srcTarget, err := r.resolver.Repository(ctx, srcRef)
		if err != nil {
			diags.AddError("Failed to Open Source Repository", err.Error())
			return nil, diags
		}

		suffixes := extractStringList(ctx, data.CopyTagSuffixes, &diags)
		if diags.HasError() {
			return nil, diags
		}

		res, err := CopyArtifact(
			ctx,
			srcTarget,
			srcRef.GetReference(),
			dstTarget,
			dstRef.GetReference(),
			CopyArtifactOptions{
				CopyReferrers:   !data.CopyReferrers.IsNull() && data.CopyReferrers.ValueBool(),
				CopyTagSuffixes: suffixes,
			},
		)
		if err != nil {
			diags.AddError(
				"Failed to Copy OCI Artifact",
				fmt.Sprintf("Error copying %q to %q: %s", data.Source.ValueString(), data.Destination.ValueString(), err),
			)
			return nil, diags
		}
		return res, diags
	}

	// Mode B — Local File Push
	localFiles, _ := extractLocalFiles(ctx, data.Files, &diags)
	if diags.HasError() {
		return nil, diags
	}

	var annotations map[string]string
	if !data.Annotations.IsNull() && !data.Annotations.IsUnknown() {
		annotations = make(map[string]string)
		diags.Append(data.Annotations.ElementsAs(ctx, &annotations, false)...)
		if diags.HasError() {
			return nil, diags
		}
	}

	var subjectRefStr string
	if !data.Subject.IsNull() && !data.Subject.IsUnknown() && data.Subject.ValueString() != "" {
		subjRef, err := properties.NewReference(data.Subject.ValueString())
		if err != nil {
			diags.AddError("Invalid Subject Reference", err.Error())
			return nil, diags
		}
		subjectRefStr = subjRef.GetReference()
	}

	artifactType := DefaultArtifactType
	if !data.ArtifactType.IsNull() && !data.ArtifactType.IsUnknown() && data.ArtifactType.ValueString() != "" {
		artifactType = data.ArtifactType.ValueString()
	}

	res, err := PackAndPushFiles(
		ctx,
		dstTarget,
		dstRef.GetReference(),
		PackFilesOptions{
			Files:        localFiles,
			ArtifactType: artifactType,
			Annotations:  annotations,
			SubjectRef:   subjectRefStr,
		},
	)
	if err != nil {
		diags.AddError(
			"Failed to Pack and Push OCI Artifact",
			fmt.Sprintf("Error pushing local files to %q: %s", data.Destination.ValueString(), err),
		)
		return nil, diags
	}

	return res, diags
}

func (r *ArtifactResource) populateOutputs(ctx context.Context, data *ArtifactResourceModel, res *ArtifactResult, diags *diag.Diagnostics) {
	digestStr := res.Descriptor.Digest.String()
	data.Digest = types.StringValue(digestStr)
	data.MediaType = types.StringValue(res.Descriptor.MediaType)
	data.ID = types.StringValue(buildArtifactID(data.Destination.ValueString(), digestStr))

	refList, refDiags := stringSliceToList(ctx, res.ReferrerDigests)
	diags.Append(refDiags...)
	data.ReferrerDigests = refList

	layerList, layerDiags := stringSliceToList(ctx, res.LayerDigests)
	diags.Append(layerDiags...)
	data.LayerDigests = layerList
}

func isSourceMode(data *ArtifactResourceModel) bool {
	return !data.Source.IsNull() && (data.Source.IsUnknown() || data.Source.ValueString() != "")
}

func extractLocalFiles(ctx context.Context, list types.List, diags *diag.Diagnostics) ([]LocalFileInput, bool) {
	if list.IsNull() {
		return nil, false
	}
	if list.IsUnknown() {
		return nil, true
	}
	for _, elem := range list.Elements() {
		if elem.IsUnknown() {
			return nil, true
		}
	}

	var models []ArtifactFileModel
	diags.Append(list.ElementsAs(ctx, &models, false)...)
	if diags.HasError() {
		return nil, false
	}

	out := make([]LocalFileInput, 0, len(models))
	for _, m := range models {
		if m.Path.IsUnknown() || m.MediaType.IsUnknown() || m.Name.IsUnknown() {
			return nil, true
		}
		out = append(out, LocalFileInput{
			Path:      m.Path.ValueString(),
			MediaType: m.MediaType.ValueString(),
			Name:      m.Name.ValueString(),
		})
	}
	return out, false
}

func extractStringList(ctx context.Context, list types.List, diags *diag.Diagnostics) []string {
	if list.IsNull() || list.IsUnknown() {
		return []string{}
	}
	var out []string
	diags.Append(list.ElementsAs(ctx, &out, false)...)
	if out == nil {
		return []string{}
	}
	return out
}

func stringSliceToList(ctx context.Context, items []string) (types.List, diag.Diagnostics) {
	if items == nil {
		items = []string{}
	}
	return types.ListValueFrom(ctx, types.StringType, items)
}

// ociReferenceValidator validates that a string is a syntactically valid OCI reference.
type ociReferenceValidator struct {
	allowUntagged bool
}

func (v ociReferenceValidator) Description(_ context.Context) string {
	if v.allowUntagged {
		return "value must be a valid OCI reference (registry/repo:tag, registry/repo@sha256:..., or registry/repo)"
	}
	return "value must be a valid OCI reference with a tag or digest (registry/repo:tag or registry/repo@sha256:...)"
}

func (v ociReferenceValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (v ociReferenceValidator) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}

	raw := req.ConfigValue.ValueString()
	ref, err := properties.NewReference(raw)
	if err != nil {
		resp.Diagnostics.AddAttributeError(
			req.Path,
			"Invalid OCI Reference",
			fmt.Sprintf("Value %q is not a valid OCI reference: %s", raw, err),
		)
		return
	}

	if ref.Tag != "" && ref.Digest != "" {
		resp.Diagnostics.AddAttributeError(
			req.Path,
			"Ambiguous OCI Reference",
			fmt.Sprintf("Value %q specifies both a tag and a digest. Specify either a tag (`:tag`) or a digest (`@sha256:...`), not both.", raw),
		)
		return
	}

	if !v.allowUntagged && ref.GetReference() == "" {
		resp.Diagnostics.AddAttributeError(
			req.Path,
			"Missing Tag or Digest in OCI Reference",
			fmt.Sprintf("Value %q must include a tag (`:tag`) or digest (`@sha256:...`).", raw),
		)
	}
}
