// Copyright (c) Adam Tyler
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/oras-project/oras-go/v3"
	"github.com/oras-project/oras-go/v3/content"
	"github.com/oras-project/oras-go/v3/content/file"
	"github.com/oras-project/oras-go/v3/errdef"
	"github.com/oras-project/oras-go/v3/registry/remote/errcode"
	"github.com/oras-project/oras-go/v3/registry/remote/properties"
)

const (
	// DefaultArtifactType is the default OCI artifact media type used in files mode.
	DefaultArtifactType = oras.MediaTypeUnknownArtifact

	// DefaultLayerMediaType is the default layer media type for local files when
	// neither explicitly specified nor matched by extension.
	DefaultLayerMediaType = ocispec.MediaTypeImageLayer
)

// DefaultCopyTagSuffixes lists the default legacy Cosign-style tag suffixes
// copied alongside the root artifact in source mode.
var DefaultCopyTagSuffixes = []string{".sig", ".sbom", ".att"}

// CopyArtifactOptions controls remote-to-remote (or target-to-target) artifact copy.
type CopyArtifactOptions struct {
	CopyReferrers   bool
	CopyTagSuffixes []string
}

// LocalFileInput describes a local file (or directory) to pack into an OCI artifact.
type LocalFileInput struct {
	Path      string
	MediaType string
	Name      string
}

// PackFilesOptions controls local file packing and pushing.
type PackFilesOptions struct {
	Files        []LocalFileInput
	ArtifactType string
	Annotations  map[string]string
	SubjectRef   string // Tag or digest of the subject artifact in the destination target.
}

// ArtifactResult is the unified result returned by both CopyArtifact and PackAndPushFiles.
type ArtifactResult struct {
	Descriptor      ocispec.Descriptor
	ReferrerDigests []string
	LayerDigests    []string
}

// ManifestInspection holds parsed metadata from an OCI manifest stored in a target.
type ManifestInspection struct {
	ArtifactType  string
	SubjectDigest string
	LayerDigests  []string
	Layers        []ocispec.Descriptor
	Annotations   map[string]string
}

// CopyArtifact copies an OCI artifact from src to dst using the unified ORAS v3
// Target pipeline. When CopyReferrers is enabled, it uses oras.ExtendedCopy to
// copy the root artifact along with its OCI 1.1 subject referrers (including
// OCI referrer tag-schema fallbacks handled by remote.Repository). It also
// copies any matching legacy Cosign-style tag suffix attachments.
func CopyArtifact(
	ctx context.Context,
	src oras.ReadOnlyGraphTarget,
	srcRef string,
	dst oras.Target,
	dstRef string,
	opts CopyArtifactOptions,
) (*ArtifactResult, error) {
	if src == nil {
		return nil, fmt.Errorf("source target cannot be nil")
	}
	if dst == nil {
		return nil, fmt.Errorf("destination target cannot be nil")
	}

	rootDesc, err := src.Resolve(ctx, srcRef)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve source reference %q: %w", srcRef, err)
	}

	dstIsDigest := false
	if dstRef == "" {
		dstRef = rootDesc.Digest.String()
		dstIsDigest = true
	} else if d, parseErr := digest.Parse(dstRef); parseErr == nil {
		if d != rootDesc.Digest {
			return nil, fmt.Errorf("destination digest %q does not match resolved source digest %q", d, rootDesc.Digest)
		}
		dstIsDigest = true
	}

	rootMatches, err := tagAlreadyMatches(ctx, dst, dstRef, rootDesc.Digest)
	if err != nil {
		return nil, fmt.Errorf("failed to check destination reference %q: %w", dstRef, err)
	}

	var mu sync.Mutex
	referrerSet := make(map[string]struct{})

	var copiedDesc ocispec.Descriptor
	if opts.CopyReferrers {
		extOpts := oras.DefaultExtendedCopyOptions
		extOpts.FindPredecessors = func(ctx context.Context, s content.ReadOnlyGraphStorage, desc ocispec.Descriptor) ([]ocispec.Descriptor, error) {
			preds, err := s.Predecessors(ctx, desc)
			if err != nil {
				return nil, err
			}
			mu.Lock()
			for _, p := range preds {
				if p.Digest != "" && p.Digest != rootDesc.Digest {
					referrerSet[p.Digest.String()] = struct{}{}
				}
			}
			mu.Unlock()
			return preds, nil
		}

		if rootMatches || dstIsDigest {
			// Avoid re-tagging when destination already points to the exact same digest
			// (required for registries with tag immutability enabled) or when pushing
			// directly by digest, while still copying/healing any missing referrers.
			if err := oras.ExtendedCopyGraph(ctx, src, dst, rootDesc, extOpts.ExtendedCopyGraphOptions); err != nil {
				return nil, fmt.Errorf("failed to extended-copy artifact graph %q: %w", srcRef, err)
			}
			copiedDesc = rootDesc
		} else {
			copiedDesc, err = oras.ExtendedCopy(ctx, src, srcRef, dst, dstRef, extOpts)
			if err != nil {
				return nil, fmt.Errorf("failed to extended-copy artifact %q to %q: %w", srcRef, dstRef, err)
			}
		}
	} else {
		if rootMatches || dstIsDigest {
			if err := oras.CopyGraph(ctx, src, dst, rootDesc, oras.DefaultCopyGraphOptions); err != nil {
				return nil, fmt.Errorf("failed to verify artifact graph %q: %w", srcRef, err)
			}
			copiedDesc = rootDesc
		} else {
			copiedDesc, err = oras.Copy(ctx, src, srcRef, dst, dstRef, oras.DefaultCopyOptions)
			if err != nil {
				return nil, fmt.Errorf("failed to copy artifact %q to %q: %w", srcRef, dstRef, err)
			}
		}
	}

	// Copy legacy Cosign-style tag-based attachments if present in source.
	for _, suffix := range opts.CopyTagSuffixes {
		if suffix == "" {
			continue
		}
		legacyTag := LegacySuffixTag(copiedDesc.Digest, suffix)
		legacyDesc, resolveErr := src.Resolve(ctx, legacyTag)
		if resolveErr != nil {
			if errors.Is(resolveErr, errdef.ErrNotFound) {
				continue
			}
			return nil, fmt.Errorf("failed to resolve legacy suffix tag %q: %w", legacyTag, resolveErr)
		}

		legacyMatches, matchErr := tagAlreadyMatches(ctx, dst, legacyTag, legacyDesc.Digest)
		if matchErr != nil {
			return nil, fmt.Errorf("failed to check destination legacy suffix tag %q: %w", legacyTag, matchErr)
		}
		if !legacyMatches {
			if _, copyErr := oras.Copy(ctx, src, legacyTag, dst, legacyTag, oras.DefaultCopyOptions); copyErr != nil {
				return nil, fmt.Errorf("failed to copy legacy suffix attachment %q: %w", legacyTag, copyErr)
			}
		}
		if legacyDesc.Digest != "" {
			referrerSet[legacyDesc.Digest.String()] = struct{}{}
		}
	}

	// Include any additional live referrers already attached at destination so
	// state remains consistent with subsequent Read calls (CopyArtifact is additive).
	if graphDst, ok := dst.(oras.ReadOnlyGraphTarget); ok {
		liveDstRefs, err := CollectReferrerDigests(ctx, graphDst, copiedDesc, opts.CopyReferrers, opts.CopyTagSuffixes)
		if err != nil {
			return nil, fmt.Errorf("failed to query destination referrers after copy: %w", err)
		}
		for _, d := range liveDstRefs {
			referrerSet[d] = struct{}{}
		}
	}

	referrerDigests := sortedKeys(referrerSet)

	return &ArtifactResult{
		Descriptor:      copiedDesc,
		ReferrerDigests: referrerDigests,
		LayerDigests:    []string{},
	}, nil
}

// PackAndPushFiles stages local files in an oras-go/v3 file.Store, packs an
// OCI 1.1 manifest (with optional subject descriptor resolved from dst), and
// copies the packed artifact into dst via the unified oras.Copy Target pipeline.
func PackAndPushFiles(
	ctx context.Context,
	dst oras.Target,
	dstRef string,
	opts PackFilesOptions,
) (*ArtifactResult, error) {
	if dst == nil {
		return nil, fmt.Errorf("destination target cannot be nil")
	}
	if len(opts.Files) == 0 {
		return nil, fmt.Errorf("at least one file must be specified")
	}

	cwd, err := os.Getwd()
	if err != nil {
		return nil, fmt.Errorf("failed to determine working directory: %w", err)
	}

	fs, err := file.New(cwd)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize ORAS file store: %w", err)
	}
	defer fs.Close()
	fs.TarReproducible = true

	layers, layerDigests, err := stageLocalFiles(ctx, fs, cwd, opts.Files)
	if err != nil {
		return nil, err
	}

	var subjectDescPtr *ocispec.Descriptor
	var wantSubjectDigest string
	if opts.SubjectRef != "" {
		subjDesc, subjErr := dst.Resolve(ctx, opts.SubjectRef)
		if subjErr != nil {
			return nil, fmt.Errorf("failed to resolve subject %q in destination repository: %w", opts.SubjectRef, subjErr)
		}
		subjectDescPtr = &subjDesc
		wantSubjectDigest = subjDesc.Digest.String()
	}

	artifactType := opts.ArtifactType
	if artifactType == "" {
		artifactType = DefaultArtifactType
	}

	var annotations map[string]string
	if len(opts.Annotations) > 0 {
		annotations = make(map[string]string, len(opts.Annotations))
		for k, v := range opts.Annotations {
			annotations[k] = v
		}
	}

	// If pushing to an existing tag and the caller did not explicitly pin
	// org.opencontainers.image.created, inspect the remote manifest first.
	// If its content and metadata already match, adopt it as-is without
	// generating a new creation timestamp or re-tagging (which preserves
	// real timestamps on new pushes while supporting immutable-tag adoption).
	_, explicitCreated := annotations[ocispec.AnnotationCreated]
	_, dstIsDigest := digest.Parse(dstRef)
	if dstRef != "" && dstIsDigest != nil && !explicitCreated {
		existingDesc, resolveErr := dst.Resolve(ctx, dstRef)
		if resolveErr == nil {
			inspected, inspectErr := InspectManifest(ctx, dst, existingDesc)
			if inspectErr == nil && ManifestMatchesPackSpec(inspected, layers, artifactType, wantSubjectDigest, annotations) {
				return &ArtifactResult{
					Descriptor:      existingDesc,
					ReferrerDigests: []string{},
					LayerDigests:    layerDigests,
				}, nil
			}
		} else if !errors.Is(resolveErr, errdef.ErrNotFound) {
			return nil, fmt.Errorf("failed to check destination reference %q: %w", dstRef, resolveErr)
		}
	}

	manifestDesc, err := oras.PackManifest(
		ctx,
		fs,
		oras.PackManifestVersion1_1,
		artifactType,
		oras.PackManifestOptions{
			Subject:             subjectDescPtr,
			Layers:              layers,
			ManifestAnnotations: annotations,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("failed to pack OCI manifest: %w", err)
	}

	const localStageTag = "stage"
	if err := fs.Tag(ctx, manifestDesc, localStageTag); err != nil {
		return nil, fmt.Errorf("failed to tag staged manifest: %w", err)
	}

	targetRef := dstRef
	if targetRef == "" {
		targetRef = manifestDesc.Digest.String()
	} else if d, parseErr := digest.Parse(targetRef); parseErr == nil && d != manifestDesc.Digest {
		return nil, fmt.Errorf("destination digest %q does not match packed manifest digest %q", d, manifestDesc.Digest)
	}

	alreadyMatches, err := tagAlreadyMatches(ctx, dst, targetRef, manifestDesc.Digest)
	if err != nil {
		return nil, fmt.Errorf("failed to check destination reference %q: %w", targetRef, err)
	}

	var copiedDesc ocispec.Descriptor
	if alreadyMatches {
		if err := oras.CopyGraph(ctx, fs, dst, manifestDesc, oras.DefaultCopyGraphOptions); err != nil {
			return nil, fmt.Errorf("failed to verify packed artifact graph %q: %w", targetRef, err)
		}
		copiedDesc = manifestDesc
	} else {
		copiedDesc, err = oras.Copy(ctx, fs, localStageTag, dst, targetRef, oras.DefaultCopyOptions)
		if err != nil {
			return nil, fmt.Errorf("failed to push packed artifact to %q: %w", targetRef, err)
		}
	}

	return &ArtifactResult{
		Descriptor:      copiedDesc,
		ReferrerDigests: []string{},
		LayerDigests:    layerDigests,
	}, nil
}

// ComputeLocalFileDescriptors stages the local files in a temporary ORAS
// file.Store and returns their ordered OCI layer descriptors without pushing.
func ComputeLocalFileDescriptors(ctx context.Context, files []LocalFileInput) ([]ocispec.Descriptor, error) {
	if len(files) == 0 {
		return []ocispec.Descriptor{}, nil
	}

	cwd, err := os.Getwd()
	if err != nil {
		return nil, fmt.Errorf("failed to determine working directory: %w", err)
	}

	fs, err := file.New(cwd)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize ORAS file store: %w", err)
	}
	defer fs.Close()
	fs.TarReproducible = true

	layers, _, err := stageLocalFiles(ctx, fs, cwd, files)
	if err != nil {
		return nil, err
	}
	return layers, nil
}

// ComputeLocalFileDigests stages the local files in a temporary ORAS file.Store
// and returns their ordered SHA-256 layer digests without pushing anything.
func ComputeLocalFileDigests(ctx context.Context, files []LocalFileInput) ([]string, error) {
	layers, err := ComputeLocalFileDescriptors(ctx, files)
	if err != nil {
		return nil, err
	}
	digests := make([]string, 0, len(layers))
	for _, l := range layers {
		digests = append(digests, l.Digest.String())
	}
	return digests, nil
}

func stageLocalFiles(ctx context.Context, fs *file.Store, cwd string, files []LocalFileInput) ([]ocispec.Descriptor, []string, error) {
	layers := make([]ocispec.Descriptor, 0, len(files))
	layerDigests := make([]string, 0, len(files))

	for _, f := range files {
		name := f.Name
		if name == "" {
			name = filepath.Base(f.Path)
		}
		mediaType := resolveLocalFileMediaType(cwd, f.Path, f.MediaType)

		desc, addErr := fs.Add(ctx, name, mediaType, f.Path)
		if addErr != nil {
			return nil, nil, fmt.Errorf("failed to stage file %q: %w", f.Path, addErr)
		}
		layers = append(layers, desc)
		layerDigests = append(layerDigests, desc.Digest.String())
	}

	return layers, layerDigests, nil
}

func resolveLocalFileMediaType(cwd, path, explicit string) string {
	if explicit != "" {
		return explicit
	}
	fullPath := path
	if !filepath.IsAbs(fullPath) {
		fullPath = filepath.Join(cwd, fullPath)
	}
	if fi, err := os.Stat(fullPath); err == nil && fi.IsDir() {
		// oras-go/v3 file.Store always tar+gzip compresses directories.
		return ocispec.MediaTypeImageLayerGzip
	}
	return DetectMediaType(path)
}

// ManifestMatchesPackSpec reports whether an inspected remote manifest matches
// the desired local layers (digest, media type, and title), artifact_type,
// subject digest, and user-configured annotations (ignoring any auto-generated
// org.opencontainers.image.created unless explicitly included in wantAnnotations).
func ManifestMatchesPackSpec(
	inspected *ManifestInspection,
	wantLayers []ocispec.Descriptor,
	wantArtifactType string,
	wantSubjectDigest string,
	wantAnnotations map[string]string,
) bool {
	if inspected == nil {
		return false
	}
	if wantArtifactType == "" {
		wantArtifactType = DefaultArtifactType
	}
	if inspected.ArtifactType != wantArtifactType {
		return false
	}
	if inspected.SubjectDigest != wantSubjectDigest {
		return false
	}
	if len(inspected.Layers) != len(wantLayers) {
		return false
	}
	for i, want := range wantLayers {
		got := inspected.Layers[i]
		if got.Digest != want.Digest || got.MediaType != want.MediaType {
			return false
		}
		if got.Annotations[ocispec.AnnotationTitle] != want.Annotations[ocispec.AnnotationTitle] {
			return false
		}
	}
	for k, wantVal := range wantAnnotations {
		gotVal, ok := inspected.Annotations[k]
		if !ok || gotVal != wantVal {
			return false
		}
	}
	for k := range inspected.Annotations {
		if k == ocispec.AnnotationCreated {
			continue
		}
		if _, ok := wantAnnotations[k]; !ok {
			return false
		}
	}
	return true
}

// CollectReferrerDigests collects the sorted, deduplicated digests of all
// referrers reachable from rootDesc in target (recursive OCI 1.1 predecessors
// when copyReferrers is true, plus any matching legacy Cosign suffix tags).
func CollectReferrerDigests(
	ctx context.Context,
	target oras.ReadOnlyGraphTarget,
	rootDesc ocispec.Descriptor,
	copyReferrers bool,
	copyTagSuffixes []string,
) ([]string, error) {
	referrerSet := make(map[string]struct{})

	if copyReferrers {
		visited := map[string]struct{}{
			rootDesc.Digest.String(): {},
		}
		queue := []ocispec.Descriptor{rootDesc}
		for len(queue) > 0 {
			curr := queue[0]
			queue = queue[1:]

			preds, err := target.Predecessors(ctx, curr)
			if err != nil {
				return nil, fmt.Errorf("failed to query referrers for %s: %w", curr.Digest, err)
			}
			for _, p := range preds {
				if p.Digest == "" {
					continue
				}
				dStr := p.Digest.String()
				if _, seen := visited[dStr]; seen {
					continue
				}
				visited[dStr] = struct{}{}
				exists, existsErr := target.Exists(ctx, p)
				if existsErr != nil {
					return nil, fmt.Errorf("failed to verify referrer %s existence: %w", dStr, existsErr)
				}
				if !exists {
					continue
				}
				referrerSet[dStr] = struct{}{}
				queue = append(queue, p)
			}
		}
	}

	for _, suffix := range copyTagSuffixes {
		if suffix == "" {
			continue
		}
		legacyTag := LegacySuffixTag(rootDesc.Digest, suffix)
		legacyDesc, err := target.Resolve(ctx, legacyTag)
		if err != nil {
			if errors.Is(err, errdef.ErrNotFound) {
				continue
			}
			return nil, fmt.Errorf("failed to check legacy suffix tag %q: %w", legacyTag, err)
		}
		if legacyDesc.Digest != "" {
			referrerSet[legacyDesc.Digest.String()] = struct{}{}
		}
	}

	return sortedKeys(referrerSet), nil
}

// InspectManifest fetches and parses manifest metadata (artifact type, subject
// digest, layer digests, and annotations) from target.
func InspectManifest(ctx context.Context, target oras.ReadOnlyTarget, desc ocispec.Descriptor) (*ManifestInspection, error) {
	data, err := content.FetchAll(ctx, target, desc)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch manifest %s: %w", desc.Digest, err)
	}

	result := &ManifestInspection{
		LayerDigests: []string{},
		Layers:       []ocispec.Descriptor{},
		Annotations:  map[string]string{},
	}

	switch desc.MediaType {
	case ocispec.MediaTypeImageIndex, "application/vnd.docker.distribution.manifest.list.v2+json":
		var idx ocispec.Index
		if err := json.Unmarshal(data, &idx); err != nil {
			return nil, fmt.Errorf("failed to unmarshal OCI index %s: %w", desc.Digest, err)
		}
		result.ArtifactType = idx.ArtifactType
		if idx.Subject != nil {
			result.SubjectDigest = idx.Subject.Digest.String()
		}
		if idx.Annotations != nil {
			result.Annotations = idx.Annotations
		}
	default:
		var manifest ocispec.Manifest
		if err := json.Unmarshal(data, &manifest); err != nil {
			return nil, fmt.Errorf("failed to unmarshal OCI manifest %s: %w", desc.Digest, err)
		}
		result.ArtifactType = manifest.ArtifactType
		if result.ArtifactType == "" {
			result.ArtifactType = manifest.Config.MediaType
		}
		if manifest.Subject != nil {
			result.SubjectDigest = manifest.Subject.Digest.String()
		}
		for _, layer := range manifest.Layers {
			result.LayerDigests = append(result.LayerDigests, layer.Digest.String())
		}
		result.Layers = append(result.Layers, manifest.Layers...)
		if manifest.Annotations != nil {
			result.Annotations = manifest.Annotations
		}
	}

	return result, nil
}

// DeleteArtifact deletes the destination tag or manifest from target.
// If ref contains a tag, it attempts tag deletion (Untag) first and falls back
// to deleting the manifest by digest if the registry does not support tag deletion.
func DeleteArtifact(ctx context.Context, target oras.Target, ref properties.Reference, desc ocispec.Descriptor) error {
	if target == nil {
		return fmt.Errorf("target cannot be nil")
	}

	type untagger interface {
		Untag(ctx context.Context, reference string) error
	}

	if ref.Tag != "" && ref.Digest == "" {
		if u, ok := target.(untagger); ok {
			err := u.Untag(ctx, ref.Tag)
			if err == nil || errors.Is(err, errdef.ErrNotFound) {
				return nil
			}
			// Only fall back to digest-based deletion when the registry does not
			// support DELETE by tag (e.g. Docker registry:2 returning 400/405).
			// Auth, network, or server errors must not silently fall through to
			// deleting the underlying manifest across all tags.
			if !isUntagUnsupportedError(err) {
				return fmt.Errorf("failed to untag %q: %w", ref.Tag, err)
			}
		}
	}

	deleter, ok := target.(content.Deleter)
	if !ok {
		return fmt.Errorf("target does not support deletion")
	}

	if desc.Digest == "" || desc.MediaType == "" || desc.Size <= 0 {
		resolveRef := ref.GetReference()
		if resolveRef == "" && desc.Digest != "" {
			resolveRef = desc.Digest.String()
		}
		if resolveRef != "" {
			resolved, err := target.Resolve(ctx, resolveRef)
			if err != nil {
				if errors.Is(err, errdef.ErrNotFound) {
					return nil
				}
				return fmt.Errorf("failed to resolve %q for deletion: %w", resolveRef, err)
			}
			desc = resolved
		}
	}

	if err := deleter.Delete(ctx, desc); err != nil {
		if errors.Is(err, errdef.ErrNotFound) {
			return nil
		}
		return fmt.Errorf("failed to delete manifest %s: %w", desc.Digest, err)
	}
	return nil
}

// LegacySuffixTag builds a Cosign-style legacy attachment tag name:
// <algorithm>-<encodedDigest><suffix> (e.g. sha256-<hex>.sig).
func LegacySuffixTag(d digest.Digest, suffix string) string {
	return fmt.Sprintf("%s-%s%s", d.Algorithm().String(), d.Encoded(), suffix)
}

// DetectMediaType infers an OCI layer media type from a filename extension,
// falling back to application/vnd.oci.image.layer.v1.tar.
func DetectMediaType(path string) string {
	lower := strings.ToLower(filepath.Base(path))
	switch {
	case strings.HasSuffix(lower, ".tar.gz"), strings.HasSuffix(lower, ".tgz"):
		return ocispec.MediaTypeImageLayerGzip
	case strings.HasSuffix(lower, ".tar.zst"):
		return ocispec.MediaTypeImageLayerZstd
	case strings.HasSuffix(lower, ".tar"):
		return ocispec.MediaTypeImageLayer
	case strings.HasSuffix(lower, ".wasm"):
		return "application/wasm"
	case strings.HasSuffix(lower, ".spdx.json"):
		return "application/spdx+json"
	case strings.HasSuffix(lower, ".cdx.json"):
		return "application/vnd.cyclonedx+json"
	case strings.HasSuffix(lower, ".json"):
		return "application/json"
	case strings.HasSuffix(lower, ".yaml"), strings.HasSuffix(lower, ".yml"):
		return "application/yaml"
	case strings.HasSuffix(lower, ".txt"):
		return "text/plain"
	case strings.HasSuffix(lower, ".gz"):
		return "application/gzip"
	case strings.HasSuffix(lower, ".zip"):
		return "application/zip"
	default:
		return DefaultLayerMediaType
	}
}

// buildArtifactID constructs a deterministic Terraform resource ID combining
// destination reference and resolved digest.
func buildArtifactID(destination, digestStr string) string {
	if digestStr == "" {
		return destination
	}
	if strings.HasSuffix(destination, "@"+digestStr) {
		return destination
	}
	return fmt.Sprintf("%s@%s", destination, digestStr)
}

// tagAlreadyMatches reports whether ref already resolves in dst to the exact
// expected digest. When true, callers can avoid issuing a redundant tag write
// (PUT /manifests/<tag>), which registries with tag immutability reject even
// when the digest is unchanged.
func tagAlreadyMatches(ctx context.Context, dst oras.Target, ref string, expected digest.Digest) (bool, error) {
	if ref == "" || expected == "" {
		return false, nil
	}
	existing, err := dst.Resolve(ctx, ref)
	if err != nil {
		if errors.Is(err, errdef.ErrNotFound) {
			return false, nil
		}
		return false, err
	}
	return existing.Digest == expected, nil
}

func isUntagUnsupportedError(err error) bool {
	if errors.Is(err, errdef.ErrUnsupported) {
		return true
	}
	var errResp *errcode.ErrorResponse
	if errors.As(err, &errResp) {
		switch errResp.StatusCode {
		case http.StatusBadRequest, http.StatusMethodNotAllowed, http.StatusNotImplemented:
			return true
		}
		for _, e := range errResp.Errors {
			if e.Code == errcode.ErrorCodeUnsupported || e.Code == errcode.ErrorCodeDigestInvalid {
				return true
			}
		}
	}
	return false
}

func containsAllStrings(superset, subset []string) bool {
	if len(subset) == 0 {
		return true
	}
	set := make(map[string]struct{}, len(superset))
	for _, s := range superset {
		set[s] = struct{}{}
	}
	for _, s := range subset {
		if _, ok := set[s]; !ok {
			return false
		}
	}
	return true
}

func sortedKeys(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
