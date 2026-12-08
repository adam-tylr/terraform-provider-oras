// Copyright (c) Adam Tyler
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"

	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/oras-project/oras-go/v3"
	"github.com/oras-project/oras-go/v3/content"
	"github.com/oras-project/oras-go/v3/content/memory"
	"github.com/oras-project/oras-go/v3/errdef"
	"github.com/oras-project/oras-go/v3/registry/remote/errcode"
	"github.com/oras-project/oras-go/v3/registry/remote/properties"
)

// deletableMemoryStore wraps oras-go/v3's memory.Store to add in-memory
// Delete and Untag capabilities for testing drift detection and delete_on_destroy
// without any external registry or network calls.
type deletableMemoryStore struct {
	*memory.Store

	mu            sync.RWMutex
	immutableTags bool
	deleted       map[string]bool
	untagged      map[string]bool
	tags          map[string]ocispec.Descriptor
	descriptors   map[string]ocispec.Descriptor
}

var (
	_ oras.GraphTarget = (*deletableMemoryStore)(nil)
	_ content.Deleter  = (*deletableMemoryStore)(nil)
)

func newDeletableMemoryStore() *deletableMemoryStore {
	return &deletableMemoryStore{
		Store:       memory.New(),
		deleted:     make(map[string]bool),
		untagged:    make(map[string]bool),
		tags:        make(map[string]ocispec.Descriptor),
		descriptors: make(map[string]ocispec.Descriptor),
	}
}

func (s *deletableMemoryStore) Push(ctx context.Context, expected ocispec.Descriptor, r io.Reader) error {
	s.mu.Lock()
	delete(s.deleted, expected.Digest.String())
	s.descriptors[expected.Digest.String()] = expected
	s.mu.Unlock()

	err := s.Store.Push(ctx, expected, r)
	if errors.Is(err, errdef.ErrAlreadyExists) {
		return nil
	}
	return err
}

func (s *deletableMemoryStore) Exists(ctx context.Context, target ocispec.Descriptor) (bool, error) {
	s.mu.RLock()
	if s.deleted[target.Digest.String()] {
		s.mu.RUnlock()
		return false, nil
	}
	s.mu.RUnlock()
	return s.Store.Exists(ctx, target)
}

func (s *deletableMemoryStore) Fetch(ctx context.Context, target ocispec.Descriptor) (io.ReadCloser, error) {
	s.mu.RLock()
	if s.deleted[target.Digest.String()] {
		s.mu.RUnlock()
		return nil, errdef.ErrNotFound
	}
	s.mu.RUnlock()
	return s.Store.Fetch(ctx, target)
}

func (s *deletableMemoryStore) Tag(ctx context.Context, desc ocispec.Descriptor, reference string) error {
	s.mu.Lock()
	if s.immutableTags {
		if existing, exists := s.tags[reference]; exists && !s.deleted[existing.Digest.String()] {
			s.mu.Unlock()
			return fmt.Errorf("tag %q is immutable and cannot be overwritten", reference)
		}
	}
	delete(s.untagged, reference)
	s.tags[reference] = desc
	s.descriptors[desc.Digest.String()] = desc
	s.mu.Unlock()
	return s.Store.Tag(ctx, desc, reference)
}

func (s *deletableMemoryStore) Resolve(ctx context.Context, reference string) (ocispec.Descriptor, error) {
	s.mu.RLock()
	if s.untagged[reference] {
		s.mu.RUnlock()
		return ocispec.Descriptor{}, errdef.ErrNotFound
	}
	if d, ok := s.tags[reference]; ok {
		if s.deleted[d.Digest.String()] {
			s.mu.RUnlock()
			return ocispec.Descriptor{}, errdef.ErrNotFound
		}
		s.mu.RUnlock()
		return d, nil
	}
	// Also support resolving directly by digest string (matching remote.Repository).
	if d, ok := s.descriptors[reference]; ok {
		if s.deleted[d.Digest.String()] {
			s.mu.RUnlock()
			return ocispec.Descriptor{}, errdef.ErrNotFound
		}
		s.mu.RUnlock()
		return d, nil
	}
	s.mu.RUnlock()
	return s.Store.Resolve(ctx, reference)
}

func (s *deletableMemoryStore) Predecessors(ctx context.Context, node ocispec.Descriptor) ([]ocispec.Descriptor, error) {
	preds, err := s.Store.Predecessors(ctx, node)
	if err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	live := make([]ocispec.Descriptor, 0, len(preds))
	for _, p := range preds {
		if !s.deleted[p.Digest.String()] {
			live = append(live, p)
		}
	}
	return live, nil
}

func (s *deletableMemoryStore) Delete(_ context.Context, target ocispec.Descriptor) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.deleted[target.Digest.String()] = true
	return nil
}

func (s *deletableMemoryStore) Untag(_ context.Context, reference string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.tags[reference]; !ok {
		return errdef.ErrNotFound
	}
	s.untagged[reference] = true
	delete(s.tags, reference)
	return nil
}

// memoryTargetResolver maps registry/repository strings to in-memory stores.
type memoryTargetResolver struct {
	mu     sync.Mutex
	stores map[string]*deletableMemoryStore
}

func newMemoryTargetResolver() *memoryTargetResolver {
	return &memoryTargetResolver{
		stores: make(map[string]*deletableMemoryStore),
	}
}

func (m *memoryTargetResolver) Repository(_ context.Context, ref properties.Reference) (oras.GraphTarget, error) {
	return m.StoreFor(ref.Registry + "/" + ref.Repository), nil
}

func (m *memoryTargetResolver) StoreFor(repoKey string) *deletableMemoryStore {
	m.mu.Lock()
	defer m.mu.Unlock()
	if s, ok := m.stores[repoKey]; ok {
		return s
	}
	s := newDeletableMemoryStore()
	m.stores[repoKey] = s
	return s
}

func TestPackAndPushFilesWithSubjectInMemory(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()

	appFile := filepath.Join(tmpDir, "app.wasm")
	if err := os.WriteFile(appFile, []byte("wasm-binary-v1"), 0600); err != nil {
		t.Fatalf("write app file: %v", err)
	}
	sbomFile := filepath.Join(tmpDir, "app.spdx.json")
	if err := os.WriteFile(sbomFile, []byte(`{"spdxVersion":"SPDX-2.3"}`), 0600); err != nil {
		t.Fatalf("write sbom file: %v", err)
	}

	store := newDeletableMemoryStore()

	// Step 1: Pack & push root artifact via files mode.
	appRes, err := PackAndPushFiles(ctx, store, "v1", PackFilesOptions{
		Files: []LocalFileInput{
			{Path: appFile, Name: "module.wasm"},
		},
		ArtifactType: "application/vnd.example.wasm.v1",
		Annotations: map[string]string{
			"org.opencontainers.image.version": "1.0.0",
			"org.opencontainers.image.created": "2026-01-01T00:00:00Z",
		},
	})
	if err != nil {
		t.Fatalf("PackAndPushFiles(app) failed: %v", err)
	}
	if appRes.Descriptor.Digest == "" {
		t.Fatalf("expected non-empty digest for app artifact")
	}
	if len(appRes.LayerDigests) != 1 {
		t.Fatalf("expected 1 layer digest, got %d", len(appRes.LayerDigests))
	}

	inspectedApp, err := InspectManifest(ctx, store, appRes.Descriptor)
	if err != nil {
		t.Fatalf("InspectManifest(app) failed: %v", err)
	}
	if inspectedApp.ArtifactType != "application/vnd.example.wasm.v1" {
		t.Fatalf("expected artifact_type application/vnd.example.wasm.v1, got %q", inspectedApp.ArtifactType)
	}
	if inspectedApp.Annotations["org.opencontainers.image.version"] != "1.0.0" {
		t.Fatalf("expected version annotation 1.0.0, got %v", inspectedApp.Annotations)
	}

	// Step 2: Pack & push SBOM attached to root artifact via OCI 1.1 subject.
	sbomRes, err := PackAndPushFiles(ctx, store, "", PackFilesOptions{
		Files: []LocalFileInput{
			{Path: sbomFile},
		},
		ArtifactType: "application/spdx+json",
		SubjectRef:   "v1",
	})
	if err != nil {
		t.Fatalf("PackAndPushFiles(sbom) failed: %v", err)
	}

	inspectedSBOM, err := InspectManifest(ctx, store, sbomRes.Descriptor)
	if err != nil {
		t.Fatalf("InspectManifest(sbom) failed: %v", err)
	}
	if inspectedSBOM.SubjectDigest != appRes.Descriptor.Digest.String() {
		t.Fatalf("expected subject digest %s, got %s", appRes.Descriptor.Digest, inspectedSBOM.SubjectDigest)
	}

	// Verify SBOM is discoverable via Predecessors (OCI 1.1 Referrers graph).
	preds, err := store.Predecessors(ctx, appRes.Descriptor)
	if err != nil {
		t.Fatalf("Predecessors failed: %v", err)
	}
	if len(preds) != 1 || preds[0].Digest != sbomRes.Descriptor.Digest {
		t.Fatalf("expected 1 referrer %s, got %+v", sbomRes.Descriptor.Digest, preds)
	}

	// Verify modifying local file changes ComputeLocalFileDigests.
	origDigests, err := ComputeLocalFileDigests(ctx, []LocalFileInput{{Path: appFile, Name: "module.wasm"}})
	if err != nil {
		t.Fatalf("ComputeLocalFileDigests failed: %v", err)
	}
	if !slices.Equal(origDigests, appRes.LayerDigests) {
		t.Fatalf("expected computed digests %v to match %v", origDigests, appRes.LayerDigests)
	}

	if err := os.WriteFile(appFile, []byte("wasm-binary-v2-modified"), 0600); err != nil {
		t.Fatalf("modify app file: %v", err)
	}
	newDigests, err := ComputeLocalFileDigests(ctx, []LocalFileInput{{Path: appFile, Name: "module.wasm"}})
	if err != nil {
		t.Fatalf("ComputeLocalFileDigests(modified) failed: %v", err)
	}
	if slices.Equal(newDigests, origDigests) {
		t.Fatalf("expected layer digest to change after modifying local file")
	}
}

func TestCopyArtifactReferrerGraphAndLegacySuffixesInMemory(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()

	appFile := filepath.Join(tmpDir, "bundle.tar.gz")
	sbomFile := filepath.Join(tmpDir, "sbom.spdx.json")
	sigFile := filepath.Join(tmpDir, "sbom.sig")
	cosignSigFile := filepath.Join(tmpDir, "legacy.sig")

	for path, contentBytes := range map[string][]byte{
		appFile:       []byte("tar-gz-payload"),
		sbomFile:      []byte(`{"spdxVersion":"SPDX-2.3","name":"bundle"}`),
		sigFile:       []byte("nested-referrer-signature-on-sbom"),
		cosignSigFile: []byte("cosign-legacy-signature"),
	} {
		if err := os.WriteFile(path, contentBytes, 0600); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}

	srcStore := newDeletableMemoryStore()

	// 1. Push root artifact to source store.
	rootRes, err := PackAndPushFiles(ctx, srcStore, "v1.0.0", PackFilesOptions{
		Files:        []LocalFileInput{{Path: appFile}},
		ArtifactType: "application/vnd.example.bundle.v1",
	})
	if err != nil {
		t.Fatalf("push root: %v", err)
	}

	// 2. Attach an OCI 1.1 SBOM referrer to root.
	sbomRes, err := PackAndPushFiles(ctx, srcStore, "sbom-tag", PackFilesOptions{
		Files:        []LocalFileInput{{Path: sbomFile}},
		ArtifactType: "application/spdx+json",
		SubjectRef:   "v1.0.0",
	})
	if err != nil {
		t.Fatalf("push sbom referrer: %v", err)
	}

	// 3. Attach a nested OCI 1.1 signature referrer pointing to the SBOM (depth 2!).
	sigRes, err := PackAndPushFiles(ctx, srcStore, "", PackFilesOptions{
		Files:        []LocalFileInput{{Path: sigFile, MediaType: "application/vnd.example.sig"}},
		ArtifactType: "application/vnd.example.signature.v1",
		SubjectRef:   sbomRes.Descriptor.Digest.String(),
	})
	if err != nil {
		t.Fatalf("push nested signature referrer: %v", err)
	}

	// 4. Push a legacy Cosign-style `.sig` tag alongside root.
	legacySigTag := LegacySuffixTag(rootRes.Descriptor.Digest, ".sig")
	legacySigRes, err := PackAndPushFiles(ctx, srcStore, legacySigTag, PackFilesOptions{
		Files:        []LocalFileInput{{Path: cosignSigFile, MediaType: "application/vnd.dev.cosign.simplesigning.v1+json"}},
		ArtifactType: "application/vnd.dev.cosign.artifact.sig.v1+json",
	})
	if err != nil {
		t.Fatalf("push legacy cosign sig: %v", err)
	}

	// Test A: Copy with copy_referrers = true and default copy_tag_suffixes.
	dstFull := newDeletableMemoryStore()
	copyRes, err := CopyArtifact(ctx, srcStore, "v1.0.0", dstFull, "prod-v1", CopyArtifactOptions{
		CopyReferrers:   true,
		CopyTagSuffixes: DefaultCopyTagSuffixes,
	})
	if err != nil {
		t.Fatalf("CopyArtifact(full) failed: %v", err)
	}

	if copyRes.Descriptor.Digest != rootRes.Descriptor.Digest {
		t.Fatalf("root digest mismatch: got %s, want %s", copyRes.Descriptor.Digest, rootRes.Descriptor.Digest)
	}

	wantReferrers := []string{
		sbomRes.Descriptor.Digest.String(),
		sigRes.Descriptor.Digest.String(),
		legacySigRes.Descriptor.Digest.String(),
	}
	slices.Sort(wantReferrers)
	if !slices.Equal(copyRes.ReferrerDigests, wantReferrers) {
		t.Fatalf("referrer_digests mismatch:\n got: %v\nwant: %v", copyRes.ReferrerDigests, wantReferrers)
	}

	// Verify all descriptors exist in dstFull and referrer graph is preserved!
	for _, desc := range []ocispec.Descriptor{rootRes.Descriptor, sbomRes.Descriptor, sigRes.Descriptor, legacySigRes.Descriptor} {
		ok, err := dstFull.Exists(ctx, desc)
		if err != nil || !ok {
			t.Fatalf("expected descriptor %s to exist in destination (ok=%v, err=%v)", desc.Digest, ok, err)
		}
	}
	if _, err := dstFull.Resolve(ctx, legacySigTag); err != nil {
		t.Fatalf("expected legacy tag %s in destination: %v", legacySigTag, err)
	}

	// Verify CollectReferrerDigests matches and detects missing referrer after deletion.
	liveRefs, err := CollectReferrerDigests(ctx, dstFull, rootRes.Descriptor, true, DefaultCopyTagSuffixes)
	if err != nil {
		t.Fatalf("CollectReferrerDigests failed: %v", err)
	}
	if !slices.Equal(liveRefs, wantReferrers) {
		t.Fatalf("CollectReferrerDigests mismatch: got %v, want %v", liveRefs, wantReferrers)
	}

	// Delete the nested signature referrer and confirm drift detection drops it.
	if err := dstFull.Delete(ctx, sigRes.Descriptor); err != nil {
		t.Fatalf("Delete nested referrer failed: %v", err)
	}
	afterDeleteRefs, err := CollectReferrerDigests(ctx, dstFull, rootRes.Descriptor, true, DefaultCopyTagSuffixes)
	if err != nil {
		t.Fatalf("CollectReferrerDigests after delete failed: %v", err)
	}
	if slices.Contains(afterDeleteRefs, sigRes.Descriptor.Digest.String()) {
		t.Fatalf("expected deleted referrer %s to be absent from live referrers %v", sigRes.Descriptor.Digest, afterDeleteRefs)
	}

	// Test B: Copy with copy_referrers = false and empty copy_tag_suffixes copies ONLY root.
	dstRootOnly := newDeletableMemoryStore()
	rootOnlyRes, err := CopyArtifact(ctx, srcStore, "v1.0.0", dstRootOnly, "prod-root-only", CopyArtifactOptions{
		CopyReferrers:   false,
		CopyTagSuffixes: nil,
	})
	if err != nil {
		t.Fatalf("CopyArtifact(root-only) failed: %v", err)
	}
	if len(rootOnlyRes.ReferrerDigests) != 0 {
		t.Fatalf("expected 0 referrers for root-only copy, got %v", rootOnlyRes.ReferrerDigests)
	}
	sbomExists, _ := dstRootOnly.Exists(ctx, sbomRes.Descriptor)
	if sbomExists {
		t.Fatalf("expected SBOM referrer NOT to be copied when copy_referrers=false")
	}
}

func TestDeleteArtifactUntagAndDigestFallback(t *testing.T) {
	ctx := context.Background()
	store := newDeletableMemoryStore()

	// Push a small manifest directly.
	payload := []byte("hello-delete")
	blobDesc := content.NewDescriptorFromBytes("application/octet-stream", payload)
	if err := store.Push(ctx, blobDesc, bytes.NewReader(payload)); err != nil {
		t.Fatalf("push blob: %v", err)
	}
	manifestDesc, err := oras.PackManifest(ctx, store, oras.PackManifestVersion1_1, DefaultArtifactType, oras.PackManifestOptions{
		Layers: []ocispec.Descriptor{blobDesc},
	})
	if err != nil {
		t.Fatalf("pack manifest: %v", err)
	}
	if err := store.Tag(ctx, manifestDesc, "v1"); err != nil {
		t.Fatalf("tag v1: %v", err)
	}

	// Delete tagged artifact via Untag.
	tagRef, _ := properties.NewReference("example.com/repo:v1")
	if err := DeleteArtifact(ctx, store, tagRef, manifestDesc); err != nil {
		t.Fatalf("DeleteArtifact(tag) failed: %v", err)
	}
	if _, err := store.Resolve(ctx, "v1"); !errors.Is(err, errdef.ErrNotFound) {
		t.Fatalf("expected tag v1 to be removed, got err=%v", err)
	}

	// Delete digest-addressed artifact via Delete.
	digestRef, _ := properties.NewReference(fmt.Sprintf("example.com/repo@%s", manifestDesc.Digest))
	if err := DeleteArtifact(ctx, store, digestRef, manifestDesc); err != nil {
		t.Fatalf("DeleteArtifact(digest) failed: %v", err)
	}
	if ok, _ := store.Exists(ctx, manifestDesc); ok {
		t.Fatalf("expected manifest %s to be deleted", manifestDesc.Digest)
	}
}

func TestImmutableTagDestinationBehavior(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()

	appFile := filepath.Join(tmpDir, "app.wasm")
	sbomFile := filepath.Join(tmpDir, "app.spdx.json")
	sigFile := filepath.Join(tmpDir, "legacy.sig")
	otherFile := filepath.Join(tmpDir, "other.wasm")

	for p, b := range map[string][]byte{
		appFile:   []byte("wasm-v1"),
		sbomFile:  []byte(`{"spdxVersion":"SPDX-2.3"}`),
		sigFile:   []byte("cosign-v1"),
		otherFile: []byte("wasm-v2-different"),
	} {
		if err := os.WriteFile(p, b, 0600); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
	}

	src := newDeletableMemoryStore()
	fixedAnnotations := map[string]string{
		ocispec.AnnotationCreated: "2026-01-01T00:00:00Z",
	}

	rootRes, err := PackAndPushFiles(ctx, src, "v1", PackFilesOptions{
		Files:        []LocalFileInput{{Path: appFile}},
		ArtifactType: "application/vnd.example.wasm.v1",
		Annotations:  fixedAnnotations,
	})
	if err != nil {
		t.Fatalf("seed src root: %v", err)
	}
	sbomRes, err := PackAndPushFiles(ctx, src, "", PackFilesOptions{
		Files:        []LocalFileInput{{Path: sbomFile}},
		ArtifactType: "application/spdx+json",
		SubjectRef:   "v1",
	})
	if err != nil {
		t.Fatalf("seed src sbom: %v", err)
	}
	legacySigTag := LegacySuffixTag(rootRes.Descriptor.Digest, ".sig")
	sigRes, err := PackAndPushFiles(ctx, src, legacySigTag, PackFilesOptions{
		Files:        []LocalFileInput{{Path: sigFile}},
		ArtifactType: "application/vnd.dev.cosign.artifact.sig.v1+json",
	})
	if err != nil {
		t.Fatalf("seed src legacy sig: %v", err)
	}

	// Pre-populate destination with the matching root and legacy .sig tag,
	// WITHOUT the OCI 1.1 SBOM referrer, then enable strict tag immutability.
	dst := newDeletableMemoryStore()
	if _, err := CopyArtifact(ctx, src, "v1", dst, "v1", CopyArtifactOptions{
		CopyReferrers:   false,
		CopyTagSuffixes: []string{".sig"},
	}); err != nil {
		t.Fatalf("pre-seed dst: %v", err)
	}
	dst.immutableTags = true

	// 1. CopyArtifact with copy_referrers=true must succeed without re-tagging
	// the immutable v1 or .sig tags, while still copying the missing SBOM referrer.
	res, err := CopyArtifact(ctx, src, "v1", dst, "v1", CopyArtifactOptions{
		CopyReferrers:   true,
		CopyTagSuffixes: []string{".sig", ".sbom", ".att"},
	})
	if err != nil {
		t.Fatalf("CopyArtifact against immutable matching tag failed: %v", err)
	}
	if res.Descriptor.Digest != rootRes.Descriptor.Digest {
		t.Fatalf("digest mismatch: got %s, want %s", res.Descriptor.Digest, rootRes.Descriptor.Digest)
	}
	wantRefs := []string{sbomRes.Descriptor.Digest.String(), sigRes.Descriptor.Digest.String()}
	slices.Sort(wantRefs)
	if !slices.Equal(res.ReferrerDigests, wantRefs) {
		t.Fatalf("referrer_digests mismatch: got %v, want %v", res.ReferrerDigests, wantRefs)
	}
	if ok, _ := dst.Exists(ctx, sbomRes.Descriptor); !ok {
		t.Fatalf("expected missing SBOM referrer to be copied to immutable destination")
	}

	// 2. CopyArtifact with copy_referrers=false against matching immutable tag also succeeds.
	if _, err := CopyArtifact(ctx, src, "v1", dst, "v1", CopyArtifactOptions{
		CopyReferrers: false,
	}); err != nil {
		t.Fatalf("CopyArtifact(root-only) against immutable matching tag failed: %v", err)
	}

	// 3. Reproducible PackAndPushFiles against matching immutable tag succeeds without re-tagging.
	if _, err := PackAndPushFiles(ctx, dst, "v1", PackFilesOptions{
		Files:        []LocalFileInput{{Path: appFile}},
		ArtifactType: "application/vnd.example.wasm.v1",
		Annotations:  fixedAnnotations,
	}); err != nil {
		t.Fatalf("PackAndPushFiles against immutable matching tag failed: %v", err)
	}

	// 4. Attempting to push a DIFFERENT artifact to the existing immutable tag fails.
	if _, err := PackAndPushFiles(ctx, src, "v2", PackFilesOptions{
		Files:        []LocalFileInput{{Path: otherFile}},
		ArtifactType: "application/vnd.example.wasm.v1",
	}); err != nil {
		t.Fatalf("seed src v2: %v", err)
	}
	if _, err := CopyArtifact(ctx, src, "v2", dst, "v1", CopyArtifactOptions{
		CopyReferrers: false,
	}); err == nil {
		t.Fatalf("expected error overwriting immutable tag v1 with different digest, got nil")
	}
}

func TestDetectMediaType(t *testing.T) {
	cases := []struct {
		path string
		want string
	}{
		{"/tmp/bundle.tar.gz", ocispec.MediaTypeImageLayerGzip},
		{"/tmp/bundle.TGZ", ocispec.MediaTypeImageLayerGzip},
		{"/tmp/bundle.tar.zst", ocispec.MediaTypeImageLayerZstd},
		{"/tmp/bundle.tar", ocispec.MediaTypeImageLayer},
		{"/tmp/app.wasm", "application/wasm"},
		{"/tmp/bom.spdx.json", "application/spdx+json"},
		{"/tmp/bom.cdx.json", "application/vnd.cyclonedx+json"},
		{"/tmp/config.JSON", "application/json"},
		{"/tmp/values.yaml", "application/yaml"},
		{"/tmp/values.yml", "application/yaml"},
		{"/tmp/readme.txt", "text/plain"},
		{"/tmp/archive.gz", "application/gzip"},
		{"/tmp/archive.zip", "application/zip"},
		{"/tmp/binary.bin", DefaultLayerMediaType},
		{"/tmp/noext", DefaultLayerMediaType},
	}

	for _, tc := range cases {
		if got := DetectMediaType(tc.path); got != tc.want {
			t.Errorf("DetectMediaType(%q) = %q, want %q", tc.path, got, tc.want)
		}
	}
}

func TestPackAndPushFilesDirectoryAndOptionBAdoption(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()

	// Create a directory whose name intentionally ends in .json to verify
	// directory media type detection does not mislabel gzipped tar as JSON.
	dirPath := filepath.Join(tmpDir, "configs.json")
	if err := os.MkdirAll(filepath.Join(dirPath, "sub"), 0700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dirPath, "sub", "app.yaml"), []byte("key: value\n"), 0600); err != nil {
		t.Fatalf("write dir file: %v", err)
	}

	store := newDeletableMemoryStore()

	// 1. Push directory without explicit media_type or created timestamp.
	res1, err := PackAndPushFiles(ctx, store, "v1", PackFilesOptions{
		Files:        []LocalFileInput{{Path: dirPath}},
		ArtifactType: "application/vnd.example.dir.v1",
		Annotations: map[string]string{
			"env":   "staging",
			"empty": "",
		},
	})
	if err != nil {
		t.Fatalf("PackAndPushFiles(dir) failed: %v", err)
	}

	inspected, err := InspectManifest(ctx, store, res1.Descriptor)
	if err != nil {
		t.Fatalf("InspectManifest failed: %v", err)
	}
	if len(inspected.Layers) != 1 {
		t.Fatalf("expected 1 layer, got %d", len(inspected.Layers))
	}
	if inspected.Layers[0].MediaType != ocispec.MediaTypeImageLayerGzip {
		t.Fatalf("expected directory layer mediaType %q, got %q", ocispec.MediaTypeImageLayerGzip, inspected.Layers[0].MediaType)
	}
	if inspected.Annotations[ocispec.AnnotationCreated] == "" {
		t.Fatalf("expected real auto-generated org.opencontainers.image.created annotation")
	}

	// Verify directory digest is reproducible across ComputeLocalFileDigests calls.
	d1, err := ComputeLocalFileDigests(ctx, []LocalFileInput{{Path: dirPath}})
	if err != nil {
		t.Fatalf("ComputeLocalFileDigests(1) failed: %v", err)
	}
	d2, err := ComputeLocalFileDigests(ctx, []LocalFileInput{{Path: dirPath}})
	if err != nil {
		t.Fatalf("ComputeLocalFileDigests(2) failed: %v", err)
	}
	if !slices.Equal(d1, d2) || !slices.Equal(d1, res1.LayerDigests) {
		t.Fatalf("expected reproducible directory digests: d1=%v d2=%v pushed=%v", d1, d2, res1.LayerDigests)
	}

	// 2. Enable strict tag immutability and re-push identical content/metadata
	// WITHOUT pinning org.opencontainers.image.created -> Option B must adopt
	// the existing manifest without re-tagging or changing its digest/timestamp.
	store.immutableTags = true
	res2, err := PackAndPushFiles(ctx, store, "v1", PackFilesOptions{
		Files:        []LocalFileInput{{Path: dirPath}},
		ArtifactType: "application/vnd.example.dir.v1",
		Annotations: map[string]string{
			"env":   "staging",
			"empty": "",
		},
	})
	if err != nil {
		t.Fatalf("Option B adoption against immutable tag failed: %v", err)
	}
	if res2.Descriptor.Digest != res1.Descriptor.Digest {
		t.Fatalf("expected Option B adoption to preserve digest %s, got %s", res1.Descriptor.Digest, res2.Descriptor.Digest)
	}

	// 3. Removing a user annotation must NOT adopt the old manifest (fails on immutable tag).
	if _, err := PackAndPushFiles(ctx, store, "v1", PackFilesOptions{
		Files:        []LocalFileInput{{Path: dirPath}},
		ArtifactType: "application/vnd.example.dir.v1",
		Annotations:  map[string]string{"env": "staging"}, // "empty" removed
	}); err == nil {
		t.Fatalf("expected push with removed annotation NOT to adopt immutable tag")
	}

	// 4. Changing layer name (title) must NOT adopt the old manifest.
	if _, err := PackAndPushFiles(ctx, store, "v1", PackFilesOptions{
		Files:        []LocalFileInput{{Path: dirPath, Name: "renamed-dir"}},
		ArtifactType: "application/vnd.example.dir.v1",
		Annotations: map[string]string{
			"env":   "staging",
			"empty": "",
		},
	}); err == nil {
		t.Fatalf("expected push with changed layer title NOT to adopt immutable tag")
	}

	// 5. On a mutable tag, removing an annotation pushes a new manifest without the removed key.
	store.immutableTags = false
	res3, err := PackAndPushFiles(ctx, store, "v1", PackFilesOptions{
		Files:        []LocalFileInput{{Path: dirPath}},
		ArtifactType: "application/vnd.example.dir.v1",
		Annotations:  map[string]string{"env": "staging"},
	})
	if err != nil {
		t.Fatalf("PackAndPushFiles(removed annotation) failed: %v", err)
	}
	inspected3, err := InspectManifest(ctx, store, res3.Descriptor)
	if err != nil {
		t.Fatalf("InspectManifest(res3) failed: %v", err)
	}
	if _, exists := inspected3.Annotations["empty"]; exists {
		t.Fatalf("expected removed annotation 'empty' to be absent from updated manifest")
	}
}

func TestCopyArtifactMultiArchIndexAndDigestDestination(t *testing.T) {
	ctx := context.Background()
	src := newDeletableMemoryStore()
	dst := newDeletableMemoryStore()

	// Build two platform manifests.
	var manifests []ocispec.Descriptor
	for _, plat := range []string{"amd64", "arm64"} {
		payload := []byte("binary-" + plat)
		blobDesc := content.NewDescriptorFromBytes("application/octet-stream", payload)
		if err := src.Push(ctx, blobDesc, bytes.NewReader(payload)); err != nil {
			t.Fatalf("push blob %s: %v", plat, err)
		}
		mDesc, err := oras.PackManifest(ctx, src, oras.PackManifestVersion1_1, "application/vnd.example.bin.v1", oras.PackManifestOptions{
			Layers: []ocispec.Descriptor{blobDesc},
		})
		if err != nil {
			t.Fatalf("pack manifest %s: %v", plat, err)
		}
		mDesc.Platform = &ocispec.Platform{OS: "linux", Architecture: plat}
		manifests = append(manifests, mDesc)
	}

	// Pack an OCI Image Index referencing both manifests.
	idx := ocispec.Index{
		MediaType:    ocispec.MediaTypeImageIndex,
		ArtifactType: "application/vnd.example.multiarch.v1",
		Manifests:    manifests,
		Annotations: map[string]string{
			"org.opencontainers.image.version": "2.0.0",
		},
	}
	idx.SchemaVersion = 2
	idxBytes, err := json.Marshal(idx)
	if err != nil {
		t.Fatalf("marshal index: %v", err)
	}
	idxDesc := content.NewDescriptorFromBytes(ocispec.MediaTypeImageIndex, idxBytes)
	if err := src.Push(ctx, idxDesc, bytes.NewReader(idxBytes)); err != nil {
		t.Fatalf("push index: %v", err)
	}
	if err := src.Tag(ctx, idxDesc, "v2"); err != nil {
		t.Fatalf("tag index: %v", err)
	}

	// Attach an OCI 1.1 referrer to the index.
	refBlob := content.NewDescriptorFromBytes("application/spdx+json", []byte(`{"spdxVersion":"SPDX-2.3"}`))
	if err := src.Push(ctx, refBlob, bytes.NewReader([]byte(`{"spdxVersion":"SPDX-2.3"}`))); err != nil {
		t.Fatalf("push ref blob: %v", err)
	}
	refDesc, err := oras.PackManifest(ctx, src, oras.PackManifestVersion1_1, "application/spdx+json", oras.PackManifestOptions{
		Subject: &idxDesc,
		Layers:  []ocispec.Descriptor{refBlob},
	})
	if err != nil {
		t.Fatalf("pack index referrer: %v", err)
	}

	// Copy to a digest-addressed destination (no tag write).
	copyRes, err := CopyArtifact(ctx, src, "v2", dst, idxDesc.Digest.String(), CopyArtifactOptions{
		CopyReferrers: true,
	})
	if err != nil {
		t.Fatalf("CopyArtifact(index -> digest) failed: %v", err)
	}
	if copyRes.Descriptor.Digest != idxDesc.Digest {
		t.Fatalf("index digest mismatch: got %s, want %s", copyRes.Descriptor.Digest, idxDesc.Digest)
	}
	if !slices.Equal(copyRes.ReferrerDigests, []string{refDesc.Digest.String()}) {
		t.Fatalf("expected referrer [%s], got %v", refDesc.Digest, copyRes.ReferrerDigests)
	}
	for _, d := range append(manifests, idxDesc, refDesc) {
		if ok, err := dst.Exists(ctx, d); err != nil || !ok {
			t.Fatalf("expected descriptor %s in dst (ok=%v, err=%v)", d.Digest, ok, err)
		}
	}

	// InspectManifest parses OCI Image Index fields properly.
	inspectedIdx, err := InspectManifest(ctx, dst, idxDesc)
	if err != nil {
		t.Fatalf("InspectManifest(index) failed: %v", err)
	}
	if inspectedIdx.ArtifactType != "application/vnd.example.multiarch.v1" {
		t.Fatalf("expected index artifact_type, got %q", inspectedIdx.ArtifactType)
	}
	if inspectedIdx.Annotations["org.opencontainers.image.version"] != "2.0.0" {
		t.Fatalf("expected index version annotation 2.0.0, got %v", inspectedIdx.Annotations)
	}

	// Mismatched destination digest fails.
	if _, err := CopyArtifact(ctx, src, "v2", dst, manifests[0].Digest.String(), CopyArtifactOptions{}); err == nil {
		t.Fatalf("expected error on mismatched destination digest")
	}
}

func TestCopyArtifactPreservesExtraDestinationReferrers(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()

	appFile := filepath.Join(tmpDir, "app.wasm")
	sbomFile := filepath.Join(tmpDir, "app.spdx.json")
	prodScanFile := filepath.Join(tmpDir, "prod-scan.json")
	for p, b := range map[string][]byte{
		appFile:      []byte("wasm-bytes"),
		sbomFile:     []byte(`{"spdxVersion":"SPDX-2.3"}`),
		prodScanFile: []byte(`{"scan":"passed"}`),
	} {
		if err := os.WriteFile(p, b, 0600); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
	}

	src := newDeletableMemoryStore()
	dst := newDeletableMemoryStore()

	if _, err := PackAndPushFiles(ctx, src, "v1", PackFilesOptions{
		Files:        []LocalFileInput{{Path: appFile}},
		ArtifactType: "application/vnd.example.wasm.v1",
	}); err != nil {
		t.Fatalf("push src root: %v", err)
	}
	srcSBOM, err := PackAndPushFiles(ctx, src, "", PackFilesOptions{
		Files:        []LocalFileInput{{Path: sbomFile}},
		ArtifactType: "application/spdx+json",
		SubjectRef:   "v1",
	})
	if err != nil {
		t.Fatalf("push src sbom: %v", err)
	}

	// Initial copy.
	if _, err := CopyArtifact(ctx, src, "v1", dst, "v1", CopyArtifactOptions{CopyReferrers: true}); err != nil {
		t.Fatalf("initial copy: %v", err)
	}

	// Attach an extra prod-only referrer directly to dst.
	extraRef, err := PackAndPushFiles(ctx, dst, "", PackFilesOptions{
		Files:        []LocalFileInput{{Path: prodScanFile}},
		ArtifactType: "application/vnd.example.scan.v1+json",
		SubjectRef:   "v1",
	})
	if err != nil {
		t.Fatalf("push prod extra referrer: %v", err)
	}

	// Subsequent CopyArtifact must keep both referrers in ReferrerDigests.
	res, err := CopyArtifact(ctx, src, "v1", dst, "v1", CopyArtifactOptions{CopyReferrers: true})
	if err != nil {
		t.Fatalf("re-copy: %v", err)
	}
	want := []string{srcSBOM.Descriptor.Digest.String(), extraRef.Descriptor.Digest.String()}
	slices.Sort(want)
	if !slices.Equal(res.ReferrerDigests, want) {
		t.Fatalf("expected merged referrers %v, got %v", want, res.ReferrerDigests)
	}
}

type customUntagStore struct {
	*deletableMemoryStore
	untagErr error
}

func (c *customUntagStore) Untag(_ context.Context, _ string) error {
	return c.untagErr
}

func TestDeleteArtifactErrorsAndFallbacks(t *testing.T) {
	ctx := context.Background()

	seed := func(t *testing.T) (*deletableMemoryStore, ocispec.Descriptor) {
		t.Helper()
		s := newDeletableMemoryStore()
		payload := []byte("delete-test-payload")
		blob := content.NewDescriptorFromBytes("application/octet-stream", payload)
		if err := s.Push(ctx, blob, bytes.NewReader(payload)); err != nil {
			t.Fatalf("push blob: %v", err)
		}
		mDesc, err := oras.PackManifest(ctx, s, oras.PackManifestVersion1_1, DefaultArtifactType, oras.PackManifestOptions{
			Layers: []ocispec.Descriptor{blob},
		})
		if err != nil {
			t.Fatalf("pack manifest: %v", err)
		}
		if err := s.Tag(ctx, mDesc, "v1"); err != nil {
			t.Fatalf("tag v1: %v", err)
		}
		return s, mDesc
	}

	// 1. Untag returning 405 Method Not Allowed falls back to digest deletion.
	s1, desc1 := seed(t)
	store405 := &customUntagStore{
		deletableMemoryStore: s1,
		untagErr:             &errcode.ErrorResponse{StatusCode: http.StatusMethodNotAllowed},
	}
	tagRef, _ := properties.NewReference("example.com/repo:v1")
	if err := DeleteArtifact(ctx, store405, tagRef, desc1); err != nil {
		t.Fatalf("expected 405 fallback to digest delete to succeed, got: %v", err)
	}
	if ok, _ := s1.Exists(ctx, desc1); ok {
		t.Fatalf("expected manifest %s to be deleted via fallback", desc1.Digest)
	}

	// 2. Untag returning errdef.ErrUnsupported falls back to digest deletion.
	s2, desc2 := seed(t)
	storeUnsupported := &customUntagStore{
		deletableMemoryStore: s2,
		untagErr:             errdef.ErrUnsupported,
	}
	if err := DeleteArtifact(ctx, storeUnsupported, tagRef, desc2); err != nil {
		t.Fatalf("expected ErrUnsupported fallback to digest delete to succeed, got: %v", err)
	}
	if ok, _ := s2.Exists(ctx, desc2); ok {
		t.Fatalf("expected manifest %s to be deleted via fallback", desc2.Digest)
	}

	// 3. Untag returning 403 Forbidden must NOT fall back to digest deletion.
	s3, desc3 := seed(t)
	store403 := &customUntagStore{
		deletableMemoryStore: s3,
		untagErr:             &errcode.ErrorResponse{StatusCode: http.StatusForbidden},
	}
	if err := DeleteArtifact(ctx, store403, tagRef, desc3); err == nil {
		t.Fatalf("expected 403 untag error to be returned without falling back to digest delete")
	}
	if ok, _ := s3.Exists(ctx, desc3); !ok {
		t.Fatalf("manifest %s should NOT have been deleted after 403 Untag failure", desc3.Digest)
	}

	// 4. Form B reference (tag + digest) deletes by digest instead of calling Untag.
	s4, desc4 := seed(t)
	formBRef, _ := properties.NewReference(fmt.Sprintf("example.com/repo:nonexistent-tag@%s", desc4.Digest))
	if err := DeleteArtifact(ctx, s4, formBRef, desc4); err != nil {
		t.Fatalf("DeleteArtifact(Form B) failed: %v", err)
	}
	if ok, _ := s4.Exists(ctx, desc4); ok {
		t.Fatalf("expected manifest %s to be deleted for Form B ref", desc4.Digest)
	}

	// 5. Deleting an already-deleted artifact is idempotent.
	if err := DeleteArtifact(ctx, s4, tagRef, desc4); err != nil {
		t.Fatalf("expected deleting already-deleted artifact to be idempotent, got: %v", err)
	}
}
