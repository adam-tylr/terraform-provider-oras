// Copyright (c) Adam Tyler
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/oras-project/oras-go/v3/errdef"
)

func testInMemoryProviderFactories(resolver TargetResolver) map[string]func() (tfprotov6.ProviderServer, error) {
	return map[string]func() (tfprotov6.ProviderServer, error){
		"oras": providerserver.NewProtocol6WithError(NewWithResolver("test", resolver)()),
	}
}

func TestArtifactResourceUnit_FullLifecycleAndDriftInMemory(t *testing.T) {
	resolver := newMemoryTargetResolver()
	tmpDir := t.TempDir()

	appPath := filepath.Join(tmpDir, "service.tar.gz")
	sbomPath := filepath.Join(tmpDir, "service.spdx.json")
	if err := os.WriteFile(appPath, []byte("service-archive-v1"), 0600); err != nil {
		t.Fatalf("write app file: %v", err)
	}
	if err := os.WriteFile(sbomPath, []byte(`{"spdxVersion":"SPDX-2.3","name":"service"}`), 0600); err != nil {
		t.Fatalf("write sbom file: %v", err)
	}

	var rootDigest, sbomDigest string

	config := fmt.Sprintf(`
provider "oras" {}

resource "oras_artifact" "staging_app" {
  destination   = "mem.local/staging/app:v1"
  artifact_type = "application/vnd.example.service.v1"
  annotations = {
    "org.opencontainers.image.version" = "1.0.0"
  }
  files = [
    {
      path = %q
    }
  ]
  delete_on_destroy = true
}

resource "oras_artifact" "staging_sbom" {
  destination   = "mem.local/staging/app:v1-sbom"
  artifact_type = "application/spdx+json"
  subject       = "${oras_artifact.staging_app.destination}"
  files = [
    {
      path = %q
    }
  ]
  depends_on = [oras_artifact.staging_app]
}

resource "oras_artifact" "prod_app" {
  source         = oras_artifact.staging_app.destination
  destination    = "mem.local/prod/app:v1"
  copy_referrers = true
  depends_on     = [oras_artifact.staging_sbom]
}
`, appPath, sbomPath)

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testInMemoryProviderFactories(resolver),
		Steps: []resource.TestStep{
			// Step 1: Create staging app, attach SBOM via subject, promote with referrers to prod.
			{
				Config: config,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrSet("oras_artifact.staging_app", "digest"),
					resource.TestCheckResourceAttr("oras_artifact.staging_app", "layer_digests.#", "1"),
					resource.TestCheckResourceAttr("oras_artifact.staging_app", "referrer_digests.#", "0"),
					resource.TestCheckResourceAttrSet("oras_artifact.staging_sbom", "digest"),
					resource.TestCheckResourceAttr("oras_artifact.prod_app", "referrer_digests.#", "1"),
					func(s *terraform.State) error {
						rootDigest = s.RootModule().Resources["oras_artifact.staging_app"].Primary.Attributes["digest"]
						sbomDigest = s.RootModule().Resources["oras_artifact.staging_sbom"].Primary.Attributes["digest"]
						prodDigest := s.RootModule().Resources["oras_artifact.prod_app"].Primary.Attributes["digest"]
						prodRef0 := s.RootModule().Resources["oras_artifact.prod_app"].Primary.Attributes["referrer_digests.0"]
						if prodDigest != rootDigest {
							return fmt.Errorf("prod digest %q != staging digest %q", prodDigest, rootDigest)
						}
						if prodRef0 != sbomDigest {
							return fmt.Errorf("prod referrer %q != sbom digest %q", prodRef0, sbomDigest)
						}
						return nil
					},
				),
			},
			// Step 2: Modify local source file and verify terraform plan detects drift on staging_app.
			{
				PreConfig: func() {
					if err := os.WriteFile(appPath, []byte("service-archive-v2-modified"), 0600); err != nil {
						t.Fatalf("modify app file: %v", err)
					}
				},
				Config:             config,
				PlanOnly:           true,
				ExpectNonEmptyPlan: true,
			},
			// Step 3: Revert local file and delete destination SBOM referrer from prod; verify plan detects drift on prod_app.
			{
				PreConfig: func() {
					if err := os.WriteFile(appPath, []byte("service-archive-v1"), 0600); err != nil {
						t.Fatalf("restore app file: %v", err)
					}
					prodStore := resolver.StoreFor("mem.local/prod/app")
					if err := prodStore.Delete(context.Background(), ocispec.Descriptor{
						MediaType: ocispec.MediaTypeImageManifest,
						Digest:    digest.Digest(sbomDigest),
					}); err != nil {
						t.Fatalf("delete prod referrer: %v", err)
					}
				},
				Config:             config,
				PlanOnly:           true,
				ExpectNonEmptyPlan: true,
			},
			// Step 4: Apply reconciles the deleted referrer on prod_app via an in-place update.
			{
				Config: config,
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction("oras_artifact.staging_app", plancheck.ResourceActionNoop),
						plancheck.ExpectResourceAction("oras_artifact.prod_app", plancheck.ResourceActionUpdate),
					},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("oras_artifact.prod_app", "referrer_digests.#", "1"),
					resource.TestCheckResourceAttrWith("oras_artifact.prod_app", "referrer_digests.0", func(got string) error {
						if got != sbomDigest {
							return fmt.Errorf("expected reconciled referrer_digests.0=%q, got %q", sbomDigest, got)
						}
						return nil
					}),
				),
			},
			// Step 5: Modify local file and apply; staging_app updates in-place with a new digest.
			// Because staging_sbom and prod_app reference the mutable :v1 tag, the post-apply plan
			// detects downstream subject and upstream tag drift (ExpectNonEmptyPlan: true).
			{
				PreConfig: func() {
					if err := os.WriteFile(appPath, []byte("service-archive-v2-applied"), 0600); err != nil {
						t.Fatalf("modify app file for apply: %v", err)
					}
				},
				Config:             config,
				ExpectNonEmptyPlan: true,
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction("oras_artifact.staging_app", plancheck.ResourceActionUpdate),
					},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrWith("oras_artifact.staging_app", "digest", func(got string) error {
						if got == "" || got == rootDigest {
							return fmt.Errorf("expected staging_app digest to change from %q, got %q", rootDigest, got)
						}
						return nil
					}),
				),
			},
			// Step 6: Re-apply converges staging_sbom (re-attaching to new subject digest)
			// and promotes both the new root artifact and new SBOM to prod_app in one pass
			// with zero remaining drift.
			{
				Config: config,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("oras_artifact.prod_app", "referrer_digests.#", "1"),
					func(s *terraform.State) error {
						newRoot := s.RootModule().Resources["oras_artifact.staging_app"].Primary.Attributes["digest"]
						newSBOM := s.RootModule().Resources["oras_artifact.staging_sbom"].Primary.Attributes["digest"]
						prodRoot := s.RootModule().Resources["oras_artifact.prod_app"].Primary.Attributes["digest"]
						prodRef := s.RootModule().Resources["oras_artifact.prod_app"].Primary.Attributes["referrer_digests.0"]
						if prodRoot != newRoot {
							return fmt.Errorf("prod digest %q != new staging digest %q", prodRoot, newRoot)
						}
						if prodRef != newSBOM {
							return fmt.Errorf("prod referrer %q != new sbom digest %q", prodRef, newSBOM)
						}
						return nil
					},
				),
			},
		},
	})
}

func TestArtifactResourceUnit_ValidationErrors(t *testing.T) {
	resolver := newMemoryTargetResolver()

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testInMemoryProviderFactories(resolver),
		Steps: []resource.TestStep{
			{
				// Both source and files specified -> ExactlyOneOf error.
				Config: `
provider "oras" {}
resource "oras_artifact" "invalid" {
  destination = "mem.local/repo:v1"
  source      = "mem.local/src:v1"
  files       = [{ path = "a.txt" }]
}
`,
				ExpectError: regexp.MustCompile(`Invalid Attribute Combination`),
			},
			{
				// copy_referrers with files -> ConflictsWith error.
				Config: `
provider "oras" {}
resource "oras_artifact" "invalid" {
  destination    = "mem.local/repo:v1"
  copy_referrers = false
  files          = [{ path = "a.txt" }]
}
`,
				ExpectError: regexp.MustCompile(`Invalid Attribute Combination`),
			},
			{
				// artifact_type with source -> ConflictsWith error.
				Config: `
provider "oras" {}
resource "oras_artifact" "invalid" {
  destination   = "mem.local/repo:v1"
  source        = "mem.local/src:v1"
  artifact_type = "application/spdx+json"
}
`,
				ExpectError: regexp.MustCompile(`Invalid Attribute Combination`),
			},
			{
				// subject in a different repository than destination -> ValidateConfig error.
				Config: `
provider "oras" {}
resource "oras_artifact" "invalid" {
  destination = "mem.local/repo-a:v1"
  subject     = "mem.local/repo-b:v1"
  files       = [{ path = "a.txt" }]
}
`,
				ExpectError: regexp.MustCompile(`Subject Repository Mismatch`),
			},
			{
				// Neither source nor files specified -> ExactlyOneOf error.
				Config: `
provider "oras" {}
resource "oras_artifact" "invalid" {
  destination = "mem.local/repo:v1"
}
`,
				ExpectError: regexp.MustCompile(`Missing Attribute Configuration|Invalid Attribute Combination`),
			},
			{
				// Empty files list -> SizeAtLeast(1) error.
				Config: `
provider "oras" {}
resource "oras_artifact" "invalid" {
  destination = "mem.local/repo:v1"
  files       = []
}
`,
				ExpectError: regexp.MustCompile(`Invalid Attribute Value`),
			},
			{
				// Empty file path -> LengthAtLeast(1) error.
				Config: `
provider "oras" {}
resource "oras_artifact" "invalid" {
  destination = "mem.local/repo:v1"
  files       = [{ path = "" }]
}
`,
				ExpectError: regexp.MustCompile(`Invalid Attribute Value`),
			},
			{
				// Invalid OCI reference syntax on destination.
				Config: `
provider "oras" {}
resource "oras_artifact" "invalid" {
  destination = "not a valid ref"
  files       = [{ path = "a.txt" }]
}
`,
				ExpectError: regexp.MustCompile(`Invalid OCI Reference`),
			},
			{
				// Form B reference (both tag and digest) rejected as ambiguous.
				Config: `
provider "oras" {}
resource "oras_artifact" "invalid" {
  destination = "mem.local/repo:v1@sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
  files       = [{ path = "a.txt" }]
}
`,
				ExpectError: regexp.MustCompile(`Ambiguous OCI Reference`),
			},
			{
				// Untagged source rejected.
				Config: `
provider "oras" {}
resource "oras_artifact" "invalid" {
  destination = "mem.local/dst:v1"
  source      = "mem.local/src"
}
`,
				ExpectError: regexp.MustCompile(`Missing Tag or Digest in OCI Reference`),
			},
			{
				// Untagged destination without subject rejected.
				Config: `
provider "oras" {}
resource "oras_artifact" "invalid" {
  destination = "mem.local/repo"
  files       = [{ path = "a.txt" }]
}
`,
				ExpectError: regexp.MustCompile(`Missing Tag or Digest in Destination Reference`),
			},
			{
				// copy_tag_suffixes with files -> ConflictsWith error.
				Config: `
provider "oras" {}
resource "oras_artifact" "invalid" {
  destination       = "mem.local/repo:v1"
  copy_tag_suffixes = [".sig"]
  files             = [{ path = "a.txt" }]
}
`,
				ExpectError: regexp.MustCompile(`Invalid Attribute Combination`),
			},
			{
				// annotations with source -> ConflictsWith error.
				Config: `
provider "oras" {}
resource "oras_artifact" "invalid" {
  destination = "mem.local/repo:v1"
  source      = "mem.local/src:v1"
  annotations = { "a" = "b" }
}
`,
				ExpectError: regexp.MustCompile(`Invalid Attribute Combination`),
			},
			{
				// subject with source -> ConflictsWith error.
				Config: `
provider "oras" {}
resource "oras_artifact" "invalid" {
  destination = "mem.local/repo:v1"
  source      = "mem.local/src:v1"
  subject     = "mem.local/repo:base"
}
`,
				ExpectError: regexp.MustCompile(`Invalid Attribute Combination`),
			},
			{
				// Duplicate effective layer title in files -> ValidateConfig error.
				Config: `
provider "oras" {}
resource "oras_artifact" "invalid" {
  destination = "mem.local/repo:v1"
  files = [
    { path = "dir1/config.json" },
    { path = "dir2/config.json" },
  ]
}
`,
				ExpectError: regexp.MustCompile(`Duplicate File Layer Name`),
			},
		},
	})
}

func TestProviderUnit_ValidationAndConfigureErrors(t *testing.T) {
	realProviderFactories := map[string]func() (tfprotov6.ProviderServer, error){
		"oras": providerserver.NewProtocol6WithError(New("test")()),
	}

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: realProviderFactories,
		Steps: []resource.TestStep{
			{
				// username without password.
				Config: `
provider "oras" {
  registry_auth {
    address  = "ghcr.io"
    username = "user"
  }
}
resource "oras_artifact" "x" {
  destination = "ghcr.io/org/app:v1"
  source      = "ghcr.io/org/src:v1"
}
`,
				ExpectError: regexp.MustCompile(`Missing Attribute Configuration|Invalid Attribute Combination`),
			},
			{
				// auth combined with username/password.
				Config: `
provider "oras" {
  registry_auth {
    address  = "ghcr.io"
    username = "user"
    password = "pw"
    auth     = "dXNlcjpwdw=="
  }
}
resource "oras_artifact" "x" {
  destination = "ghcr.io/org/app:v1"
  source      = "ghcr.io/org/src:v1"
}
`,
				ExpectError: regexp.MustCompile(`Invalid Attribute Combination`),
			},
			{
				// empty address.
				Config: `
provider "oras" {
  registry_auth {
    address = ""
  }
}
resource "oras_artifact" "x" {
  destination = "ghcr.io/org/app:v1"
  source      = "ghcr.io/org/src:v1"
}
`,
				ExpectError: regexp.MustCompile(`Invalid Attribute Value`),
			},
			{
				// invalid base64 auth fails in provider Configure.
				Config: `
provider "oras" {
  registry_auth {
    address = "ghcr.io"
    auth    = "!!!invalid-base64!!!"
  }
}
resource "oras_artifact" "x" {
  destination = "ghcr.io/org/app:v1"
  source      = "ghcr.io/org/src:v1"
}
`,
				ExpectError: regexp.MustCompile(`Unable to Create ORAS Registry Client`),
			},
			{
				// duplicate normalized registry_auth blocks fail in provider Configure.
				Config: `
provider "oras" {
  registry_auth {
    address  = "docker.io"
    username = "u1"
    password = "p1"
  }
  registry_auth {
    address  = "https://index.docker.io/v1/"
    username = "u2"
    password = "p2"
  }
}
resource "oras_artifact" "x" {
  destination = "docker.io/library/alpine:latest"
  source      = "docker.io/library/busybox:latest"
}
`,
				ExpectError: regexp.MustCompile(`duplicate\s+registry_auth`),
			},
		},
	})
}

func TestArtifactResourceUnit_ImmutableTagAdoptionAndReferrerHeal(t *testing.T) {
	ctx := context.Background()
	resolver := newMemoryTargetResolver()
	tmpDir := t.TempDir()

	appPath := filepath.Join(tmpDir, "app.wasm")
	sbomPath := filepath.Join(tmpDir, "app.spdx.json")
	if err := os.WriteFile(appPath, []byte("immutable-app-payload"), 0600); err != nil {
		t.Fatalf("write app: %v", err)
	}
	if err := os.WriteFile(sbomPath, []byte(`{"spdxVersion":"SPDX-2.3"}`), 0600); err != nil {
		t.Fatalf("write sbom: %v", err)
	}

	srcStore := resolver.StoreFor("mem.local/staging/app")
	prodStore := resolver.StoreFor("mem.local/prod/app")

	// Seed staging with root + SBOM referrer.
	rootRes, err := PackAndPushFiles(ctx, srcStore, "v1", PackFilesOptions{
		Files:        []LocalFileInput{{Path: appPath}},
		ArtifactType: "application/vnd.example.wasm.v1",
	})
	if err != nil {
		t.Fatalf("seed staging root: %v", err)
	}
	sbomRes, err := PackAndPushFiles(ctx, srcStore, "", PackFilesOptions{
		Files:        []LocalFileInput{{Path: sbomPath}},
		ArtifactType: "application/spdx+json",
		SubjectRef:   "v1",
	})
	if err != nil {
		t.Fatalf("seed staging sbom: %v", err)
	}

	// Pre-populate prod/app:v1 with the matching root (outside Terraform),
	// without the SBOM referrer, and turn on strict tag immutability.
	if _, err := CopyArtifact(ctx, srcStore, "v1", prodStore, "v1", CopyArtifactOptions{
		CopyReferrers: false,
	}); err != nil {
		t.Fatalf("pre-seed prod root: %v", err)
	}
	prodStore.immutableTags = true

	config := `
provider "oras" {}

resource "oras_artifact" "prod_app" {
  source         = "mem.local/staging/app:v1"
  destination    = "mem.local/prod/app:v1"
  copy_referrers = true
}
`

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testInMemoryProviderFactories(resolver),
		Steps: []resource.TestStep{
			// Step 1: Adopt existing immutable tag v1 cleanly and backfill missing SBOM referrer.
			{
				Config: config,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("oras_artifact.prod_app", "digest", rootRes.Descriptor.Digest.String()),
					resource.TestCheckResourceAttr("oras_artifact.prod_app", "referrer_digests.#", "1"),
					resource.TestCheckResourceAttr("oras_artifact.prod_app", "referrer_digests.0", sbomRes.Descriptor.Digest.String()),
				),
			},
			// Step 2: Delete SBOM referrer from prod and verify apply heals it without touching immutable tag v1.
			{
				PreConfig: func() {
					if err := prodStore.Delete(ctx, sbomRes.Descriptor); err != nil {
						t.Fatalf("delete prod sbom: %v", err)
					}
				},
				Config: config,
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction("oras_artifact.prod_app", plancheck.ResourceActionUpdate),
					},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("oras_artifact.prod_app", "referrer_digests.#", "1"),
					resource.TestCheckResourceAttr("oras_artifact.prod_app", "referrer_digests.0", sbomRes.Descriptor.Digest.String()),
				),
			},
		},
	})
}

func TestArtifactResourceUnit_DigestInterpolationsAndUntaggedReferrer(t *testing.T) {
	ctx := context.Background()
	resolver := newMemoryTargetResolver()
	tmpDir := t.TempDir()

	// Create a local directory + a local file + an SBOM file.
	dirPath := filepath.Join(tmpDir, "bundle-dir")
	if err := os.MkdirAll(dirPath, 0700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	dirFile := filepath.Join(dirPath, "config.yaml")
	if err := os.WriteFile(dirFile, []byte("version: 1\n"), 0600); err != nil {
		t.Fatalf("write dirFile: %v", err)
	}
	wasmPath := filepath.Join(tmpDir, "app.wasm")
	if err := os.WriteFile(wasmPath, []byte("wasm-v1"), 0600); err != nil {
		t.Fatalf("write wasm: %v", err)
	}
	sbomPath := filepath.Join(tmpDir, "app.spdx.json")
	if err := os.WriteFile(sbomPath, []byte(`{"spdxVersion":"SPDX-2.3","name":"app"}`), 0600); err != nil {
		t.Fatalf("write sbom: %v", err)
	}

	var firstRootDigest, lastSBOMDigest string

	config := fmt.Sprintf(`
provider "oras" {}

resource "oras_artifact" "staging_app" {
  destination   = "mem.local/staging/app:v1"
  artifact_type = "application/vnd.example.bundle.v1"
  files = [
    { path = %q },
    { path = %q, name = "module.wasm" },
  ]
  delete_on_destroy = true
}

# Untagged OCI 1.1 referrer referencing staging_app by interpolated digest.
resource "oras_artifact" "staging_sbom" {
  destination   = "mem.local/staging/app"
  artifact_type = "application/spdx+json"
  subject       = "mem.local/staging/app@${oras_artifact.staging_app.digest}"
  files = [
    { path = %q },
  ]
  delete_on_destroy = true
}

# Promote by interpolated digest (unknown during plan on update!).
resource "oras_artifact" "prod_app" {
  source            = "mem.local/staging/app@${oras_artifact.staging_app.digest}"
  destination       = "mem.local/prod/app:v1"
  copy_referrers    = true
  delete_on_destroy = true
  depends_on        = [oras_artifact.staging_sbom]
}
`, dirPath, wasmPath, sbomPath)

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testInMemoryProviderFactories(resolver),
		CheckDestroy: func(_ *terraform.State) error {
			stagingStore := resolver.StoreFor("mem.local/staging/app")
			if _, err := stagingStore.Resolve(ctx, "v1"); !errors.Is(err, errdef.ErrNotFound) {
				return fmt.Errorf("expected staging_app:v1 to be deleted, got err=%v", err)
			}
			if _, err := stagingStore.Resolve(ctx, lastSBOMDigest); !errors.Is(err, errdef.ErrNotFound) {
				return fmt.Errorf("expected untagged staging_sbom %s to be deleted, got err=%v", lastSBOMDigest, err)
			}
			prodStore := resolver.StoreFor("mem.local/prod/app")
			if _, err := prodStore.Resolve(ctx, "v1"); !errors.Is(err, errdef.ErrNotFound) {
				return fmt.Errorf("expected prod_app:v1 to be deleted, got err=%v", err)
			}
			return nil
		},
		Steps: []resource.TestStep{
			// Step 1: Initial create with directory + untagged digest-subject referrer + digest-interpolated source.
			{
				Config: config,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("oras_artifact.staging_app", "layer_digests.#", "2"),
					resource.TestCheckResourceAttrSet("oras_artifact.staging_sbom", "digest"),
					resource.TestCheckResourceAttr("oras_artifact.prod_app", "referrer_digests.#", "1"),
					func(s *terraform.State) error {
						firstRootDigest = s.RootModule().Resources["oras_artifact.staging_app"].Primary.Attributes["digest"]
						lastSBOMDigest = s.RootModule().Resources["oras_artifact.staging_sbom"].Primary.Attributes["digest"]
						prodRoot := s.RootModule().Resources["oras_artifact.prod_app"].Primary.Attributes["digest"]
						prodRef := s.RootModule().Resources["oras_artifact.prod_app"].Primary.Attributes["referrer_digests.0"]
						if prodRoot != firstRootDigest {
							return fmt.Errorf("prod digest %q != staging %q", prodRoot, firstRootDigest)
						}
						if prodRef != lastSBOMDigest {
							return fmt.Errorf("prod referrer %q != sbom %q", prodRef, lastSBOMDigest)
						}
						// Verify directory layer has gzip mediaType.
						stagingStore := resolver.StoreFor("mem.local/staging/app")
						desc, err := stagingStore.Resolve(ctx, "v1")
						if err != nil {
							return err
						}
						inspected, err := InspectManifest(ctx, stagingStore, desc)
						if err != nil {
							return err
						}
						if len(inspected.Layers) != 2 || inspected.Layers[0].MediaType != ocispec.MediaTypeImageLayerGzip {
							return fmt.Errorf("expected layer 0 directory mediaType %q, got %+v", ocispec.MediaTypeImageLayerGzip, inspected.Layers)
						}
						return nil
					},
				),
			},
			// Step 2: Modify a file inside the packed directory; all three resources converge
			// in a SINGLE apply (testing unknown subject AND unknown source during ModifyPlan).
			{
				PreConfig: func() {
					if err := os.WriteFile(dirFile, []byte("version: 2\n"), 0600); err != nil {
						t.Fatalf("modify dirFile: %v", err)
					}
				},
				Config: config,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("oras_artifact.prod_app", "referrer_digests.#", "1"),
					func(s *terraform.State) error {
						newRoot := s.RootModule().Resources["oras_artifact.staging_app"].Primary.Attributes["digest"]
						newSBOM := s.RootModule().Resources["oras_artifact.staging_sbom"].Primary.Attributes["digest"]
						prodRoot := s.RootModule().Resources["oras_artifact.prod_app"].Primary.Attributes["digest"]
						prodRef := s.RootModule().Resources["oras_artifact.prod_app"].Primary.Attributes["referrer_digests.0"]
						lastSBOMDigest = newSBOM
						if newRoot == firstRootDigest {
							return fmt.Errorf("expected staging_app digest to change after modifying directory file")
						}
						if prodRoot != newRoot {
							return fmt.Errorf("prod digest %q != new staging digest %q", prodRoot, newRoot)
						}
						if prodRef != newSBOM {
							return fmt.Errorf("prod referrer %q != new sbom digest %q", prodRef, newSBOM)
						}
						return nil
					},
				),
			},
		},
	})
}

func TestArtifactResourceUnit_RemoteDriftAndOptionBAdoption(t *testing.T) {
	ctx := context.Background()
	resolver := newMemoryTargetResolver()
	tmpDir := t.TempDir()

	filePath := filepath.Join(tmpDir, "hello.txt")
	if err := os.WriteFile(filePath, []byte("hello-world"), 0600); err != nil {
		t.Fatalf("write file: %v", err)
	}

	// Pre-seed an immutable-tag destination pushed OUTSIDE Terraform with a real
	// auto-generated org.opencontainers.image.created timestamp.
	adoptStore := resolver.StoreFor("mem.local/adopt/app")
	preSeeded, err := PackAndPushFiles(ctx, adoptStore, "v1", PackFilesOptions{
		Files:        []LocalFileInput{{Path: filePath, MediaType: "text/plain", Name: "hello.txt"}},
		ArtifactType: "application/vnd.example.text.v1",
		Annotations: map[string]string{
			"env":   "prod",
			"empty": "",
		},
	})
	if err != nil {
		t.Fatalf("pre-seed adopt store: %v", err)
	}
	adoptStore.immutableTags = true

	driftStore := resolver.StoreFor("mem.local/drift/app")

	configWithEmpty := fmt.Sprintf(`
provider "oras" {}

resource "oras_artifact" "adopted" {
  destination   = "mem.local/adopt/app:v1"
  artifact_type = "application/vnd.example.text.v1"
  annotations = {
    "env"   = "prod"
    "empty" = ""
  }
  files = [
    {
      path       = %q
      media_type = "text/plain"
      name       = "hello.txt"
    }
  ]
}

resource "oras_artifact" "drifted" {
  destination   = "mem.local/drift/app:v1"
  artifact_type = "application/vnd.example.text.v1"
  annotations = {
    "env"   = "dev"
    "empty" = ""
  }
  files = [
    {
      path       = %q
      media_type = "text/plain"
      name       = "hello.txt"
    }
  ]
}
`, filePath, filePath)

	configWithoutEmpty := fmt.Sprintf(`
provider "oras" {}

resource "oras_artifact" "adopted" {
  destination   = "mem.local/adopt/app:v1"
  artifact_type = "application/vnd.example.text.v1"
  annotations = {
    "env"   = "prod"
    "empty" = ""
  }
  files = [
    {
      path       = %q
      media_type = "text/plain"
      name       = "hello.txt"
    }
  ]
}

resource "oras_artifact" "drifted" {
  destination   = "mem.local/drift/app:v1"
  artifact_type = "application/vnd.example.text.v1"
  annotations = {
    "env" = "dev"
  }
  files = [
    {
      path       = %q
      media_type = "text/plain"
      name       = "hello.txt"
    }
  ]
}
`, filePath, filePath)

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testInMemoryProviderFactories(resolver),
		Steps: []resource.TestStep{
			// Step 1: Option B adopts existing immutable tag with exact same digest (real created preserved).
			{
				Config: configWithEmpty,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("oras_artifact.adopted", "digest", preSeeded.Descriptor.Digest.String()),
					resource.TestCheckResourceAttrSet("oras_artifact.drifted", "digest"),
				),
			},
			// Step 2: Externally delete drifted:v1 -> Read removes from state, plan creates it again.
			{
				PreConfig: func() {
					if err := driftStore.Untag(ctx, "v1"); err != nil {
						t.Fatalf("untag drift v1: %v", err)
					}
				},
				Config: configWithEmpty,
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction("oras_artifact.adopted", plancheck.ResourceActionNoop),
						plancheck.ExpectResourceAction("oras_artifact.drifted", plancheck.ResourceActionCreate),
					},
				},
			},
			// Step 3: Externally overwrite drifted:v1 dropping the empty-string annotation -> detected & healed.
			{
				PreConfig: func() {
					if _, err := PackAndPushFiles(ctx, driftStore, "v1", PackFilesOptions{
						Files:        []LocalFileInput{{Path: filePath, MediaType: "text/plain", Name: "hello.txt"}},
						ArtifactType: "application/vnd.example.text.v1",
						Annotations:  map[string]string{"env": "dev"}, // "empty" missing!
					}); err != nil {
						t.Fatalf("overwrite drift annotation: %v", err)
					}
				},
				Config: configWithEmpty,
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction("oras_artifact.drifted", plancheck.ResourceActionUpdate),
					},
				},
			},
			// Step 4: Externally overwrite drifted:v1 with same layer bytes but wrong layer title -> detected & healed.
			{
				PreConfig: func() {
					if _, err := PackAndPushFiles(ctx, driftStore, "v1", PackFilesOptions{
						Files:        []LocalFileInput{{Path: filePath, MediaType: "text/plain", Name: "wrong-title.txt"}},
						ArtifactType: "application/vnd.example.text.v1",
						Annotations:  map[string]string{"env": "dev", "empty": ""},
					}); err != nil {
						t.Fatalf("overwrite drift title: %v", err)
					}
				},
				Config: configWithEmpty,
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction("oras_artifact.drifted", plancheck.ResourceActionUpdate),
					},
				},
			},
			// Step 5: Remove "empty" annotation in Terraform config -> updates manifest (does NOT adopt old one).
			{
				Config: configWithoutEmpty,
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction("oras_artifact.drifted", plancheck.ResourceActionUpdate),
					},
				},
				Check: func(_ *terraform.State) error {
					desc, err := driftStore.Resolve(ctx, "v1")
					if err != nil {
						return err
					}
					inspected, err := InspectManifest(ctx, driftStore, desc)
					if err != nil {
						return err
					}
					if _, ok := inspected.Annotations["empty"]; ok {
						return fmt.Errorf("expected removed annotation 'empty' to be gone from remote manifest")
					}
					return nil
				},
			},
		},
	})
}

func TestArtifactResourceUnit_ExtraDestReferrerAndLifecycleEdgeCases(t *testing.T) {
	ctx := context.Background()
	resolver := newMemoryTargetResolver()
	tmpDir := t.TempDir()

	appPath := filepath.Join(tmpDir, "app.wasm")
	sbomPath := filepath.Join(tmpDir, "app.spdx.json")
	sigPath := filepath.Join(tmpDir, "app.sig")
	prodScanPath := filepath.Join(tmpDir, "prod-scan.json")
	for p, b := range map[string][]byte{
		appPath:      []byte("wasm-edge-cases"),
		sbomPath:     []byte(`{"spdxVersion":"SPDX-2.3"}`),
		sigPath:      []byte("cosign-sig"),
		prodScanPath: []byte(`{"prod_scan":"ok"}`),
	} {
		if err := os.WriteFile(p, b, 0600); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
	}

	srcStore := resolver.StoreFor("mem.local/staging/app")
	prodStore := resolver.StoreFor("mem.local/prod/app")

	rootRes, err := PackAndPushFiles(ctx, srcStore, "v1", PackFilesOptions{
		Files:        []LocalFileInput{{Path: appPath}},
		ArtifactType: "application/vnd.example.wasm.v1",
	})
	if err != nil {
		t.Fatalf("seed staging root: %v", err)
	}
	sbomRes, err := PackAndPushFiles(ctx, srcStore, "", PackFilesOptions{
		Files:        []LocalFileInput{{Path: sbomPath}},
		ArtifactType: "application/spdx+json",
		SubjectRef:   "v1",
	})
	if err != nil {
		t.Fatalf("seed staging sbom: %v", err)
	}
	legacySigTag := LegacySuffixTag(rootRes.Descriptor.Digest, ".sig")
	if _, err := PackAndPushFiles(ctx, srcStore, legacySigTag, PackFilesOptions{
		Files:        []LocalFileInput{{Path: sigPath}},
		ArtifactType: "application/vnd.dev.cosign.artifact.sig.v1+json",
	}); err != nil {
		t.Fatalf("seed legacy sig: %v", err)
	}

	step1Config := `
provider "oras" {}

resource "oras_artifact" "prod" {
  source            = "mem.local/staging/app:v1"
  destination       = "mem.local/prod/app:v1"
  copy_referrers    = false
  copy_tag_suffixes = []
  delete_on_destroy = false
}
`
	step2Config := `
provider "oras" {}

resource "oras_artifact" "prod" {
  source            = "mem.local/staging/app:v1"
  destination       = "mem.local/prod/app:v1"
  copy_referrers    = false
  copy_tag_suffixes = []
  delete_on_destroy = true
}
`
	step3Config := `
provider "oras" {}

resource "oras_artifact" "prod" {
  source            = "mem.local/staging/app:v1"
  destination       = "mem.local/prod/app:v1"
  copy_referrers    = true
  copy_tag_suffixes = [".sig"]
  delete_on_destroy = true
}
`
	step6FilesSwitchConfig := fmt.Sprintf(`
provider "oras" {}

resource "oras_artifact" "prod" {
  destination       = "mem.local/prod/app:v1"
  artifact_type     = "application/vnd.example.wasm.v1"
  files             = [{ path = %q }]
  delete_on_destroy = false
}
`, appPath)

	step7ReplaceDestConfig := fmt.Sprintf(`
provider "oras" {}

resource "oras_artifact" "prod" {
  destination       = "mem.local/prod/app:v2"
  artifact_type     = "application/vnd.example.wasm.v1"
  files             = [{ path = %q }]
  delete_on_destroy = false
}
`, appPath)

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testInMemoryProviderFactories(resolver),
		CheckDestroy: func(_ *terraform.State) error {
			// delete_on_destroy = false on final step must leave prod/app:v2 intact.
			if _, err := prodStore.Resolve(ctx, "v2"); err != nil {
				return fmt.Errorf("expected prod/app:v2 to remain intact when delete_on_destroy=false, got err=%v", err)
			}
			return nil
		},
		Steps: []resource.TestStep{
			// Step 1: Promote root only (copy_referrers = false, copy_tag_suffixes = []).
			{
				Config: step1Config,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("oras_artifact.prod", "digest", rootRes.Descriptor.Digest.String()),
					resource.TestCheckResourceAttr("oras_artifact.prod", "referrer_digests.#", "0"),
				),
			},
			// Step 2: Toggle delete_on_destroy against immutable tag -> Update fast-path succeeds cleanly.
			{
				PreConfig: func() {
					prodStore.immutableTags = true
				},
				Config: step2Config,
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction("oras_artifact.prod", plancheck.ResourceActionUpdate),
					},
				},
				Check: resource.TestCheckResourceAttr("oras_artifact.prod", "delete_on_destroy", "true"),
			},
			// Step 3: Enable copy_referrers + .sig -> backfills both referrers without touching immutable tag.
			{
				Config: step3Config,
				Check:  resource.TestCheckResourceAttr("oras_artifact.prod", "referrer_digests.#", "2"),
			},
			// Step 4: Attach an extra prod-only OCI 1.1 referrer directly to prod -> NO perma-diff!
			{
				PreConfig: func() {
					if _, err := PackAndPushFiles(ctx, prodStore, "", PackFilesOptions{
						Files:        []LocalFileInput{{Path: prodScanPath}},
						ArtifactType: "application/vnd.example.scan.v1+json",
						SubjectRef:   "v1",
					}); err != nil {
						t.Fatalf("push extra prod referrer: %v", err)
					}
				},
				Config:             step3Config,
				PlanOnly:           true,
				ExpectNonEmptyPlan: false,
			},
			// Step 5: Delete source-managed SBOM and legacy .sig from prod -> apply heals both while keeping extra referrer.
			{
				PreConfig: func() {
					if err := prodStore.Delete(ctx, sbomRes.Descriptor); err != nil {
						t.Fatalf("delete prod sbom: %v", err)
					}
					if err := prodStore.Untag(ctx, legacySigTag); err != nil {
						t.Fatalf("untag prod legacy sig: %v", err)
					}
				},
				Config: step3Config,
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction("oras_artifact.prod", plancheck.ResourceActionUpdate),
					},
				},
				Check: resource.TestCheckResourceAttr("oras_artifact.prod", "referrer_digests.#", "3"),
			},
			// Step 6: Switch from source mode to files mode on the same destination.
			{
				PreConfig: func() {
					prodStore.immutableTags = false
				},
				Config: step6FilesSwitchConfig,
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction("oras_artifact.prod", plancheck.ResourceActionUpdate),
					},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("oras_artifact.prod", "layer_digests.#", "1"),
					resource.TestCheckResourceAttr("oras_artifact.prod", "referrer_digests.#", "0"),
				),
			},
			// Step 7: Change destination -> triggers RequiresReplace (DestroyBeforeCreate or CreateBeforeDestroy).
			{
				Config: step7ReplaceDestConfig,
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction("oras_artifact.prod", plancheck.ResourceActionReplace),
					},
				},
				Check: resource.TestCheckResourceAttr("oras_artifact.prod", "destination", "mem.local/prod/app:v2"),
			},
		},
	})
}
