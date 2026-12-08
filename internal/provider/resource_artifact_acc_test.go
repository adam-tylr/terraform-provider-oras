// Copyright (c) Adam Tyler
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/oras-project/oras-go/v3/registry/remote/properties"
)

func testAccProtoV6ProviderFactories() map[string]func() (tfprotov6.ProviderServer, error) {
	return map[string]func() (tfprotov6.ProviderServer, error){
		"oras": providerserver.NewProtocol6WithError(New("test")()),
	}
}

func testAccRegistryAddress(t *testing.T) string {
	t.Helper()
	if v := os.Getenv("ORAS_TEST_REGISTRY"); v != "" {
		return v
	}
	return "127.0.0.1:5000"
}

func testAccRegistryClient(t *testing.T, registryAddr string) *RegistryClient {
	t.Helper()
	plainHTTP := true
	client, err := NewRegistryClient(ClientConfig{
		UserAgent: "terraform-provider-oras/acc-test",
		RegistryAuths: []RegistryAuthConfig{
			{
				Address:   registryAddr,
				PlainHTTP: &plainHTTP,
			},
		},
	})
	if err != nil {
		t.Fatalf("NewRegistryClient failed: %v", err)
	}
	return client
}

func TestAccArtifactResource_EndToEndWorkflowAndDrift(t *testing.T) {
	if os.Getenv("TF_ACC") == "" {
		t.Skip("skipping acceptance test because TF_ACC is not set")
	}

	regAddr := testAccRegistryAddress(t)
	runID := fmt.Sprintf("acc-%d", time.Now().UnixNano())
	stagingRepoName := fmt.Sprintf("%s/staging/app", runID)
	prodRepoName := fmt.Sprintf("%s/prod/app", runID)
	stagingDest := fmt.Sprintf("%s/%s:v1", regAddr, stagingRepoName)
	stagingSBOMDest := fmt.Sprintf("%s/%s:v1-sbom", regAddr, stagingRepoName)
	prodDest := fmt.Sprintf("%s/%s:v1", regAddr, prodRepoName)

	tmpDir := t.TempDir()
	wasmPath := filepath.Join(tmpDir, "module.wasm")
	sbomPath := filepath.Join(tmpDir, "module.spdx.json")

	origWasm := []byte("\x00asm\x01\x00\x00\x00initial-wasm-payload")
	modifiedWasm := []byte("\x00asm\x01\x00\x00\x00modified-wasm-payload-v2")
	sbomPayload := []byte(`{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","name":"module.wasm"}`)

	if err := os.WriteFile(wasmPath, origWasm, 0600); err != nil {
		t.Fatalf("write wasm file: %v", err)
	}
	if err := os.WriteFile(sbomPath, sbomPayload, 0600); err != nil {
		t.Fatalf("write sbom file: %v", err)
	}

	client := testAccRegistryClient(t, regAddr)

	var stagingDigest, sbomDigest string

	config := fmt.Sprintf(`
provider "oras" {
  registry_auth {
    address    = %q
    plain_http = true
  }
}

resource "oras_artifact" "staging_app" {
  destination   = %q
  artifact_type = "application/vnd.example.wasm.v1"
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
  destination   = %q
  artifact_type = "application/spdx+json"
  subject       = oras_artifact.staging_app.destination
  files = [
    {
      path = %q
    }
  ]
  delete_on_destroy = true
  depends_on        = [oras_artifact.staging_app]
}

resource "oras_artifact" "prod_app" {
  source            = oras_artifact.staging_app.destination
  destination       = %q
  copy_referrers    = true
  delete_on_destroy = true
  depends_on        = [oras_artifact.staging_sbom]
}
`, regAddr, stagingDest, wasmPath, stagingSBOMDest, sbomPath, prodDest)

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories(),
		Steps: []resource.TestStep{
			// Step 1: Push local wasm artifact to staging, attach SBOM via subject,
			// verify staging Referrers API returns the SBOM, promote to prod with
			// copy_referrers = true, and verify both root and SBOM arrive with identical digests.
			{
				Config: config,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrSet("oras_artifact.staging_app", "digest"),
					resource.TestCheckResourceAttr("oras_artifact.staging_app", "layer_digests.#", "1"),
					resource.TestCheckResourceAttrSet("oras_artifact.staging_sbom", "digest"),
					resource.TestCheckResourceAttr("oras_artifact.prod_app", "referrer_digests.#", "1"),
					func(s *terraform.State) error {
						ctx := context.Background()
						stagingDigest = s.RootModule().Resources["oras_artifact.staging_app"].Primary.Attributes["digest"]
						sbomDigest = s.RootModule().Resources["oras_artifact.staging_sbom"].Primary.Attributes["digest"]
						prodDigest := s.RootModule().Resources["oras_artifact.prod_app"].Primary.Attributes["digest"]
						prodRef0 := s.RootModule().Resources["oras_artifact.prod_app"].Primary.Attributes["referrer_digests.0"]

						if prodDigest != stagingDigest {
							return fmt.Errorf("prod root digest %q != staging root digest %q", prodDigest, stagingDigest)
						}
						if prodRef0 != sbomDigest {
							return fmt.Errorf("prod referrer_digests.0 %q != staging sbom digest %q", prodRef0, sbomDigest)
						}

						// Query staging Referrers endpoint directly.
						stagingRef, err := properties.NewReference(stagingDest)
						if err != nil {
							return err
						}
						stagingRepo, err := client.RemoteRepository(stagingRef)
						if err != nil {
							return err
						}
						stagingRootDesc, err := stagingRepo.Resolve(ctx, "v1")
						if err != nil {
							return fmt.Errorf("resolve staging root: %w", err)
						}
						var stagingReferrers []ocispec.Descriptor
						if err := stagingRepo.Referrers(ctx, stagingRootDesc, "", func(refs []ocispec.Descriptor) error {
							stagingReferrers = append(stagingReferrers, refs...)
							return nil
						}); err != nil {
							return fmt.Errorf("query staging Referrers API: %w", err)
						}
						if len(stagingReferrers) != 1 || stagingReferrers[0].Digest.String() != sbomDigest {
							return fmt.Errorf("expected staging Referrers to contain SBOM %s, got %+v", sbomDigest, stagingReferrers)
						}

						// Query prod Referrers endpoint directly.
						prodRef, err := properties.NewReference(prodDest)
						if err != nil {
							return err
						}
						prodRepo, err := client.RemoteRepository(prodRef)
						if err != nil {
							return err
						}
						prodRootDesc, err := prodRepo.Resolve(ctx, "v1")
						if err != nil {
							return fmt.Errorf("resolve prod root: %w", err)
						}
						if prodRootDesc.Digest.String() != stagingDigest {
							return fmt.Errorf("live prod root digest %s != staging %s", prodRootDesc.Digest, stagingDigest)
						}
						var prodReferrers []ocispec.Descriptor
						if err := prodRepo.Referrers(ctx, prodRootDesc, "", func(refs []ocispec.Descriptor) error {
							prodReferrers = append(prodReferrers, refs...)
							return nil
						}); err != nil {
							return fmt.Errorf("query prod Referrers API: %w", err)
						}
						if len(prodReferrers) != 1 || prodReferrers[0].Digest.String() != sbomDigest {
							return fmt.Errorf("expected prod Referrers to contain SBOM %s, got %+v", sbomDigest, prodReferrers)
						}
						return nil
					},
				),
			},
			// Step 2: Modify local source file on disk and verify terraform plan detects drift.
			{
				PreConfig: func() {
					if err := os.WriteFile(wasmPath, modifiedWasm, 0600); err != nil {
						t.Fatalf("modify wasm file: %v", err)
					}
				},
				Config:             config,
				PlanOnly:           true,
				ExpectNonEmptyPlan: true,
			},
			// Step 3: Restore local file and delete destination SBOM referrer from prod;
			// verify terraform plan detects referrer drift on prod_app.
			{
				PreConfig: func() {
					if err := os.WriteFile(wasmPath, origWasm, 0600); err != nil {
						t.Fatalf("restore wasm file: %v", err)
					}
					ctx := context.Background()
					prodRef, err := properties.NewReference(prodDest)
					if err != nil {
						t.Fatalf("parse prod ref: %v", err)
					}
					prodRepo, err := client.RemoteRepository(prodRef)
					if err != nil {
						t.Fatalf("open prod repo: %v", err)
					}
					sbomDesc, err := prodRepo.Resolve(ctx, sbomDigest)
					if err != nil {
						t.Fatalf("resolve prod sbom %s: %v", sbomDigest, err)
					}
					if err := prodRepo.Delete(ctx, sbomDesc); err != nil {
						t.Fatalf("delete prod sbom referrer %s: %v", sbomDigest, err)
					}
				},
				Config:             config,
				PlanOnly:           true,
				ExpectNonEmptyPlan: true,
			},
			// Step 4: Apply reconciles the deleted destination referrer cleanly via in-place update.
			{
				Config: config,
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction("oras_artifact.staging_app", plancheck.ResourceActionNoop),
						plancheck.ExpectResourceAction("oras_artifact.staging_sbom", plancheck.ResourceActionNoop),
						plancheck.ExpectResourceAction("oras_artifact.prod_app", plancheck.ResourceActionUpdate),
					},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("oras_artifact.prod_app", "referrer_digests.#", "1"),
					resource.TestCheckResourceAttrWith("oras_artifact.prod_app", "referrer_digests.0", func(got string) error {
						if got != sbomDigest {
							return fmt.Errorf("expected reconciled prod referrer %q, got %q", sbomDigest, got)
						}
						return nil
					}),
				),
			},
		},
	})
}

func TestAccArtifactResource_LegacySuffixTagsAndDeleteOnDestroy(t *testing.T) {
	if os.Getenv("TF_ACC") == "" {
		t.Skip("skipping acceptance test because TF_ACC is not set")
	}

	regAddr := testAccRegistryAddress(t)
	runID := fmt.Sprintf("acc-legacy-%d", time.Now().UnixNano())
	srcRepoName := fmt.Sprintf("%s/src/pkg", runID)
	dstRepoName := fmt.Sprintf("%s/dst/pkg", runID)
	srcDest := fmt.Sprintf("%s/%s:v1", regAddr, srcRepoName)
	dstDest := fmt.Sprintf("%s/%s:v1", regAddr, dstRepoName)

	tmpDir := t.TempDir()
	pkgPath := filepath.Join(tmpDir, "pkg.tar.gz")
	sigPath := filepath.Join(tmpDir, "pkg.sig")
	if err := os.WriteFile(pkgPath, []byte("tar-gz-artifact-bytes"), 0600); err != nil {
		t.Fatalf("write pkg file: %v", err)
	}
	if err := os.WriteFile(sigPath, []byte("cosign-sig-payload"), 0600); err != nil {
		t.Fatalf("write sig file: %v", err)
	}

	// Pre-seed the source repository with a root artifact + Cosign-style `.sig` tag.
	ctx := context.Background()
	client := testAccRegistryClient(t, regAddr)
	srcRef, err := properties.NewReference(srcDest)
	if err != nil {
		t.Fatalf("parse src ref: %v", err)
	}
	srcRepo, err := client.RemoteRepository(srcRef)
	if err != nil {
		t.Fatalf("open src repo: %v", err)
	}
	rootRes, err := PackAndPushFiles(ctx, srcRepo, "v1", PackFilesOptions{
		Files:        []LocalFileInput{{Path: pkgPath}},
		ArtifactType: "application/vnd.example.pkg.v1",
	})
	if err != nil {
		t.Fatalf("seed source artifact: %v", err)
	}
	legacySigTag := LegacySuffixTag(rootRes.Descriptor.Digest, ".sig")
	sigRes, err := PackAndPushFiles(ctx, srcRepo, legacySigTag, PackFilesOptions{
		Files:        []LocalFileInput{{Path: sigPath, MediaType: "application/vnd.dev.cosign.simplesigning.v1+json"}},
		ArtifactType: "application/vnd.dev.cosign.artifact.sig.v1+json",
	})
	if err != nil {
		t.Fatalf("seed legacy .sig tag: %v", err)
	}

	config := fmt.Sprintf(`
provider "oras" {
  plain_http = true
}

resource "oras_artifact" "promoted" {
  source            = %q
  destination       = %q
  copy_referrers    = true
  copy_tag_suffixes = [".sig", ".sbom", ".att"]
  delete_on_destroy = true
}
`, srcDest, dstDest)

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories(),
		CheckDestroy: func(_ *terraform.State) error {
			dstRef, err := properties.NewReference(dstDest)
			if err != nil {
				return err
			}
			dstRepo, err := client.RemoteRepository(dstRef)
			if err != nil {
				return err
			}
			if _, err := dstRepo.Resolve(ctx, "v1"); err == nil {
				return fmt.Errorf("expected %s to be deleted after terraform destroy with delete_on_destroy=true", dstDest)
			}
			return nil
		},
		Steps: []resource.TestStep{
			{
				Config: config,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("oras_artifact.promoted", "digest", rootRes.Descriptor.Digest.String()),
					resource.TestCheckResourceAttr("oras_artifact.promoted", "referrer_digests.#", "1"),
					resource.TestCheckResourceAttr("oras_artifact.promoted", "referrer_digests.0", sigRes.Descriptor.Digest.String()),
				),
			},
		},
	})
}

func TestAccArtifactResource_UntaggedReferrerDigestInterpolationAndDirectory(t *testing.T) {
	if os.Getenv("TF_ACC") == "" {
		t.Skip("skipping acceptance test because TF_ACC is not set")
	}

	regAddr := testAccRegistryAddress(t)
	runID := fmt.Sprintf("acc-untagged-%d", time.Now().UnixNano())
	stagingRepoName := fmt.Sprintf("%s/staging/bundle", runID)
	prodRepoName := fmt.Sprintf("%s/prod/bundle", runID)
	stagingRepoAddr := fmt.Sprintf("%s/%s", regAddr, stagingRepoName)
	stagingDest := fmt.Sprintf("%s:v1", stagingRepoAddr)
	prodDest := fmt.Sprintf("%s/%s:v1", regAddr, prodRepoName)

	tmpDir := t.TempDir()
	bundleDir := filepath.Join(tmpDir, "bundle-dir")
	if err := os.MkdirAll(bundleDir, 0700); err != nil {
		t.Fatalf("mkdir bundleDir: %v", err)
	}
	cfgFile := filepath.Join(bundleDir, "app.yaml")
	if err := os.WriteFile(cfgFile, []byte("version: 1\n"), 0600); err != nil {
		t.Fatalf("write cfgFile: %v", err)
	}
	sbomPath := filepath.Join(tmpDir, "bundle.spdx.json")
	if err := os.WriteFile(sbomPath, []byte(`{"spdxVersion":"SPDX-2.3","name":"bundle"}`), 0600); err != nil {
		t.Fatalf("write sbomPath: %v", err)
	}

	client := testAccRegistryClient(t, regAddr)
	var firstRootDigest, lastSBOMDigest string

	config := fmt.Sprintf(`
provider "oras" {
  registry_auth {
    address    = %q
    plain_http = true
  }
}

resource "oras_artifact" "staging_bundle" {
  destination   = %q
  artifact_type = "application/vnd.example.bundle.v1"
  files = [
    { path = %q },
  ]
  delete_on_destroy = true
}

resource "oras_artifact" "staging_sbom" {
  destination   = %q
  artifact_type = "application/spdx+json"
  subject       = "%s@${oras_artifact.staging_bundle.digest}"
  files = [
    { path = %q },
  ]
  delete_on_destroy = true
}

resource "oras_artifact" "prod_bundle" {
  source            = "%s@${oras_artifact.staging_bundle.digest}"
  destination       = %q
  copy_referrers    = true
  delete_on_destroy = true
  depends_on        = [oras_artifact.staging_sbom]
}
`, regAddr, stagingDest, bundleDir, stagingRepoAddr, stagingRepoAddr, sbomPath, stagingRepoAddr, prodDest)

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories(),
		CheckDestroy: func(_ *terraform.State) error {
			ctx := context.Background()
			stagingRef, err := properties.NewReference(stagingDest)
			if err != nil {
				return err
			}
			stagingRepo, err := client.RemoteRepository(stagingRef)
			if err != nil {
				return err
			}
			if _, err := stagingRepo.Resolve(ctx, "v1"); err == nil {
				return fmt.Errorf("expected %s to be deleted after destroy", stagingDest)
			}
			if lastSBOMDigest != "" {
				if _, err := stagingRepo.Resolve(ctx, lastSBOMDigest); err == nil {
					return fmt.Errorf("expected untagged SBOM %s to be deleted after destroy", lastSBOMDigest)
				}
			}
			prodRef, err := properties.NewReference(prodDest)
			if err != nil {
				return err
			}
			prodRepo, err := client.RemoteRepository(prodRef)
			if err != nil {
				return err
			}
			if _, err := prodRepo.Resolve(ctx, "v1"); err == nil {
				return fmt.Errorf("expected %s to be deleted after destroy", prodDest)
			}
			return nil
		},
		Steps: []resource.TestStep{
			// Step 1: Pack directory, attach untagged SBOM via digest interpolation, promote via digest interpolation.
			{
				Config: config,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("oras_artifact.staging_bundle", "layer_digests.#", "1"),
					resource.TestCheckResourceAttr("oras_artifact.prod_bundle", "referrer_digests.#", "1"),
					func(s *terraform.State) error {
						ctx := context.Background()
						firstRootDigest = s.RootModule().Resources["oras_artifact.staging_bundle"].Primary.Attributes["digest"]
						lastSBOMDigest = s.RootModule().Resources["oras_artifact.staging_sbom"].Primary.Attributes["digest"]
						prodDigest := s.RootModule().Resources["oras_artifact.prod_bundle"].Primary.Attributes["digest"]
						prodRef0 := s.RootModule().Resources["oras_artifact.prod_bundle"].Primary.Attributes["referrer_digests.0"]
						if prodDigest != firstRootDigest {
							return fmt.Errorf("prod digest %q != staging %q", prodDigest, firstRootDigest)
						}
						if prodRef0 != lastSBOMDigest {
							return fmt.Errorf("prod referrer %q != sbom %q", prodRef0, lastSBOMDigest)
						}
						// Confirm directory layer has tar+gzip mediaType on the live registry.
						stagingRef, err := properties.NewReference(stagingDest)
						if err != nil {
							return err
						}
						stagingRepo, err := client.RemoteRepository(stagingRef)
						if err != nil {
							return err
						}
						desc, err := stagingRepo.Resolve(ctx, "v1")
						if err != nil {
							return err
						}
						inspected, err := InspectManifest(ctx, stagingRepo, desc)
						if err != nil {
							return err
						}
						if len(inspected.Layers) != 1 || inspected.Layers[0].MediaType != ocispec.MediaTypeImageLayerGzip {
							return fmt.Errorf("expected directory layer mediaType %q, got %+v", ocispec.MediaTypeImageLayerGzip, inspected.Layers)
						}
						return nil
					},
				),
			},
			// Step 2: Modify a file inside the packed directory -> single-apply convergence across all 3 resources.
			{
				PreConfig: func() {
					if err := os.WriteFile(cfgFile, []byte("version: 2\n"), 0600); err != nil {
						t.Fatalf("update cfgFile: %v", err)
					}
				},
				Config: config,
				Check: func(s *terraform.State) error {
					newRoot := s.RootModule().Resources["oras_artifact.staging_bundle"].Primary.Attributes["digest"]
					newSBOM := s.RootModule().Resources["oras_artifact.staging_sbom"].Primary.Attributes["digest"]
					prodRoot := s.RootModule().Resources["oras_artifact.prod_bundle"].Primary.Attributes["digest"]
					prodRef := s.RootModule().Resources["oras_artifact.prod_bundle"].Primary.Attributes["referrer_digests.0"]
					lastSBOMDigest = newSBOM
					if newRoot == firstRootDigest {
						return fmt.Errorf("expected staging_bundle digest to change after modifying directory")
					}
					if prodRoot != newRoot {
						return fmt.Errorf("prod digest %q != new staging %q", prodRoot, newRoot)
					}
					if prodRef != newSBOM {
						return fmt.Errorf("prod referrer %q != new sbom %q", prodRef, newSBOM)
					}
					return nil
				},
			},
		},
	})
}
