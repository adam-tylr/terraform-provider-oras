# Mode B — Pack and push a local OCI artifact to a staging repository
resource "oras_artifact" "staging_wasm" {
  destination   = "registry.example.com/staging/service:v1.2.0"
  artifact_type = "application/vnd.example.wasm.v1"

  annotations = {
    "org.opencontainers.image.source"  = "https://github.com/example/service"
    "org.opencontainers.image.version" = "1.2.0"
  }

  files = [
    {
      path       = "${path.module}/dist/service.wasm"
      media_type = "application/wasm"
      name       = "service.wasm"
    }
  ]
}

# Mode B — Attach a local SBOM to the staging artifact as an OCI 1.1 referrer
resource "oras_artifact" "staging_sbom" {
  destination   = "registry.example.com/staging/service:v1.2.0-sbom"
  artifact_type = "application/spdx+json"
  subject       = "registry.example.com/staging/service@${oras_artifact.staging_wasm.digest}"

  files = [
    {
      path = "${path.module}/dist/service.spdx.json"
    }
  ]
}

# Mode A — Promote the staging artifact and all its OCI 1.1 referrers
# (plus any legacy Cosign .sig/.sbom/.att tags) to production
resource "oras_artifact" "prod_wasm" {
  source            = oras_artifact.staging_wasm.destination
  destination       = "registry.example.com/prod/service:v1.2.0"
  copy_referrers    = true
  copy_tag_suffixes = [".sig", ".sbom", ".att"]
  delete_on_destroy = false

  depends_on = [oras_artifact.staging_sbom]
}
