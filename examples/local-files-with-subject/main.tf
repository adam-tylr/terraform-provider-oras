terraform {
  required_providers {
    oras = {
      source = "adam-tylr/oras"
    }
  }
}

provider "oras" {
  plain_http = true
}

resource "oras_artifact" "bundle" {
  destination   = "localhost:5000/staging/bundle:v1.0.0"
  artifact_type = "application/vnd.example.bundle.v1"

  annotations = {
    "org.opencontainers.image.version" = "1.0.0"
  }

  files = [
    {
      path = "${path.module}/bundle.tar.gz"
    }
  ]

  delete_on_destroy = true
}

resource "oras_artifact" "bundle_sbom" {
  destination   = "localhost:5000/staging/bundle:v1.0.0-sbom"
  artifact_type = "application/spdx+json"
  subject       = "localhost:5000/staging/bundle@${oras_artifact.bundle.digest}"

  files = [
    {
      path = "${path.module}/bundle.spdx.json"
      name = "sbom.spdx.json"
    }
  ]

  delete_on_destroy = true
}

output "bundle_digest" {
  value = oras_artifact.bundle.digest
}

output "sbom_digest" {
  value = oras_artifact.bundle_sbom.digest
}
