# Terraform Provider ORAS

`terraform-provider-oras` is a Terraform provider for declaratively managing OCI artifacts using [`github.com/oras-project/oras-go/v3`](https://github.com/oras-project/oras-go) and [`terraform-plugin-framework`](https://github.com/hashicorp/terraform-plugin-framework).

## Features

- **Unified `oras_artifact` resource** backed by a single `oras.Target` execution pipeline:
  - **Registry copy (`source` mode):** Copies remote OCI artifacts between registries with recursive OCI 1.1 `subject` referrer graph traversal (`oras.ExtendedCopy`), automatic OCI referrer tag-schema fallback, and optional legacy Cosign-style tag suffix copying (`.sig`, `.sbom`, `.att`).
  - **Local file push (`files` mode):** Stages local files/directories in an `oras-go/v3` `file.Store`, packs an OCI 1.1 manifest with custom `artifact_type`, `annotations`, and optional `subject` attachment, and pushes via `oras.Copy`.
- **Declarative drift detection:**
  - Detects missing or overwritten destination manifests.
  - In `source` mode, detects upstream mutable tag changes as well as missing destination referrers.
  - In `files` mode, re-computes local file digests on disk and detects content, metadata, or `subject` drift.
- **Flexible authentication & transport:**
  - Automatically uses `~/.docker/config.json` and configured Docker credential helpers via `oras-go/v3`'s `credentials` package.
  - Supports explicit per-registry `registry_auth` blocks (`username`/`password` or base64 `auth`) plus global and per-registry `insecure` and `plain_http` flags.

## Usage

```hcl
provider "oras" {
  registry_auth {
    address  = "ghcr.io"
    username = var.ghcr_username
    password = var.ghcr_token
  }
}

resource "oras_artifact" "app" {
  destination   = "registry.example.com/staging/app:v1.0.0"
  artifact_type = "application/vnd.example.wasm.v1"
  files = [
    {
      path = "${path.module}/dist/app.wasm"
    }
  ]
}

resource "oras_artifact" "sbom" {
  destination   = "registry.example.com/staging/app:v1.0.0-sbom"
  artifact_type = "application/spdx+json"
  subject       = "registry.example.com/staging/app@${oras_artifact.app.digest}"
  files = [
    {
      path = "${path.module}/dist/app.spdx.json"
    }
  ]
}

resource "oras_artifact" "prod" {
  source         = oras_artifact.app.destination
  destination    = "registry.example.com/prod/app:v1.0.0"
  copy_referrers = true
  depends_on     = [oras_artifact.sbom]
}
```

## Development

```bash
# Build and install locally
make install

# Run vet and in-memory unit tests
make vet
make test

# Regenerate documentation with tfplugindocs
make generate

# Run end-to-end acceptance tests against a local OCI registry (e.g., Zot)
docker run -d --name oras-test-zot -p 5000:5000 ghcr.io/project-zot/zot:latest
ORAS_TEST_REGISTRY=127.0.0.1:5000 make testacc
docker rm -f oras-test-zot
```
