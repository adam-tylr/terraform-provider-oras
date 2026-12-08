terraform {
  required_providers {
    oras = {
      source = "adam-tylr/oras"
    }
  }
}

provider "oras" {
  registry_auth {
    address  = "ghcr.io"
    username = var.source_username
    password = var.source_password
  }

  registry_auth {
    address = var.ecr_registry
    auth    = var.ecr_auth_token
  }
}

variable "source_username" {
  type = string
}

variable "source_password" {
  type      = string
  sensitive = true
}

variable "ecr_registry" {
  type = string
}

variable "ecr_auth_token" {
  type      = string
  sensitive = true
}

resource "oras_artifact" "promoted_chart" {
  source            = "ghcr.io/example-org/charts/app:1.4.0"
  destination       = "${var.ecr_registry}/charts/app:1.4.0"
  copy_referrers    = true
  copy_tag_suffixes = [".sig", ".sbom", ".att"]
  delete_on_destroy = false
}

output "promoted_digest" {
  value = oras_artifact.promoted_chart.digest
}

output "copied_referrers" {
  value = oras_artifact.promoted_chart.referrer_digests
}
