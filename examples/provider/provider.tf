# Uses ~/.docker/config.json and configured credential helpers by default,
# with optional explicit per-registry overrides.
provider "oras" {
  registry_auth {
    address  = "ghcr.io"
    username = var.ghcr_username
    password = var.ghcr_token
  }

  # Optional: connect to a local/internal registry over plain HTTP
  registry_auth {
    address    = "localhost:5000"
    plain_http = true
  }
}
