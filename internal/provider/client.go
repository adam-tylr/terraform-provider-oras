// Copyright (c) Adam Tyler
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"fmt"
	"strings"
	"sync"

	"github.com/oras-project/oras-go/v3"
	"github.com/oras-project/oras-go/v3/registry/remote"
	"github.com/oras-project/oras-go/v3/registry/remote/auth"
	"github.com/oras-project/oras-go/v3/registry/remote/credentials"
	"github.com/oras-project/oras-go/v3/registry/remote/properties"
)

// TargetResolver resolves a parsed OCI reference into an ORAS GraphTarget
// backed by a remote repository or an in-memory store (for tests).
type TargetResolver interface {
	Repository(ctx context.Context, ref properties.Reference) (oras.GraphTarget, error)
}

// RegistryAuthConfig holds per-registry authentication and transport overrides
// parsed from provider "oras" configuration.
type RegistryAuthConfig struct {
	Address   string
	Username  string
	Password  string
	Auth      string
	Insecure  *bool
	PlainHTTP *bool
}

// ClientConfig configures a RegistryClient.
type ClientConfig struct {
	UserAgent       string
	Insecure        bool
	PlainHTTP       bool
	RegistryAuths   []RegistryAuthConfig
	CredentialStore credentials.Getter // Optional override; defaults to Docker config store.
}

type resolvedRegistryOverride struct {
	credential credentials.Credential
	insecure   *bool
	plainHTTP  *bool
}

// RegistryClient constructs ORAS v3 remote.Repository targets using
// remote.ClientBuilder, combining Docker credential stores/helpers with
// explicit provider-level registry_auth overrides.
type RegistryClient struct {
	builder          *remote.ClientBuilder
	insecure         bool
	plainHTTP        bool
	overrides        map[string]resolvedRegistryOverride
	credStoreWarning string

	cacheMu sync.Mutex
	caches  map[string]auth.Cache
}

// CredentialStoreWarning returns any non-fatal warning encountered while
// loading the default Docker credential store.
func (c *RegistryClient) CredentialStoreWarning() string {
	return c.credStoreWarning
}

// NewRegistryClient creates a new RegistryClient from provider configuration.
func NewRegistryClient(cfg ClientConfig) (*RegistryClient, error) {
	credStore := cfg.CredentialStore
	var credStoreWarning string
	if credStore == nil {
		ds, err := credentials.NewStoreFromDocker(credentials.StoreOptions{})
		if err != nil {
			credStoreWarning = fmt.Sprintf("Failed to load default Docker credential store (continuing with explicit registry_auth only): %s", err)
		} else {
			credStore = ds
		}
	}

	overrides := make(map[string]resolvedRegistryOverride, len(cfg.RegistryAuths))
	for _, ra := range cfg.RegistryAuths {
		key := normalizeRegistryAddress(ra.Address)
		if key == "" {
			return nil, fmt.Errorf("registry_auth address cannot be empty")
		}
		if _, exists := overrides[key]; exists {
			return nil, fmt.Errorf("duplicate registry_auth block for registry %q (normalized address %q)", ra.Address, key)
		}

		var cred credentials.Credential
		if ra.Auth != "" || ra.Username != "" || ra.Password != "" {
			var err error
			cred, err = credentials.NewCredential(credentials.AuthConfig{
				Username: ra.Username,
				Password: ra.Password,
				Auth:     ra.Auth,
			})
			if err != nil {
				return nil, fmt.Errorf("invalid credentials for registry %q: %w", ra.Address, err)
			}
		}

		overrides[key] = resolvedRegistryOverride{
			credential: cred,
			insecure:   ra.Insecure,
			plainHTTP:  ra.PlainHTTP,
		}
	}

	rc := &RegistryClient{
		insecure:         cfg.Insecure,
		plainHTTP:        cfg.PlainHTTP,
		overrides:        overrides,
		credStoreWarning: credStoreWarning,
		caches:           make(map[string]auth.Cache),
	}

	builder := remote.NewClientBuilder()
	builder.CredentialStore = credStore
	builder.UserAgent = cfg.UserAgent
	builder.CacheFactory = func(reg string) auth.Cache {
		norm := normalizeRegistryAddress(reg)
		rc.cacheMu.Lock()
		defer rc.cacheMu.Unlock()
		if c, ok := rc.caches[norm]; ok {
			return c
		}
		c := auth.NewCache()
		rc.caches[norm] = c
		return c
	}
	rc.builder = builder

	return rc, nil
}

// Repository constructs an ORAS v3 remote.Repository for the given reference.
func (c *RegistryClient) Repository(_ context.Context, ref properties.Reference) (oras.GraphTarget, error) {
	return c.RemoteRepository(ref)
}

// RemoteRepository builds the concrete *remote.Repository for a parsed OCI reference.
func (c *RegistryClient) RemoteRepository(ref properties.Reference) (*remote.Repository, error) {
	props := properties.NewRegistryFromReference(properties.Reference{
		Registry:   ref.Registry,
		Repository: ref.Repository,
	})
	props.Transport.Insecure = c.insecure
	props.Transport.PlainHTTP = c.plainHTTP

	if ov, ok := c.lookupOverride(ref); ok {
		if ov.credential != credentials.EmptyCredential {
			props.Credential = ov.credential
		}
		if ov.insecure != nil {
			props.Transport.Insecure = *ov.insecure
		}
		if ov.plainHTTP != nil {
			props.Transport.PlainHTTP = *ov.plainHTTP
		}
	}

	repo, err := c.builder.NewRepository(props)
	if err != nil {
		return nil, fmt.Errorf("failed to create ORAS repository client for %s/%s: %w", ref.Registry, ref.Repository, err)
	}
	return repo, nil
}

func (c *RegistryClient) lookupOverride(ref properties.Reference) (resolvedRegistryOverride, bool) {
	// Check exact normalized registry first, then canonicalized host (handles docker.io aliases).
	for _, candidate := range []string{
		normalizeRegistryAddress(ref.Registry),
		normalizeRegistryAddress(ref.Host()),
	} {
		if ov, ok := c.overrides[candidate]; ok {
			return ov, true
		}
	}
	return resolvedRegistryOverride{}, false
}

// normalizeRegistryAddress strips scheme prefixes and trailing paths/slashes
// and canonicalizes Docker Hub aliases so registry_auth lookups match reliably.
func normalizeRegistryAddress(addr string) string {
	addr = strings.ToLower(strings.TrimSpace(addr))
	addr = strings.TrimPrefix(addr, "oci://")
	addr = strings.TrimPrefix(addr, "https://")
	addr = strings.TrimPrefix(addr, "http://")
	addr = strings.TrimRight(addr, "/")
	if idx := strings.IndexByte(addr, '/'); idx != -1 {
		addr = addr[:idx]
	}
	switch addr {
	case "docker.io", "index.docker.io", "registry-1.docker.io":
		return "registry-1.docker.io"
	default:
		return addr
	}
}
