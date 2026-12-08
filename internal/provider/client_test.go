// Copyright (c) Adam Tyler
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"context"
	"encoding/base64"
	"net/http"
	"strings"
	"testing"

	"github.com/oras-project/oras-go/v3/registry/remote/auth"
	"github.com/oras-project/oras-go/v3/registry/remote/credentials"
	"github.com/oras-project/oras-go/v3/registry/remote/properties"
	"github.com/oras-project/oras-go/v3/registry/remote/retry"
)

type staticGetter map[string]credentials.Credential

func (g staticGetter) Get(_ context.Context, serverAddress string) (credentials.Credential, error) {
	if c, ok := g[serverAddress]; ok {
		return c, nil
	}
	return credentials.EmptyCredential, nil
}

func TestNormalizeRegistryAddress(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"https://ghcr.io/", "ghcr.io"},
		{"HTTPS://GHCR.IO/", "ghcr.io"},
		{"http://localhost:5000", "localhost:5000"},
		{"HTTP://LOCALHOST:5000/v2/", "localhost:5000"},
		{"oci://REGISTRY.Example.COM/foo/bar", "registry.example.com"},
		{"  OCI://Index.Docker.IO/v1/  ", "registry-1.docker.io"},
		{"docker.io", "registry-1.docker.io"},
		{"index.docker.io", "registry-1.docker.io"},
		{"https://index.docker.io/v1/", "registry-1.docker.io"},
		{"registry-1.docker.io", "registry-1.docker.io"},
	}

	for _, tc := range cases {
		got := normalizeRegistryAddress(tc.in)
		if got != tc.want {
			t.Errorf("normalizeRegistryAddress(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestNewRegistryClientOverridesAndFallback(t *testing.T) {
	ctx := context.Background()
	boolTrue := true
	boolFalse := false

	fallbackStore := staticGetter{
		"ghcr.io":                     {Username: "docker-user", Password: "docker-password"},
		"internal.local:5000":         {Username: "fallback-user", Password: "fallback-pass"},
		"https://index.docker.io/v1/": {Username: "hub-docker-user", Password: "hub-docker-pass"},
	}

	ecrAuth := base64.StdEncoding.EncodeToString([]byte("AWS:ecr-secret-token"))

	client, err := NewRegistryClient(ClientConfig{
		UserAgent:       "terraform-provider-oras/test",
		Insecure:        false,
		PlainHTTP:       false,
		CredentialStore: fallbackStore,
		RegistryAuths: []RegistryAuthConfig{
			{
				Address:  "https://ghcr.io/",
				Username: "override-user",
				Password: "override-pass",
			},
			{
				Address: "123456789.dkr.ecr.us-east-1.amazonaws.com",
				Auth:    ecrAuth,
			},
			{
				Address:   "internal.local:5000",
				PlainHTTP: &boolTrue,
				Insecure:  &boolTrue,
			},
			{
				Address:   "index.docker.io",
				Username:  "explicit-hub-user",
				Password:  "explicit-hub-pass",
				PlainHTTP: &boolFalse,
			},
		},
	})
	if err != nil {
		t.Fatalf("NewRegistryClient failed: %v", err)
	}

	// 1. Explicit username/password overrides Docker config store.
	ghcrRef, _ := properties.NewReference("ghcr.io/org/app:v1")
	ghcrRepo, err := client.RemoteRepository(ghcrRef)
	if err != nil {
		t.Fatalf("RemoteRepository(ghcr.io) failed: %v", err)
	}
	if ghcrRepo.Registry.PlainHTTP {
		t.Fatalf("expected ghcr.io PlainHTTP=false")
	}
	authClient, ok := ghcrRepo.Registry.Client.(*auth.Client)
	if !ok {
		t.Fatalf("expected *auth.Client for ghcr.io, got %T", ghcrRepo.Registry.Client)
	}
	cred, err := authClient.CredentialFunc(ctx, properties.Resource{Registry: "ghcr.io", Path: "org/app"})
	if err != nil {
		t.Fatalf("CredentialFunc(ghcr.io) failed: %v", err)
	}
	if cred.Username != "override-user" || cred.Password != "override-pass" {
		t.Fatalf("expected override credentials for ghcr.io, got %+v", cred)
	}

	// 2. Base64 auth decodes properly.
	ecrRef, _ := properties.NewReference("123456789.dkr.ecr.us-east-1.amazonaws.com/repo:v1")
	ecrRepo, err := client.RemoteRepository(ecrRef)
	if err != nil {
		t.Fatalf("RemoteRepository(ecr) failed: %v", err)
	}
	ecrClient, ok := ecrRepo.Registry.Client.(*auth.Client)
	if !ok {
		t.Fatalf("expected *auth.Client for ecr, got %T", ecrRepo.Registry.Client)
	}
	ecrCred, err := ecrClient.CredentialFunc(ctx, properties.Resource{
		Registry: "123456789.dkr.ecr.us-east-1.amazonaws.com",
		Path:     "repo",
	})
	if err != nil {
		t.Fatalf("CredentialFunc(ecr) failed: %v", err)
	}
	if ecrCred.Username != "AWS" || ecrCred.Password != "ecr-secret-token" {
		t.Fatalf("expected decoded ECR credentials, got %+v", ecrCred)
	}

	// 3. Transport-only override (plain_http + insecure) still falls back to Docker credential store.
	intRef, _ := properties.NewReference("internal.local:5000/team/pkg:v1")
	intRepo, err := client.RemoteRepository(intRef)
	if err != nil {
		t.Fatalf("RemoteRepository(internal) failed: %v", err)
	}
	if !intRepo.Registry.PlainHTTP {
		t.Fatalf("expected internal.local:5000 PlainHTTP=true")
	}
	intClient, ok := intRepo.Registry.Client.(*auth.Client)
	if !ok {
		t.Fatalf("expected *auth.Client for internal, got %T", intRepo.Registry.Client)
	}
	intCred, err := intClient.CredentialFunc(ctx, properties.Resource{
		Registry: "internal.local:5000",
		Path:     "team/pkg",
	})
	if err != nil {
		t.Fatalf("CredentialFunc(internal) failed: %v", err)
	}
	if intCred.Username != "fallback-user" || intCred.Password != "fallback-pass" {
		t.Fatalf("expected fallback credentials for internal.local:5000, got %+v", intCred)
	}

	// 4. Docker Hub alias: registry_auth for index.docker.io matches docker.io reference.
	hubRef, _ := properties.NewReference("docker.io/library/alpine:latest")
	hubRepo, err := client.RemoteRepository(hubRef)
	if err != nil {
		t.Fatalf("RemoteRepository(docker.io) failed: %v", err)
	}
	hubClient, ok := hubRepo.Registry.Client.(*auth.Client)
	if !ok {
		t.Fatalf("expected *auth.Client for docker.io, got %T", hubRepo.Registry.Client)
	}
	hubCred, err := hubClient.CredentialFunc(ctx, properties.Resource{
		Registry: "docker.io",
		Path:     "library/alpine",
	})
	if err != nil {
		t.Fatalf("CredentialFunc(docker.io) failed: %v", err)
	}
	if hubCred.Username != "explicit-hub-user" || hubCred.Password != "explicit-hub-pass" {
		t.Fatalf("expected docker.io override credentials, got %+v", hubCred)
	}
}

func TestNewRegistryClientValidationTransportAndCaching(t *testing.T) {
	boolFalse := false
	boolTrue := true

	// 1. Empty address fails.
	if _, err := NewRegistryClient(ClientConfig{
		CredentialStore: staticGetter{},
		RegistryAuths:   []RegistryAuthConfig{{Address: "   "}},
	}); err == nil {
		t.Fatalf("expected error for empty registry_auth address")
	}

	// 2. Duplicate normalized addresses (including Docker Hub aliases) fail.
	if _, err := NewRegistryClient(ClientConfig{
		CredentialStore: staticGetter{},
		RegistryAuths: []RegistryAuthConfig{
			{Address: "docker.io", Username: "u1", Password: "p1"},
			{Address: "https://index.docker.io/v1/", Username: "u2", Password: "p2"},
		},
	}); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("expected duplicate registry_auth error, got %v", err)
	}

	// 3. Invalid base64 auth fails.
	if _, err := NewRegistryClient(ClientConfig{
		CredentialStore: staticGetter{},
		RegistryAuths:   []RegistryAuthConfig{{Address: "ghcr.io", Auth: "!!!not-base64!!!"}},
	}); err == nil {
		t.Fatalf("expected error for invalid base64 auth")
	}

	// 4. Base64 auth missing ':' separator fails.
	noColon := base64.StdEncoding.EncodeToString([]byte("userwithoutcolon"))
	if _, err := NewRegistryClient(ClientConfig{
		CredentialStore: staticGetter{},
		RegistryAuths:   []RegistryAuthConfig{{Address: "ghcr.io", Auth: noColon}},
	}); err == nil {
		t.Fatalf("expected error for base64 auth missing colon")
	}

	// 5. Global Insecure=true / PlainHTTP=true overridden to false per registry,
	// User-Agent propagated, and auth.Cache shared across normalized host aliases.
	client, err := NewRegistryClient(ClientConfig{
		UserAgent:       "terraform-provider-oras/unit-test",
		Insecure:        true,
		PlainHTTP:       true,
		CredentialStore: staticGetter{},
		RegistryAuths: []RegistryAuthConfig{
			{
				Address:   "secure.example.com",
				Insecure:  &boolFalse,
				PlainHTTP: &boolFalse,
			},
			{
				Address:  "insecure.example.com",
				Insecure: &boolTrue,
			},
		},
	})
	if err != nil {
		t.Fatalf("NewRegistryClient failed: %v", err)
	}

	// Global defaults apply to unconfigured registry.
	defRef, _ := properties.NewReference("default.example.com/org/app:v1")
	defRepo, err := client.RemoteRepository(defRef)
	if err != nil {
		t.Fatalf("RemoteRepository(default) failed: %v", err)
	}
	if !defRepo.Registry.PlainHTTP {
		t.Fatalf("expected default.example.com PlainHTTP=true from global config")
	}
	defAuth, ok := defRepo.Registry.Client.(*auth.Client)
	if !ok {
		t.Fatalf("expected *auth.Client for default, got %T", defRepo.Registry.Client)
	}
	if gotUA := defAuth.Header.Get("User-Agent"); gotUA != "terraform-provider-oras/unit-test" {
		t.Fatalf("expected User-Agent terraform-provider-oras/unit-test, got %q", gotUA)
	}
	if !tlsInsecureSkipVerify(t, defAuth) {
		t.Fatalf("expected default.example.com TLS InsecureSkipVerify=true from global config")
	}

	// Per-registry overrides turn both PlainHTTP and Insecure back off.
	secRef, _ := properties.NewReference("secure.example.com/org/app:v1")
	secRepo, err := client.RemoteRepository(secRef)
	if err != nil {
		t.Fatalf("RemoteRepository(secure) failed: %v", err)
	}
	if secRepo.Registry.PlainHTTP {
		t.Fatalf("expected secure.example.com PlainHTTP=false override")
	}
	secAuth, ok := secRepo.Registry.Client.(*auth.Client)
	if !ok {
		t.Fatalf("expected *auth.Client for secure, got %T", secRepo.Registry.Client)
	}
	if tlsInsecureSkipVerify(t, secAuth) {
		t.Fatalf("expected secure.example.com TLS InsecureSkipVerify=false override")
	}

	// CacheFactory shares the same auth.Cache for the same normalized registry.
	hubRef1, _ := properties.NewReference("docker.io/library/alpine:latest")
	hubRef2, _ := properties.NewReference("index.docker.io/library/busybox:latest")
	hubRepo1, err := client.RemoteRepository(hubRef1)
	if err != nil {
		t.Fatalf("RemoteRepository(hub1) failed: %v", err)
	}
	hubRepo2, err := client.RemoteRepository(hubRef2)
	if err != nil {
		t.Fatalf("RemoteRepository(hub2) failed: %v", err)
	}
	hubAuth1, ok := hubRepo1.Registry.Client.(*auth.Client)
	if !ok {
		t.Fatalf("expected *auth.Client for hub1, got %T", hubRepo1.Registry.Client)
	}
	hubAuth2, ok := hubRepo2.Registry.Client.(*auth.Client)
	if !ok {
		t.Fatalf("expected *auth.Client for hub2, got %T", hubRepo2.Registry.Client)
	}
	if hubAuth1.Cache == nil || hubAuth1.Cache != hubAuth2.Cache {
		t.Fatalf("expected docker.io and index.docker.io to share the same auth.Cache instance")
	}
}

func tlsInsecureSkipVerify(t *testing.T, authClient *auth.Client) bool {
	t.Helper()
	rt := authClient.Client.Transport
	for rt != nil {
		switch tr := rt.(type) {
		case *http.Transport:
			return tr.TLSClientConfig != nil && tr.TLSClientConfig.InsecureSkipVerify
		case *retry.Transport:
			rt = tr.Base
		default:
			t.Fatalf("unexpected transport type %T", rt)
		}
	}
	t.Fatalf("could not find underlying *http.Transport")
	return false
}
