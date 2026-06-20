package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	plugin "github.com/concord-dev/concord-plugin-sdk/plugin"
)

func TestCapabilities_AdvertisesEveryHandler(t *testing.T) {
	caps := plugin.NewSimpleAdapter(vCollector{}).Capabilities()
	assert.Equal(t, "vault", caps.Source)
	for _, want := range []string{typeSealStatus, typeAuditDevices, typeAuthMethods, typePolicies} {
		assert.Contains(t, caps.SupportedTypes, want)
	}
}

func TestClassifySealStatus(t *testing.T) {
	c, _ := classifySealStatus(sealStatus{Initialized: true, Sealed: false, T: 3, N: 5})
	assert.True(t, c)

	c, r := classifySealStatus(sealStatus{Initialized: true, Sealed: true})
	assert.False(t, c)
	assert.Contains(t, r, "sealed")

	c, r = classifySealStatus(sealStatus{Initialized: false})
	assert.False(t, c)
	assert.Contains(t, r, "initialized")

	c, r = classifySealStatus(sealStatus{Initialized: true, Sealed: false, T: 1})
	assert.False(t, c)
	assert.Contains(t, r, "threshold")
}

func TestHandleAuditDevices_FlagsEmpty(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "tok", r.Header.Get("X-Vault-Token"))
		switch {
		case strings.HasSuffix(r.URL.Path, "/audit"):
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	t.Setenv(envAddr, srv.URL)
	t.Setenv(envToken, "tok")
	out, err := (vCollector{}).Handlers()[1].Handle(context.Background(), plugin.EvidenceRef{Type: typeAuditDevices})
	require.NoError(t, err)
	devices := out.(map[string]any)["audit_devices"].([]item)
	require.Len(t, devices, 1)
	assert.False(t, devices[0].Compliant)
	assert.Equal(t, "_aggregate", devices[0].Name)
}

func TestHandleAuthMethods_FlagsMFAGap(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{
				"token/": map[string]any{"type": "token"},
				"approle/": map[string]any{"type": "approle"},
			},
		})
	}))
	defer srv.Close()
	t.Setenv(envAddr, srv.URL)
	t.Setenv(envToken, "tok")
	out, err := (vCollector{}).Handlers()[2].Handle(context.Background(), plugin.EvidenceRef{Type: typeAuthMethods})
	require.NoError(t, err)
	methods := out.(map[string]any)["auth_methods"].([]item)
	var agg *item
	for i := range methods {
		if methods[i].Name == "_aggregate" {
			agg = &methods[i]
		}
	}
	require.NotNil(t, agg)
	assert.False(t, agg.Compliant)
}

func TestProbe_PassesWithFixtureDir(t *testing.T) {
	t.Setenv(envFixture, t.TempDir())
	require.NoError(t, (vCollector{}).Probe(context.Background()))
}

func TestLoadFixture_FailsOnMalformedJSON(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "vault_seal_status.json"), []byte("{not json"), 0o644))
	t.Setenv(envFixture, dir)
	_, err := (vCollector{}).Handlers()[0].Handle(context.Background(), plugin.EvidenceRef{Type: typeSealStatus})
	require.Error(t, err)
}
