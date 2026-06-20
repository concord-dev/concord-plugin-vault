// concord-plugin-vault collects HashiCorp Vault seal status, audit devices, and auth methods.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	plugin "github.com/concord-dev/concord-plugin-sdk/plugin"
	"github.com/concord-dev/concord-plugin-sdk/plugin/evidence"
)

const (
	source  = "vault"
	version = "v0.1.0"

	typeSealStatus   = "vault_seal_status"
	typeAuditDevices = "vault_audit_devices"
	typeAuthMethods  = "vault_auth_methods"
	typePolicies     = "vault_policies"

	envAddr      = "VAULT_ADDR"
	envToken     = "VAULT_TOKEN"
	envNamespace = "VAULT_NAMESPACE"
	envFixture   = "CONCORD_VAULT_FIXTURE_DIR"

	defaultAddr = "http://127.0.0.1:8200"
)

var mfaCapableAuthTypes = map[string]bool{
	"okta":    true,
	"ldap":    true,
	"oidc":    true,
	"saml":    true,
	"github":  true,
	"jwt":     true,
	"radius":  true,
	"approle": false,
	"userpass": false,
	"token":    false,
}

type vCollector struct{}

func (vCollector) Source() string  { return source }
func (vCollector) Version() string { return version }

func (vCollector) Probe(ctx context.Context) error {
	if os.Getenv(envFixture) != "" {
		return nil
	}
	if os.Getenv(envAddr) == "" {
		return fmt.Errorf("set %s for live mode (or %s for offline)", envAddr, envFixture)
	}
	cli := newClient()
	if _, err := cli.getRaw(ctx, "/v1/sys/health?standbyok=true&sealedcode=200&uninitcode=200"); err != nil {
		return fmt.Errorf("probing vault health: %w", err)
	}
	return nil
}

func (vCollector) Handlers() []plugin.TypeHandler {
	return []plugin.TypeHandler{
		{Type: typeSealStatus, Description: "Vault seal status: must be unsealed, initialised, and within the configured min HA threshold", Handle: handleSealStatus},
		{Type: typeAuditDevices, Description: "Audit devices: at least one must be enabled (none = audit blind)", Handle: handleAuditDevices},
		{Type: typeAuthMethods, Description: "Auth methods inventory; flags absence of any MFA-capable method when required_mfa=true", Handle: handleAuthMethods},
		{Type: typePolicies, Description: "ACL policies inventory; flags absence of any non-default policy", Handle: handlePolicies},
	}
}

func handleSealStatus(ctx context.Context, ref plugin.EvidenceRef) (any, error) {
	items, ferr := loadFixture(ref)
	if ferr != nil {
		return nil, ferr
	}
	if items != nil {
		return wrap(items, "seal"), nil
	}
	cli := newClient()
	raw, err := cli.getRaw(ctx, "/v1/sys/seal-status")
	if err != nil {
		return nil, fmt.Errorf("fetching vault seal status: %w", err)
	}
	var s sealStatus
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, fmt.Errorf("decoding vault seal status: %w", err)
	}
	compliant, reason := classifySealStatus(s)
	out := []item{{
		Name:      "seal-status",
		Compliant: compliant,
		Reason:    reason,
		Detail: map[string]any{
			"sealed":         s.Sealed,
			"initialized":    s.Initialized,
			"threshold":      s.T,
			"shares":         s.N,
			"version":        s.Version,
			"cluster_id":     s.ClusterID,
			"cluster_name":   s.ClusterName,
			"recovery_seal":  s.RecoverySeal,
			"storage_type":   s.StorageType,
		},
	}}
	return wrap(out, "seal"), nil
}

func classifySealStatus(s sealStatus) (bool, string) {
	if !s.Initialized {
		return false, "vault is not initialized"
	}
	if s.Sealed {
		return false, "vault is sealed"
	}
	if s.T < 2 {
		return false, fmt.Sprintf("unseal threshold T=%d is below recommended minimum of 2", s.T)
	}
	return true, ""
}

func handleAuditDevices(ctx context.Context, ref plugin.EvidenceRef) (any, error) {
	items, ferr := loadFixture(ref)
	if ferr != nil {
		return nil, ferr
	}
	if items != nil {
		return wrap(items, "audit_devices"), nil
	}
	cli := newClient()
	raw, err := cli.getRaw(ctx, "/v1/sys/audit")
	if err != nil {
		return nil, fmt.Errorf("listing vault audit devices: %w", err)
	}
	devices, err := decodeMounts(raw)
	if err != nil {
		return nil, fmt.Errorf("decoding vault audit devices: %w", err)
	}
	out := make([]item, 0, len(devices)+1)
	for _, d := range devices {
		out = append(out, item{
			Name:      d.path,
			Compliant: true,
			Detail: map[string]any{
				"type":        d.kind,
				"description": d.description,
				"local":       d.local,
				"options":     d.options,
			},
		})
	}
	out = append(out, item{
		Name:      "_aggregate",
		Compliant: len(devices) > 0,
		Reason: func() string {
			if len(devices) == 0 {
				return "no audit devices enabled — every operation is logged nowhere"
			}
			return ""
		}(),
		Detail: map[string]any{"audit_device_count": len(devices)},
	})
	return wrap(out, "audit_devices"), nil
}

func handleAuthMethods(ctx context.Context, ref plugin.EvidenceRef) (any, error) {
	items, ferr := loadFixture(ref)
	if ferr != nil {
		return nil, ferr
	}
	if items != nil {
		return wrap(items, "auth_methods"), nil
	}
	requireMFA := evidence.Bool(ref.Params, "require_mfa_capable", true)
	cli := newClient()
	raw, err := cli.getRaw(ctx, "/v1/sys/auth")
	if err != nil {
		return nil, fmt.Errorf("listing vault auth methods: %w", err)
	}
	methods, err := decodeMounts(raw)
	if err != nil {
		return nil, fmt.Errorf("decoding vault auth methods: %w", err)
	}
	out := make([]item, 0, len(methods)+1)
	mfaCapableSeen := false
	for _, m := range methods {
		mfaCapable := mfaCapableAuthTypes[m.kind]
		if mfaCapable {
			mfaCapableSeen = true
		}
		out = append(out, item{
			Name:      strings.TrimSuffix(m.path, "/"),
			Compliant: true,
			Detail: map[string]any{
				"type":        m.kind,
				"description": m.description,
				"mfa_capable": mfaCapable,
				"local":       m.local,
			},
		})
	}
	out = append(out, item{
		Name:      "_aggregate",
		Compliant: !requireMFA || mfaCapableSeen,
		Reason: func() string {
			if requireMFA && !mfaCapableSeen {
				return "no MFA-capable auth method (oidc/saml/okta/ldap/jwt/github/radius) enabled"
			}
			return ""
		}(),
		Detail: map[string]any{"auth_method_count": len(methods)},
	})
	return wrap(out, "auth_methods"), nil
}

func handlePolicies(ctx context.Context, ref plugin.EvidenceRef) (any, error) {
	items, ferr := loadFixture(ref)
	if ferr != nil {
		return nil, ferr
	}
	if items != nil {
		return wrap(items, "policies"), nil
	}
	cli := newClient()
	raw, err := cli.getRaw(ctx, "/v1/sys/policies/acl")
	if err != nil {
		return nil, fmt.Errorf("listing vault policies: %w", err)
	}
	var resp struct {
		Data struct {
			Keys []string `json:"keys"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, fmt.Errorf("decoding vault policies: %w", err)
	}
	sort.Strings(resp.Data.Keys)
	out := make([]item, 0, len(resp.Data.Keys)+1)
	custom := 0
	for _, name := range resp.Data.Keys {
		if name != "default" && name != "root" {
			custom++
		}
		out = append(out, item{
			Name:      name,
			Compliant: true,
			Detail:    map[string]any{"builtin": name == "default" || name == "root"},
		})
	}
	out = append(out, item{
		Name:      "_aggregate",
		Compliant: custom > 0,
		Reason: func() string {
			if custom == 0 {
				return "only built-in policies (default, root) exist — clients use root"
			}
			return ""
		}(),
		Detail: map[string]any{"custom_policy_count": custom, "total_policy_count": len(resp.Data.Keys)},
	})
	return wrap(out, "policies"), nil
}

type client struct {
	addr       string
	token      string
	namespace  string
	httpClient *http.Client
}

func newClient() *client {
	addr := os.Getenv(envAddr)
	if addr == "" {
		addr = defaultAddr
	}
	return &client{
		addr:       strings.TrimRight(addr, "/"),
		token:      os.Getenv(envToken),
		namespace:  os.Getenv(envNamespace),
		httpClient: &http.Client{Timeout: 30 * time.Second},
	}
}

func (c *client) getRaw(ctx context.Context, path string) ([]byte, error) {
	if c.token == "" {
		return nil, fmt.Errorf("%s is empty", envToken)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.addr+path, nil)
	if err != nil {
		return nil, fmt.Errorf("building vault request: %w", err)
	}
	req.Header.Set("X-Vault-Token", c.token)
	if c.namespace != "" {
		req.Header.Set("X-Vault-Namespace", c.namespace)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 10<<20))
	if err != nil {
		return nil, fmt.Errorf("reading vault response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, fmt.Errorf("vault %s returned %d: %s", path, resp.StatusCode, truncate(string(body), 256))
	}
	return body, nil
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "…"
}

type sealStatus struct {
	Sealed       bool   `json:"sealed"`
	Initialized  bool   `json:"initialized"`
	T            int    `json:"t"`
	N            int    `json:"n"`
	Progress     int    `json:"progress"`
	Version      string `json:"version"`
	ClusterID    string `json:"cluster_id"`
	ClusterName  string `json:"cluster_name"`
	RecoverySeal bool   `json:"recovery_seal"`
	StorageType  string `json:"storage_type"`
}

type mount struct {
	path        string
	kind        string
	description string
	local       bool
	options     map[string]string
}

func decodeMounts(raw []byte) ([]mount, error) {
	var top struct {
		Data map[string]struct {
			Type        string            `json:"type"`
			Description string            `json:"description"`
			Local       bool              `json:"local"`
			Options     map[string]string `json:"options"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &top); err != nil {
		var inner map[string]struct {
			Type        string            `json:"type"`
			Description string            `json:"description"`
			Local       bool              `json:"local"`
			Options     map[string]string `json:"options"`
		}
		if err2 := json.Unmarshal(raw, &inner); err2 != nil {
			return nil, err
		}
		return collectMounts(inner), nil
	}
	return collectMounts(top.Data), nil
}

func collectMounts(in map[string]struct {
	Type        string            `json:"type"`
	Description string            `json:"description"`
	Local       bool              `json:"local"`
	Options     map[string]string `json:"options"`
}) []mount {
	out := make([]mount, 0, len(in))
	for p, v := range in {
		out = append(out, mount{
			path:        p,
			kind:        v.Type,
			description: v.Description,
			local:       v.Local,
			options:     v.Options,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].path < out[j].path })
	return out
}

type item struct {
	Name      string         `json:"name"`
	Compliant bool           `json:"compliant"`
	Reason    string         `json:"reason,omitempty"`
	Detail    map[string]any `json:"detail,omitempty"`
}

func wrap(items []item, key string) map[string]any {
	if items == nil {
		items = []item{}
	}
	return map[string]any{
		"fetched_at": time.Now().UTC().Format(time.RFC3339),
		key:          items,
	}
}

func loadFixture(ref plugin.EvidenceRef) ([]item, error) {
	path := evidence.String(ref.Params, "fixture")
	if path == "" {
		root := os.Getenv(envFixture)
		if root == "" {
			return nil, nil
		}
		path = filepath.Join(root, ref.Type+".json")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("reading fixture %s: %w", path, err)
	}
	var items []item
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, fmt.Errorf("parsing fixture %s: %w", path, err)
	}
	return items, nil
}

func main() {
	plugin.ServeSimple(vCollector{},
		plugin.WithDocs("https://github.com/concord-dev/concord-plugin-vault"),
		plugin.WithOptionalEnv(envAddr, envToken, envNamespace, envFixture),
		plugin.WithPermissions(plugin.Permissions{Network: []string{"vault-server"}}),
	)
}
