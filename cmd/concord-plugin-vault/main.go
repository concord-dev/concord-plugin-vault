// Command concord-plugin-vault collects HashiCorp Vault seal status, audit devices, and auth methods.
package main

import (
	plugin "github.com/concord-dev/concord-plugin-sdk/plugin"
	"github.com/concord-dev/concord-plugin-vault/internal/vault"
)

func main() {
	plugin.ServeSimple(vault.New(),
		plugin.WithDocs("https://github.com/concord-dev/concord-plugin-vault"),
		plugin.WithOptionalEnv("VAULT_ADDR", "VAULT_TOKEN", "VAULT_NAMESPACE", "CONCORD_VAULT_FIXTURE_DIR"),
		plugin.WithPermissions(plugin.Permissions{Network: []string{"vault-server"}}),
	)
}
