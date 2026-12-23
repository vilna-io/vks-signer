package postgres

import "github.com/vilna-io/vks-signer/internal/domain/ids"

// SetVictimLocked makes repo call hook once it has locked a vault chosen for
// eviction and before it checks the choice again. The choice and the lock are
// one statement, so a decision committed in between cannot be arranged from
// outside it; the hook is where the tests commit one.
func SetVictimLocked(repo *VaultVersionRepo, hook func(vaultID ids.VaultID)) {
	repo.victimLocked = hook
}

// SetJoiningVictimLocked does for the joining-vault eviction what
// SetVictimLocked does for the newcomer-rejection eviction.
func SetJoiningVictimLocked(repo *VaultRepo, hook func(vaultID ids.VaultID)) {
	repo.victimLocked = hook
}
