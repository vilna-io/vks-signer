package decode

import (
	"github.com/gokern/null"
	"github.com/vilna-io/vks-openapi/signer/oas"

	"github.com/vilna-io/vks-signer/internal/app/settingsservice"
)

// ToSettingsUpdate reads the partial update: a field the body did not carry is
// not Valid, and the application writes only the fields that are.
func ToSettingsUpdate(req *oas.UpdateSettingsRequest) settingsservice.UpdateDTO {
	dto := settingsservice.UpdateDTO{Name: null.Null[string]{}, MaxAccounts: null.Null[int]{}}

	if req.Name.Set {
		dto.Name = null.From(req.Name.Value)
	}

	if req.MaxAccounts.Set {
		dto.MaxAccounts = null.From(int(req.MaxAccounts.Value))
	}

	return dto
}
