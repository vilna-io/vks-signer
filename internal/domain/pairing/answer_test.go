package pairing_test

import (
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
)

const answerHash = "sha256:0000000000000000000000000000000000000000000000000000000000000000"

// Each subject constructor refuses a subject missing a field its kind needs,
// and only such a subject: the relay contract requires every field of the
// arm, and an answer naming half a subject is one the hub drops.
func TestAnAnswerNeedsTheFieldsOfItsSubject(t *testing.T) {
	t.Parallel()

	vaultID, accountID := ids.VaultID(uuid.New()), ids.AccountID(uuid.New())
	attemptID, intentID := ids.AttemptID(uuid.New()), ids.IntentID(uuid.New())

	build := map[string]func() (pairing.AnswerSubject, error){
		"vault version": func() (pairing.AnswerSubject, error) { return pairing.VaultVersionSubject(vaultID, answerHash) },
		"vault version without vault": func() (pairing.AnswerSubject, error) {
			return pairing.VaultVersionSubject(ids.VaultID{}, answerHash)
		},
		"vault version with a malformed hash": func() (pairing.AnswerSubject, error) {
			return pairing.VaultVersionSubject(vaultID, "sha256:ABC")
		},
		"attempt": func() (pairing.AnswerSubject, error) { return pairing.AttemptSubject(accountID, attemptID) },
		"attempt without account": func() (pairing.AnswerSubject, error) {
			return pairing.AttemptSubject(ids.AccountID{}, attemptID)
		},
		"attempt without attempt": func() (pairing.AnswerSubject, error) {
			return pairing.AttemptSubject(accountID, ids.AttemptID{})
		},
		"certificate at key epoch zero": func() (pairing.AnswerSubject, error) {
			return pairing.CertificateSubject(accountID, 0, answerHash)
		},
		"certificate without hash": func() (pairing.AnswerSubject, error) {
			return pairing.CertificateSubject(accountID, 3, "")
		},
		"certificate without account": func() (pairing.AnswerSubject, error) {
			return pairing.CertificateSubject(ids.AccountID{}, 3, answerHash)
		},
		"intent": func() (pairing.AnswerSubject, error) { return pairing.IntentSubject(accountID, intentID) },
		"intent without intent": func() (pairing.AnswerSubject, error) {
			return pairing.IntentSubject(accountID, ids.IntentID{})
		},
		"account":                 func() (pairing.AnswerSubject, error) { return pairing.AccountSubject(accountID) },
		"account without account": func() (pairing.AnswerSubject, error) { return pairing.AccountSubject(ids.AccountID{}) },
	}

	complete := map[string]bool{
		"vault version": true, "attempt": true, "certificate at key epoch zero": true, "intent": true, "account": true,
	}

	for name, subject := range build {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got, err := subject()
			if complete[name] {
				require.NoError(t, err)

				_, err = pairing.NewAnswer(got, pairing.Refused(pairing.RefusalReasonCheckFailed))
				require.NoError(t, err)

				return
			}

			require.ErrorIs(t, err, pairing.ErrInvalidAnswer)
			require.Empty(t, got.Kind, "a refused subject still names a kind")
		})
	}

	_, err := pairing.NewAnswer(
		pairing.AnswerSubject{Kind: "lineage"},
		pairing.Refused(pairing.RefusalReasonCheckFailed),
	)
	require.ErrorIs(t, err, pairing.ErrInvalidAnswer, "a subject kind the contract does not name was accepted")
}

// A verdict carries exactly one reason the contract defines.
func TestAVerdictCarriesExactlyOneDefinedReason(t *testing.T) {
	t.Parallel()

	subject, err := pairing.AccountSubject(ids.AccountID(uuid.New()))
	require.NoError(t, err)

	for _, reason := range pairing.NotYetReasonValues() {
		_, err = pairing.NewAnswer(subject, pairing.NotYet(reason))
		require.NoError(t, err, "not yet %s", reason)
	}

	for _, reason := range pairing.RefusalReasonValues() {
		_, err = pairing.NewAnswer(subject, pairing.Refused(reason))
		require.NoError(t, err, "refused %s", reason)
	}

	invalid := map[string]pairing.Verdict{
		"none":              {},
		"both":              {NotYet: pairing.NotYetReasonWindowLimit, Refused: pairing.RefusalReasonCheckFailed},
		"undefined not yet": pairing.NotYet("later"),
		"undefined refusal": pairing.Refused("busy"),
	}

	for name, verdict := range invalid {
		_, err = pairing.NewAnswer(subject, verdict)
		require.ErrorIs(t, err, pairing.ErrInvalidAnswer, name)
	}
}

// A stored statement answers a certificate subject only, never beside a
// verdict (the contract's rule answer.stored_names_certificate), and is
// exactly the size of the core's statement.
func TestStoredAnswersOnlyACertificate(t *testing.T) {
	t.Parallel()

	accountID := ids.AccountID(uuid.New())
	stored := pairing.SignedArtifact{
		Canonical:         make([]byte, pairing.StoredCanonicalBytes),
		IdentitySignature: make([]byte, pairing.StoredSignatureBytes),
	}

	certificate, err := pairing.CertificateSubject(accountID, 1, answerHash)
	require.NoError(t, err)

	answer, err := pairing.NewStoredAnswer(certificate, stored)
	require.NoError(t, err)
	require.NotNil(t, answer.Stored)

	attempt, err := pairing.AttemptSubject(accountID, ids.AttemptID(uuid.New()))
	require.NoError(t, err)

	_, err = pairing.NewStoredAnswer(attempt, stored)
	require.ErrorIs(t, err, pairing.ErrInvalidAnswer, "a stored statement answered an attempt")

	_, err = pairing.NewStoredAnswer(certificate, pairing.SignedArtifact{})
	require.ErrorIs(t, err, pairing.ErrInvalidAnswer, "a stored statement without its artifact was accepted")

	for name, sized := range map[string]pairing.SignedArtifact{
		"a short canonical form": {Canonical: stored.Canonical[1:], IdentitySignature: stored.IdentitySignature},
		"a long canonical form": {
			Canonical: append(slices.Clone(stored.Canonical), 0), IdentitySignature: stored.IdentitySignature,
		},
		"a short signature": {Canonical: stored.Canonical, IdentitySignature: stored.IdentitySignature[1:]},
		"a long signature": {
			Canonical: stored.Canonical, IdentitySignature: append(slices.Clone(stored.IdentitySignature), 0),
		},
	} {
		_, err = pairing.NewStoredAnswer(certificate, sized)
		require.ErrorIs(t, err, pairing.ErrInvalidAnswer, "%s was accepted", name)
	}

	both := &pairing.Answer{
		Subject: certificate,
		Verdict: pairing.Refused(pairing.RefusalReasonNoShare),
		Stored:  &stored,
	}
	require.ErrorIs(t, both.Validate(), pairing.ErrInvalidAnswer, "a stored statement beside a verdict was accepted")
}
