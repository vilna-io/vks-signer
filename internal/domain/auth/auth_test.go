package auth_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// Removing ASCII validation or case normalization permits ambiguous identities.
func TestLoginRules(t *testing.T) {
	t.Parallel()
	a, err := auth.NormalizeLogin("A")
	if err != nil {
		t.Fatal(err)
	}
	b, err := auth.NormalizeLogin("a")
	if err != nil || a != b {
		t.Fatal("case comparison differs")
	}
	for _, login := range []string{"", " a", "a ", "é", "a/b", strings.Repeat("a", 65)} {
		_, invalidLoginErr := auth.NormalizeLogin(login)
		if invalidLoginErr == nil {
			t.Errorf("accepted %q", login)
		}
	}
	_, boundaryErr := auth.NormalizeLogin(strings.Repeat("a", 64))
	if boundaryErr != nil {
		t.Fatal(boundaryErr)
	}
}

// New-password policy must not reject an existing password during login.
func TestPasswordInputRules(t *testing.T) {
	t.Parallel()
	for _, password := range []string{strings.Repeat("a", 7), strings.Repeat("a", 1025), strings.Repeat("😀", 1024) + "a", string([]byte{255})} {
		if auth.ValidateNewPassword([]byte(password)) == nil {
			t.Errorf("accepted invalid password length %d", len(password))
		}
	}
	for _, password := range []string{strings.Repeat("a", 8), strings.Repeat("\u754c", 8), " hello world ", strings.Repeat("😀", 1024)} {
		err := auth.ValidateNewPassword([]byte(password))
		if err != nil {
			t.Fatal(err)
		}
	}
	err := auth.ValidatePasswordInput([]byte("short"))
	if err != nil {
		t.Fatal(err)
	}
	if !errors.Is(auth.ValidatePasswordInput([]byte{255}), auth.ErrInvalidInput) {
		t.Fatal("invalid UTF-8 not syntax")
	}
}

// A principal must reject mismatched or stale credentials before authorization.
func TestPrincipalRejectsStaleCredentials(t *testing.T) {
	t.Parallel()
	uid := ids.NewUserID()
	sid := ids.NewSessionID()
	user := auth.User{ID: uid, Login: "Owner", Role: auth.RoleOwner, State: auth.UserStateActive, CredentialsVersion: 2}
	session := auth.Session{ID: sid, UserID: uid, State: auth.SessionStateAuthenticated, CredentialsVersion: 2}
	p, err := auth.NewPrincipal(session, user)
	if err != nil {
		t.Fatal(err)
	}
	if p.UserID() != uid || p.SessionID() != sid || p.Login() != "Owner" || p.CredentialsVersion() != 2 ||
		p.Role() != auth.RoleOwner ||
		p.State() != auth.SessionStateAuthenticated {
		t.Fatal("incorrect principal")
	}
	session.CredentialsVersion = 1
	_, err = auth.NewPrincipal(session, user)
	if !errors.Is(err, auth.ErrUnauthorized) {
		t.Fatal("accepted stale session")
	}
	session.CredentialsVersion = 2
	user.State = auth.UserStateDeleted
	_, err = auth.NewPrincipal(session, user)
	if !errors.Is(err, auth.ErrUnauthorized) {
		t.Fatal("accepted deleted user")
	}
}
