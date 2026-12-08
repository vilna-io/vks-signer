package authservice

import (
	"context"
	"time"

	"github.com/gokern/null"
	"github.com/gokern/paging"
	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/view"
)

// The list defaults of the signer's collections: a request that names no page
// size gets 30, and a larger one is clamped to 100.
const (
	defaultLimit = 30
	maxLimit     = 100
)

var userListSpec = paging.NewSpec(
	paging.Rules[auth.UserOrderBy]{
		DefaultLimit: defaultLimit,
		MaxLimit:     maxLimit,
		DefaultOrder: auth.UserOrderByCreatedAt,
		AllowedOrder: []auth.UserOrderBy{auth.UserOrderByCreatedAt, auth.UserOrderByLogin},
	},
	func(field, allowed string) error {
		return werr.Wrapf(auth.ErrInvalidInput, "user sort field %q is invalid; allowed: %s", field, allowed)
	},
)

func ownerRows(rows currentRows) error {
	if rows.session.State != auth.SessionStateAuthenticated || rows.user.Role != auth.RoleOwner {
		return auth.ErrForbidden
	}

	return nil
}
func (s *Service) ownerSnapshot(ctx context.Context, p auth.Principal) (credentialSnapshot, error) {
	var result credentialSnapshot
	err := s.manager.Do(ctx, func(ctx context.Context) error {
		rows, err := s.lockRows(ctx, p, nil)
		if err != nil {
			return err
		}
		err = ownerRows(rows)
		if err != nil {
			return err
		}
		result = credentialSnapshot{user: rows.user, settings: rows.settings, active: rows.active}

		return nil
	})

	return result, operationError("owner authorization", err)
}
func userView(user auth.User) view.AuthUserView {
	result := view.AuthUserView{
		UserID:              user.ID.UUID(),
		Login:               user.Login,
		Role:                string(user.Role),
		Status:              string(user.State),
		TOTPEnabled:         user.HasTOTP,
		CreatedAt:           user.CreatedAt,
		UpdatedAt:           user.UpdatedAt,
		ActivationExpiresAt: null.Null[time.Time]{},
	}
	if user.State == auth.UserStatePending {
		result.ActivationExpiresAt = user.TemporaryExpiresAt
	}

	return result
}
func (s *Service) ListUsers(ctx context.Context, p auth.Principal, dto ListUsersDTO) (view.AuthUsersView, error) {
	_, err := s.ownerSnapshot(ctx, p)
	if err != nil {
		return view.AuthUsersView{}, err
	}
	pager, err := werr.Wrap2(userListSpec.Build(dto.Pagination))
	if err != nil {
		return view.AuthUsersView{}, err
	}
	var result view.AuthUsersView
	result.Items = []view.AuthUserView{}
	err = s.manager.DoConsistentRead(ctx, func(ctx context.Context) error {
		total, readErr := s.users.CountUsers(ctx)
		if readErr != nil {
			return operationError("CountUsers", readErr)
		}
		users, readErr := s.users.ListUsers(ctx, pager)
		if readErr != nil {
			return operationError("ListUsers", readErr)
		}
		for _, user := range users {
			result.Items = append(result.Items, userView(user))
		}
		result.Pager = view.NewPager(pager.ToPagerParams(), total)

		return nil
	})
	if err != nil {
		return view.AuthUsersView{}, operationError("list users", err)
	}

	return result, nil
}
func (s *Service) GetUser(ctx context.Context, p auth.Principal, id auth.UserID) (view.AuthUserView, error) {
	var result view.AuthUserView
	err := s.manager.Do(ctx, func(ctx context.Context) error {
		_, err := s.Authorize(ctx, p, auth.ActionManageUsers, []auth.UserID{id})
		if err != nil {
			return err
		}
		user, found, err := s.users.GetUser(ctx, id)
		if err != nil {
			return operationError("GetUser", err)
		}
		if !found {
			return auth.ErrNotFound
		}
		result = userView(*user)

		return nil
	})
	if err != nil {
		return view.AuthUserView{}, operationError("get user", err)
	}

	return result, nil
}

func (s *Service) CreateUser(
	ctx context.Context,
	p auth.Principal,
	dto CreateUserDTO,
) (view.AuthCredentialsIssuedView, error) {
	snapshot, err := s.ownerSnapshot(ctx, p)
	if err != nil {
		return view.AuthCredentialsIssuedView{}, err
	}
	_, err = auth.NormalizeLogin(dto.Login)
	if err != nil {
		return view.AuthCredentialsIssuedView{}, operationError("NormalizeLogin", err)
	}
	err = s.verifyConfirmation(ctx, snapshot, dto.Confirmation)
	if err != nil {
		return view.AuthCredentialsIssuedView{}, err
	}
	candidate, password, err := s.PrepareFreshOwner(ctx)
	if err != nil {
		return view.AuthCredentialsIssuedView{}, err
	}
	defer password.Zero()
	var result view.AuthCredentialsIssuedView
	err = s.manager.Do(ctx, func(ctx context.Context) error {
		var txErr error
		result, txErr = s.createUserLocked(ctx, p, dto, snapshot, candidate)

		return txErr
	})
	if err != nil {
		return view.AuthCredentialsIssuedView{}, operationError("create user", err)
	}
	result.TemporaryPassword = string(password.Bytes())

	return result, nil
}

func (s *Service) ownerMutationRows(
	ctx context.Context,
	p auth.Principal,
	targets []auth.UserID,
	snapshot credentialSnapshot,
) (currentRows, error) {
	rows, err := s.lockRows(ctx, p, targets)
	if err != nil {
		return currentRows{}, err
	}
	err = ownerRows(rows)
	if err != nil {
		return currentRows{}, err
	}
	if !unchanged(rows, snapshot) {
		return currentRows{}, auth.ErrUnauthorized
	}

	return rows, nil
}

func (s *Service) ResetUser(
	ctx context.Context,
	p auth.Principal,
	id auth.UserID,
	confirmation auth.Confirmation,
) (view.AuthCredentialsIssuedView, error) {
	snapshot, err := s.ownerSnapshot(ctx, p)
	if err != nil {
		return view.AuthCredentialsIssuedView{}, err
	}
	err = s.verifyConfirmation(ctx, snapshot, confirmation)
	if err != nil {
		return view.AuthCredentialsIssuedView{}, err
	}
	candidate, password, err := s.PrepareFreshOwner(ctx)
	if err != nil {
		return view.AuthCredentialsIssuedView{}, err
	}
	defer password.Zero()
	var result view.AuthCredentialsIssuedView
	err = s.manager.Do(ctx, func(ctx context.Context) error {
		var txErr error
		result, txErr = s.resetUserLocked(ctx, p, id, confirmation, snapshot, candidate)

		return txErr
	})
	if err != nil {
		return view.AuthCredentialsIssuedView{}, operationError("reset user", err)
	}
	result.TemporaryPassword = string(password.Bytes())

	return result, nil
}
func (s *Service) mutableOperator(ctx context.Context, id auth.UserID) (*auth.User, error) {
	user, found, err := s.users.GetUser(ctx, id)
	if err != nil {
		return nil, operationError("GetUser", err)
	}
	if !found {
		return nil, auth.ErrNotFound
	}
	if user.Role == auth.RoleOwner {
		return nil, auth.ErrOwnerProtected
	}
	if user.State == auth.UserStateDeleted {
		return nil, auth.ErrStateConflict
	}

	return user, nil
}
func (s *Service) replaceUserAccess(ctx context.Context, user auth.User) error {
	err := s.users.UpdateUser(ctx, user)
	if err != nil {
		return operationError("UpdateUser", err)
	}
	err = s.sessions.DeleteUserSessions(ctx, user.ID)
	if err != nil {
		return operationError("DeleteUserSessions", err)
	}

	return operationError("DeleteUserTOTP", s.totp.DeleteUserTOTP(ctx, user.ID))
}

func (s *Service) DeleteUser(
	ctx context.Context,
	p auth.Principal,
	id auth.UserID,
	confirmation auth.Confirmation,
) error {
	snapshot, err := s.ownerSnapshot(ctx, p)
	if err != nil {
		return err
	}
	err = s.verifyConfirmation(ctx, snapshot, confirmation)
	if err != nil {
		return err
	}

	return operationError("delete user", s.manager.Do(ctx, func(ctx context.Context) error {
		rows, txErr := s.ownerMutationRows(ctx, p, []auth.UserID{id}, snapshot)
		if txErr != nil {
			return txErr
		}
		user, txErr := s.mutableOperator(ctx, id)
		if txErr != nil {
			return txErr
		}
		txErr = s.consumeConfirmation(ctx, rows, confirmation)
		if txErr != nil {
			return txErr
		}
		txErr = user.Delete(s.now())
		if txErr != nil {
			return operationError("Delete", txErr)
		}

		return s.replaceUserAccess(ctx, *user)
	}))
}

func (s *Service) createUserLocked(
	ctx context.Context,
	p auth.Principal,
	dto CreateUserDTO,
	snapshot credentialSnapshot,
	candidate PendingOwner,
) (view.AuthCredentialsIssuedView, error) {
	rows, err := s.ownerMutationRows(ctx, p, nil, snapshot)
	if err != nil {
		return view.AuthCredentialsIssuedView{}, err
	}
	err = s.consumeConfirmation(ctx, rows, dto.Confirmation)
	if err != nil {
		return view.AuthCredentialsIssuedView{}, err
	}
	user, err := candidate.user(dto.Login, auth.RoleOperator, s.now())
	if err != nil {
		return view.AuthCredentialsIssuedView{}, err
	}
	err = s.users.InsertUser(ctx, user)
	if err != nil {
		return view.AuthCredentialsIssuedView{}, operationError("InsertUser", err)
	}

	return view.AuthCredentialsIssuedView{
		User:              userView(user),
		ExpiresAt:         candidate.ExpiresAt,
		TemporaryPassword: "",
	}, nil
}

func (s *Service) resetUserLocked(
	ctx context.Context,
	p auth.Principal,
	id auth.UserID,
	confirmation auth.Confirmation,
	snapshot credentialSnapshot,
	candidate PendingOwner,
) (view.AuthCredentialsIssuedView, error) {
	rows, err := s.ownerMutationRows(ctx, p, []auth.UserID{id}, snapshot)
	if err != nil {
		return view.AuthCredentialsIssuedView{}, err
	}
	user, err := s.mutableOperator(ctx, id)
	if err != nil {
		return view.AuthCredentialsIssuedView{}, err
	}
	err = s.consumeConfirmation(ctx, rows, confirmation)
	if err != nil {
		return view.AuthCredentialsIssuedView{}, err
	}
	err = user.ResetCredentials(candidate.PasswordHash, candidate.ExpiresAt, s.now())
	if err != nil {
		return view.AuthCredentialsIssuedView{}, operationError("ResetCredentials", err)
	}
	err = s.replaceUserAccess(ctx, *user)
	if err != nil {
		return view.AuthCredentialsIssuedView{}, err
	}

	return view.AuthCredentialsIssuedView{
		User:              userView(*user),
		ExpiresAt:         candidate.ExpiresAt,
		TemporaryPassword: "",
	}, nil
}
