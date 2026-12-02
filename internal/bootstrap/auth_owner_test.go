//nolint:testpackage // Exercises local delivery durability boundaries and injected filesystem failures.
package bootstrap

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/app/auth_service"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/pkg/secretbuf"
)

type ownerState struct {
	mu            sync.Mutex
	provisioned   bool
	commitErr     error
	unknownCommit bool
	missing       bool
	prepareCount  int
	candidate     auth_service.PendingOwner
}

func (s *ownerState) InitialOwnerNeeded(context.Context) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.missing {
		return false, errors.New("missing sentinel")
	}

	return !s.provisioned, nil
}
func (s *ownerState) PrepareFreshOwner(context.Context) (auth_service.PendingOwner, *secretbuf.Buf, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.prepareCount++
	id, _ := ids.NewUserID()

	return auth_service.PendingOwner{
		UserID:       id,
		PasswordHash: "verifier",
		ExpiresAt:    time.Now().Add(time.Hour),
	}, secretbuf.Wrap(
		[]byte("generated ephemeral password"),
	), nil
}
func (s *ownerState) ProvisionFreshOwner(_ context.Context, candidate auth_service.PendingOwner) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.provisioned {
		return false, nil
	}
	if s.commitErr != nil {
		if s.unknownCommit {
			s.provisioned = true
			s.candidate = candidate
		}

		return false, s.commitErr
	}
	s.provisioned = true
	s.candidate = candidate

	return true, nil
}

func TestInitialOwnerDeliveryCrashesNeverRotateCommittedCredentials(t *testing.T) {
	t.Parallel()
	for _, boundary := range []string{"file sync", "after file sync", "commit", "unknown commit", "link", "after link", "directory sync", "after directory sync", "unlink", "after unlink", "final directory sync"} {
		t.Run(boundary, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			require.NoError(t, os.Chmod(dir, 0700))
			state := &ownerState{}
			files := defaultOwnerFiles()
			injected := errors.New("injected crash")
			switch boundary {
			case "file sync":
				files.syncFile = func(*os.File) error { return injected }
			case "after file sync":
				files.syncFile = func(file *os.File) error {
					require.NoError(t, file.Sync())

					return injected
				}
			case "commit":
				state.commitErr = injected
			case "unknown commit":
				state.commitErr = injected
				state.unknownCommit = true
			case "link":
				files.link = func(string, string) error { return injected }
			case "after link":
				files.link = func(from, to string) error {
					require.NoError(t, os.Link(from, to))

					return injected
				}
			case "directory sync":
				files.syncDir = func(*os.File) error { return injected }
			case "after directory sync":
				files.syncDir = func(dir *os.File) error {
					require.NoError(t, dir.Sync())

					return injected
				}
			case "final directory sync":
				calls := 0
				files.syncDir = func(dir *os.File) error {
					calls++
					if calls == 2 {
						return injected
					}

					return dir.Sync()
				}
			case "after unlink":
				files.remove = func(path string) error {
					err := os.Remove(path)
					if err != nil {
						return err
					}

					return injected
				}
			case "unlink":
				files.remove = func(string) error { return injected }
			default:
				t.Fatal("unknown boundary")
			}
			err := ensureOwnerDelivery(t.Context(), state, dir, files)
			require.Error(t, err)
			if boundary == "file sync" || boundary == "after file sync" || boundary == "commit" {
				require.False(t, state.provisioned)
				_, err = os.Stat(filepath.Join(dir, ownerCredentialsFilename))
				require.True(t, os.IsNotExist(err))

				return
			}
			require.True(t, state.provisioned)
			candidate := state.candidate
			state.commitErr = nil
			require.NoError(t, ensureOwnerDelivery(t.Context(), state, dir, defaultOwnerFiles()))
			require.Equal(t, 1, state.prepareCount)
			require.Equal(t, candidate, state.candidate)
			if boundary == "link" || boundary == "unknown commit" {
				_, err = os.Stat(filepath.Join(dir, ownerCredentialsFilename))
				require.True(t, os.IsNotExist(err))
			}
		})
	}
}

func TestInitialOwnerDeliverySerializesStartsAndRefusesExistingPaths(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0700))
	state := &ownerState{}
	errs := make(chan error, 2)
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() { errs <- ensureOwnerDelivery(t.Context(), state, dir, defaultOwnerFiles()) })
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	require.Equal(t, 1, state.prepareCount)
	info, err := os.Stat(filepath.Join(dir, ownerCredentialsFilename))
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0600), info.Mode().Perm())
	content, err := os.ReadFile(filepath.Join(dir, ownerCredentialsFilename))
	require.NoError(t, err)
	require.Contains(t, string(content), state.candidate.UserID.String())
	require.NotContains(t, string(content), "verifier")
	for _, symlink := range []bool{false, true} {
		t.Run("existing", func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "private")
			require.NoError(t, os.Mkdir(path, 0700))
			final := filepath.Join(path, ownerCredentialsFilename)
			if symlink {
				require.NoError(t, os.Symlink("absent", final))
			} else {
				require.NoError(t, os.WriteFile(final, []byte("old"), 0600))
			}
			fresh := &ownerState{}
			require.Error(t, ensureOwnerDelivery(t.Context(), fresh, path, defaultOwnerFiles()))
			require.False(t, fresh.provisioned)
		})
	}
}

func TestInitialOwnerPublicationDoesNotOverwriteRacingFinal(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0700))
	state := &ownerState{}
	files := defaultOwnerFiles()
	files.link = func(source, target string) error {
		require.NoError(t, os.Symlink("absent", target))

		return os.Link(source, target)
	}
	require.Error(t, ensureOwnerDelivery(t.Context(), state, dir, files))
	require.True(t, state.provisioned)
	target, err := os.Readlink(filepath.Join(dir, ownerCredentialsFilename))
	require.NoError(t, err)
	require.Equal(t, "absent", target)
}

func TestInitialOwnerFailsClosedBeforeFileMutation(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0700))
	orphan := filepath.Join(dir, ".owner-credentials.orphan.tmp")
	require.NoError(t, os.WriteFile(orphan, []byte("orphan"), 0600))
	state := &ownerState{missing: true}
	require.Error(t, ensureOwnerDelivery(t.Context(), state, dir, defaultOwnerFiles()))
	require.Zero(t, state.prepareCount)
	require.FileExists(t, orphan)
	require.NoError(t, os.Chmod(dir, 0755))
	require.Error(t, ensureOwnerDelivery(t.Context(), &ownerState{}, dir, defaultOwnerFiles()))
}

func TestOwnerCredentialRemovalChecksGeneration(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0700))
	state := &ownerState{}
	require.NoError(t, ensureOwnerDelivery(t.Context(), state, dir, defaultOwnerFiles()))
	other, _ := ids.NewUserID()
	require.NoError(t, RemoveInitialOwnerCredentials(dir, other, 1))
	require.FileExists(t, filepath.Join(dir, ownerCredentialsFilename))
	require.NoError(t, RemoveInitialOwnerCredentials(dir, state.candidate.UserID, 2))
	require.FileExists(t, filepath.Join(dir, ownerCredentialsFilename))
	require.NoError(t, RemoveInitialOwnerCredentials(dir, state.candidate.UserID, 1))
	require.NoFileExists(t, filepath.Join(dir, ownerCredentialsFilename))
}
