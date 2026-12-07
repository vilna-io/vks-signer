package bootstrap

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/rs/zerolog/log"
	"golang.org/x/sys/unix"

	"github.com/vilna-io/vks-signer/internal/app/authservice"
	"github.com/vilna-io/vks-signer/internal/domain/auth"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

const (
	ownerCredentialsFilename             = "owner-credentials.txt"
	ownerDirectoryMode       fs.FileMode = 0700
	ownerFileMode            fs.FileMode = 0600
	ownerLockRetry                       = 20 * time.Millisecond
	maxOwnerCredentialBytes              = 4096
)

type ownerProvisioner interface {
	InitialOwnerNeeded(ctx context.Context) (bool, error)
	PrepareFreshOwner(ctx context.Context) (authservice.PendingOwner, *secret.Buf, error)
	ProvisionFreshOwner(ctx context.Context, candidate authservice.PendingOwner) (bool, error)
}

// ownerFiles groups the fallible durability operations of credential delivery.
type ownerFiles struct {
	syncFile func(*os.File) error
	syncDir  func(*os.File) error
	link     func(string, string) error
	remove   func(string) error
}

func defaultOwnerFiles() ownerFiles {
	//nolint:forbidigo // delivery links and removes only the dedicated 0600 owner credential file
	return ownerFiles{syncFile: (*os.File).Sync, syncDir: (*os.File).Sync, link: os.Link, remove: os.Remove}
}

// EnsureInitialOwner delivers a fresh candidate only after its verifier commits.
// Durable database state alone authorizes provisioning, never a local file.
func EnsureInitialOwner(ctx context.Context, service *authservice.Service, dataDir string) error {
	return ensureOwnerDelivery(ctx, service, dataDir, defaultOwnerFiles())
}

func ensureOwnerDelivery(ctx context.Context, service ownerProvisioner, dataDir string, files ownerFiles) error {
	dir, err := openOwnerDirectory(dataDir)
	if err != nil {
		return werr.Wrapf(err, "owner credential operation")
	}
	defer func() { _ = dir.Close() }()
	err = lockOwnerDirectory(ctx, dir)
	if err != nil {
		return werr.Wrapf(err, "owner credential operation")
	}
	defer func() { _ = unix.Flock(int(dir.Fd()), unix.LOCK_UN) }()
	needed, err := service.InitialOwnerNeeded(ctx)
	if err != nil {
		return werr.Wrapf(err, "owner credential operation")
	}
	// Holding the directory lock ensures an orphan is not another API's live
	// candidate. Cleanup never reads a password or interprets a file as DB state.
	err = removeOwnerOrphans(dataDir, files)
	if err != nil {
		return err
	}

	if !needed {
		return nil
	}

	return deliverInitialOwner(ctx, service, dataDir, files, dir)
}

func deliverInitialOwner(
	ctx context.Context,
	service ownerProvisioner,
	dataDir string,
	files ownerFiles,
	dir *os.File,
) error {
	final := filepath.Join(dataDir, ownerCredentialsFilename)
	_, err := os.Lstat(final)
	if !errors.Is(err, fs.ErrNotExist) {
		return werr.Wrapf(
			errorz.StorageFailure,
			"owner credential destination already exists or cannot be inspected",
		)
	}
	candidate, password, err := service.PrepareFreshOwner(ctx)
	if err != nil {
		return werr.Wrapf(err, "owner credential operation")
	}
	defer password.Zero()
	temporary := filepath.Join(dataDir, ".owner-credentials."+candidate.UserID.String()+".tmp")
	defer func() { _ = files.remove(temporary) }()
	err = writeOwnerCandidate(temporary, candidate, password, files)
	if err != nil {
		return werr.Wrapf(err, "owner credential operation")
	}
	won, err := service.ProvisionFreshOwner(ctx, candidate)
	if err != nil {
		return werr.Wrapf(err, "owner credential operation")
	}
	if !won {
		return nil
	}
	// Hard-link publication is atomic and refuses an existing destination,
	// including a symlink that appeared after Lstat. There is no overwrite fallback.
	err = files.link(temporary, final)
	if err != nil {
		return werr.Wrapf(err, "publishing owner credentials; explicit recovery may be required")
	}
	err = files.syncDir(dir)
	if err != nil {
		return werr.Wrapf(err, "flushing owner credential publication")
	}
	err = files.remove(temporary)
	if err != nil {
		return werr.Wrapf(err, "removing published owner candidate")
	}
	err = files.syncDir(dir)
	if err != nil {
		return werr.Wrapf(err, "flushing owner candidate removal")
	}
	log.Info().Str("path", final).Msg("initial owner credentials written")

	return nil
}

func openOwnerDirectory(path string) (*os.File, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, werr.Wrapf(err, "opening owner credential directory")
	}
	if !info.IsDir() || info.Mode().Perm()&^ownerDirectoryMode != 0 {
		return nil, werr.Wrapf(errorz.StorageFailure, "owner credential directory must be a private directory (0700)")
	}
	// O_NOFOLLOW closes the final-component symlink race between Lstat and Open.
	descriptor, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, werr.Wrapf(err, "opening owner credential directory")
	}
	dir := os.NewFile(uintptr(descriptor), path)
	actual, err := dir.Stat()
	if err != nil || !os.SameFile(info, actual) {
		_ = dir.Close()

		return nil, werr.Wrapf(errorz.StorageFailure, "owner credential directory changed during opening")
	}

	return dir, nil
}
func lockOwnerDirectory(ctx context.Context, dir *os.File) error {
	for {
		err := unix.Flock(int(dir.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			return nil
		}
		if !errors.Is(err, unix.EWOULDBLOCK) {
			return werr.Wrapf(err, "owner credential operation")
		}
		timer := time.NewTimer(ownerLockRetry)
		select {
		case <-ctx.Done():
			timer.Stop()

			return werr.Wrapf(ctx.Err(), "acquiring owner directory lock")
		case <-timer.C:
		}
	}
}

func writeOwnerCandidate(
	path string,
	candidate authservice.PendingOwner,
	password *secret.Buf,
	files ownerFiles,
) error {
	// #nosec G304 -- path is an internally constructed UUID candidate in the configured private directory; O_EXCL refuses symlinks.
	//nolint:forbidigo // exclusive creation of the owner credential file
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, ownerFileMode)
	if err != nil {
		return werr.Wrapf(err, "creating owner candidate")
	}
	defer func() { _ = file.Close() }()
	// Write the secret separately; avoid formatting another retained plaintext copy.
	_, err = fmt.Fprint(file, "login: owner\npassword: ")
	if err != nil {
		return werr.Wrapf(err, "owner credential operation")
	}
	_, err = file.Write(password.Bytes())
	if err != nil {
		return werr.Wrapf(err, "owner credential operation")
	}
	_, err = fmt.Fprintf(
		file,
		"\nexpires_at: %s\ncredential_generation: %s:1\n",
		candidate.ExpiresAt.UTC().Format(time.RFC3339Nano),
		candidate.UserID.String(),
	)
	if err != nil {
		return werr.Wrapf(err, "writing owner generation")
	}

	return files.syncFile(file)
}

// RemoveInitialOwnerCredentials is best effort at the caller. Failure cannot
// restore an expired or activated password: only the committed verifier matters.
func RemoveInitialOwnerCredentials(dataDir string, userID auth.UserID, credentialsVersion int64) error {
	dir, err := openOwnerDirectory(dataDir)
	if err != nil {
		return werr.Wrapf(err, "owner credential operation")
	}
	defer func() { _ = dir.Close() }()
	// Cleanup never delays activation; another startup doing delivery owns the
	// directory until its durable publication has completed.
	err = unix.Flock(int(dir.Fd()), unix.LOCK_EX|unix.LOCK_NB)
	if err != nil {
		return werr.Wrapf(err, "owner credential operation")
	}
	defer func() { _ = unix.Flock(int(dir.Fd()), unix.LOCK_UN) }()
	path := filepath.Join(dataDir, ownerCredentialsFilename)
	matches, err := ownerFileMatchesGeneration(path, userID, credentialsVersion)
	if err != nil {
		return err
	}
	if !matches {
		return nil
	}

	//nolint:forbidigo // cleanup of the delivered 0600 owner credential file for this generation
	err = os.Remove(path)
	if err != nil {
		return werr.Wrapf(err, "owner credential operation")
	}

	err = dir.Sync()
	if err != nil {
		return werr.Wrapf(err, "flushing owner credential removal")
	}

	return nil
}

func ownerFileMatchesGeneration(path string, userID auth.UserID, credentialsVersion int64) (bool, error) {
	descriptor, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, werr.Wrapf(err, "owner credential operation")
	}
	file := os.NewFile(uintptr(descriptor), path)
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return false, werr.Wrapf(err, "owner credential operation")
	}
	if !info.Mode().IsRegular() || info.Size() > maxOwnerCredentialBytes {
		return false, werr.Wrapf(errorz.StorageFailure, "invalid owner credential file")
	}
	// Keep the bounded read in a zeroized buffer; only compare the nonsecret
	// generation trailer, never parse or retain its password.
	content := secret.NewBuf(maxOwnerCredentialBytes)
	defer content.Zero()
	bytesRead, err := io.ReadFull(file, content.Bytes())
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return false, werr.Wrapf(err, "owner credential operation")
	}
	generation := []byte(fmt.Sprintf("\ncredential_generation: %s:%d\n", userID.String(), credentialsVersion))

	return bytes.HasSuffix(content.Bytes()[:bytesRead], generation), nil
}

func removeOwnerOrphans(dataDir string, files ownerFiles) error {
	entries, err := os.ReadDir(dataDir)
	if err != nil {
		return werr.Wrapf(err, "owner credential operation")
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".owner-credentials.") && strings.HasSuffix(entry.Name(), ".tmp") {
			err = files.remove(filepath.Join(dataDir, entry.Name()))
			if err != nil {
				return werr.Wrapf(err, "removing orphan owner candidate")
			}
		}
	}

	return nil
}
