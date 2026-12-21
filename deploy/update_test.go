// Package deploy_test runs deploy/update.sh against stub docker, cosign and sudo
// commands. The stubs record every call, so a test can tell which steps ran, in
// which order and with which arguments, without Docker, a registry or a node.
package deploy_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"
)

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

const (
	signerRepo     = "ghcr.io/vilna-io/vks-signer"
	uiRepo         = "ghcr.io/vilna-io/vks-signer-app"
	signerDigest   = "sha256:" + "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"
	uiDigest       = "sha256:" + "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2"
	signerIdentity = "https://github.com/vilna-io/vks-signer/.github/workflows/release.yml@refs/heads/main"
	uiIdentity     = "https://github.com/vilna-io/vks-signer-app/.github/workflows/release.yml@refs/heads/main"
	issuer         = "https://token.actions.githubusercontent.com"
)

// The docker stub answers from files in the state directory:
//   - digests: "<reference> <digest>" lines for `buildx imagetools inspect`;
//   - labels: "<reference> <version label>" lines for `image inspect` and, by
//     container id, `inspect`; a missing reference fails the way an absent
//     image or container does;
//   - containers: "<service> <container id>" lines for `compose ps -q`;
//   - fail: substrings; a call whose arguments contain one exits 1.
//
// Every call is appended to the calls file first.
const dockerStub = `#!/bin/sh
printf 'docker %s\n' "$*" >> "$STUB_STATE/calls"
if [ -f "$STUB_STATE/fail" ]; then
  while IFS= read -r pattern; do
    case "$*" in *"$pattern"*) echo "stub: failing on purpose" >&2; exit 1 ;; esac
  done < "$STUB_STATE/fail"
fi
lookup() {
  awk -v ref="$1" '$1 == ref { print $2; found = 1 } END { exit !found }' "$STUB_STATE/$2" 2>/dev/null
}
case "$*" in
  "buildx imagetools inspect "*) lookup "$4" digests || { echo "stub: no such tag $4" >&2; exit 1; } ;;
  "image inspect "*) lookup "$3" labels || { echo "stub: no such image $3" >&2; exit 1; } ;;
  "inspect "*) lookup "$2" labels || { echo "stub: no such container $2" >&2; exit 1; } ;;
  compose*" ps -q "*) for service; do :; done; lookup "$service" containers || true ;;
  "compose exec -T "*) echo "stub output" ;;
esac
exit 0
`

const cosignStub = `#!/bin/sh
printf 'cosign %s\n' "$*" >> "$STUB_STATE/calls"
[ ! -f "$STUB_STATE/cosign-fail" ] || { echo "stub: no matching signatures" >&2; exit 1; }
`

const sudoStub = `#!/bin/sh
printf 'sudo %s\n' "$*" >> "$STUB_STATE/calls"
exec "$@"
`

const baseEnv = `# The signer image.
SIGNER_IMAGE=ghcr.io/vilna-io/vks-signer:latest
POSTGRES_PASSWORD=secret
SIGNER_DATA_PATH=./data
COMPOSE_PROFILES=https,ui
`

type site struct {
	dir    string // the deploy directory the script runs in
	state  string // stub answers and the call log
	backup string // the --backup-dir the test passes
	bin    string // the stub commands, first on PATH
}

type result struct {
	output string
	err    error
	calls  []string
}

func newSite(t *testing.T) *site {
	t.Helper()
	root := t.TempDir()
	dep := &site{
		dir:    filepath.Join(root, "deploy"),
		state:  filepath.Join(root, "state"),
		backup: filepath.Join(root, "backup"),
		bin:    filepath.Join(root, "bin"),
	}
	for _, d := range []string{dep.dir, dep.state, dep.bin, filepath.Join(dep.dir, "data")} {
		require.NoError(t, os.MkdirAll(d, 0o700))
	}
	for name, body := range map[string]string{"docker": dockerStub, "cosign": cosignStub, "sudo": sudoStub} {
		require.NoError(t, os.WriteFile(filepath.Join(dep.bin, name), []byte(body), 0o700))
	}
	for _, f := range []string{"compose.yaml", "postgres-init.sql", "Caddyfile"} {
		require.NoError(t, os.WriteFile(filepath.Join(dep.dir, f), []byte(f+"\n"), 0o600))
	}
	require.NoError(t, os.WriteFile(filepath.Join(dep.dir, "data", "key"), []byte("key\n"), 0o600))
	dep.writeEnv(t, baseEnv)
	dep.set(t, "digests",
		signerRepo+":v0.3.0 "+signerDigest,
		uiRepo+":v0.3.1 "+uiDigest,
	)
	dep.set(t, "labels",
		signerRepo+":latest v0.2.0",
		signerRepo+"@"+signerDigest+" v0.3.0",
		uiRepo+":latest v0.2.4",
		uiRepo+"@"+uiDigest+" v0.3.1",
	)

	return dep
}

func (s *site) writeEnv(t *testing.T, body string) {
	t.Helper()
	require.NoError(t, os.WriteFile(filepath.Join(s.dir, ".env"), []byte(body), 0o600))
}

func (s *site) env(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(s.dir, ".env"))
	require.NoError(t, err)

	return string(b)
}

func (s *site) set(t *testing.T, file string, lines ...string) {
	t.Helper()
	require.NoError(t, os.WriteFile(filepath.Join(s.state, file), []byte(strings.Join(lines, "\n")+"\n"), 0o600))
}

func (s *site) run(t *testing.T, stdin string, args ...string) result {
	t.Helper()
	_, self, _, ok := runtime.Caller(0)
	require.True(t, ok)
	script := filepath.Join(filepath.Dir(self), "update.sh")
	cmd := exec.Command(script, args...) //nolint:noctx // the script ends on its own; a stub never blocks
	cmd.Dir = s.dir
	cmd.Env = []string{
		"PATH=" + s.bin + ":/usr/local/bin:/usr/bin:/bin",
		"STUB_STATE=" + s.state,
		"HOME=" + s.state,
		"LC_ALL=C",
	}
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	r := result{output: string(out), err: err}

	calls, readErr := os.ReadFile(filepath.Join(s.state, "calls"))
	if readErr == nil {
		r.calls = strings.Split(strings.TrimSpace(string(calls)), "\n")
	}

	return r
}

// index returns the position of the first call that starts with prefix, or -1.
func (r result) index(prefix string) int {
	for i, c := range r.calls {
		if strings.HasPrefix(c, prefix) {
			return i
		}
	}

	return -1
}

func (r result) requireOrder(t *testing.T, prefixes ...string) {
	t.Helper()
	last := -1
	for _, p := range prefixes {
		i := r.index(p)
		require.NotEqual(
			t,
			-1,
			i,
			"no call starting with %q in:\n%s\noutput:\n%s",
			p,
			strings.Join(r.calls, "\n"),
			r.output,
		)
		require.Greater(t, i, last, "%q ran out of order in:\n%s", p, strings.Join(r.calls, "\n"))
		last = i
	}
}

// requireUntouched asserts that the node was neither stopped nor changed.
func (r result) requireUntouched(t *testing.T, dep *site) {
	t.Helper()
	require.Error(t, r.err, r.output)
	require.Equal(t, -1, r.index("docker compose stop"), "the node was stopped:\n%s", strings.Join(r.calls, "\n"))
	require.Equal(t, baseEnv, dep.env(t))
}

func TestUpdate_PinsVerifiedDigestsAndRunsStepsInOrder(t *testing.T) {
	t.Parallel()
	dep := newSite(t)

	r := dep.run(t, "", "--signer", "v0.3.0", "--ui", "v0.3.1", "--backup-dir", dep.backup, "--yes")

	require.NoError(t, r.err, r.output)
	steps := []string{
		"docker compose --profile https --profile ui ps -q signer",
		"docker image inspect " + signerRepo + ":latest",
		"docker buildx imagetools inspect " + signerRepo + ":v0.3.0",
		"cosign verify " + signerRepo + "@" + signerDigest,
		"docker image inspect " + signerRepo + "@" + signerDigest,
		"docker buildx imagetools inspect " + uiRepo + ":v0.3.1",
		"cosign verify " + uiRepo + "@" + uiDigest,
		"docker image inspect " + uiRepo + "@" + uiDigest,
		"docker compose stop api signer",
		"docker compose exec -T postgres pg_dump -U postgres -d vks_signer --format=custom",
	}
	// As root the data directory is copied without sudo, so no stub records it.
	if os.Geteuid() != 0 {
		steps = append(steps, "sudo cp -a ./data "+dep.backup+"/data")
	}
	steps = append(steps,
		"docker compose exec -T postgres psql -U postgres -d vks_signer -c TABLE schema_migrations;",
		"docker compose images --format json",
		"docker compose --profile https --profile ui pull migrate signer api ui",
		"docker compose --profile https --profile ui up -d --wait",
	)
	r.requireOrder(t, steps...)
	require.Contains(t, r.calls, "cosign verify "+signerRepo+"@"+signerDigest+
		" --certificate-identity "+signerIdentity+" --certificate-oidc-issuer "+issuer)
	require.Contains(t, r.calls, "cosign verify "+uiRepo+"@"+uiDigest+
		" --certificate-identity "+uiIdentity+" --certificate-oidc-issuer "+issuer)

	env := dep.env(t)
	require.Contains(t, env, "\nSIGNER_IMAGE="+signerRepo+"@"+signerDigest+"\n")
	require.Contains(t, env, "\nSIGNER_UI_IMAGE="+uiRepo+"@"+uiDigest+"\n")
	require.NotContains(t, env, "SIGNER_IMAGE="+signerRepo+":latest")
	require.Contains(t, env, "# The signer image.\n")
	require.Contains(t, env, "\nPOSTGRES_PASSWORD=secret\n")

	for name, want := range map[string]string{
		".env":              baseEnv,
		"compose.yaml":      "compose.yaml\n",
		"postgres-init.sql": "postgres-init.sql\n",
		"Caddyfile":         "Caddyfile\n",
		"database.dump":     "stub output\n",
		"migrations.txt":    "stub output\n",
		"data/key":          "key\n",
	} {
		b, err := os.ReadFile(filepath.Join(dep.backup, name))
		require.NoError(t, err, name)
		require.Equal(t, want, string(b), name)
	}
	require.FileExists(t, filepath.Join(dep.backup, "images.json"))
	require.Contains(t, r.output, signerRepo+"@"+signerDigest)
	require.Contains(t, r.output, dep.backup)
	require.NotContains(t, r.output, "type stored", "--yes with --backup-dir must not pause")

	previous := filepath.Join(dep.dir, ".env.previous")
	b, err := os.ReadFile(previous)
	require.NoError(t, err)
	require.Equal(t, baseEnv, string(b))
	info, err := os.Stat(previous)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
}

func TestUpdate_UnsignedImageStopsBeforeTheNodeIsTouched(t *testing.T) {
	t.Parallel()
	dep := newSite(t)
	dep.set(t, "cosign-fail", "")

	r := dep.run(t, "", "--signer", "v0.3.0", "--backup-dir", dep.backup, "--yes")

	r.requireUntouched(t, dep)
	require.NoDirExists(t, dep.backup)
}

func TestUpdate_LabelOtherThanTheRequestedTagStops(t *testing.T) {
	t.Parallel()
	dep := newSite(t)
	// The tag v0.3.0 names a genuinely signed image of another release.
	dep.set(t, "labels",
		signerRepo+":latest v0.2.0",
		signerRepo+"@"+signerDigest+" v0.2.9",
	)

	r := dep.run(t, "", "--signer", "v0.3.0", "--backup-dir", dep.backup, "--yes")

	r.requireUntouched(t, dep)
	require.Contains(t, r.output, "v0.2.9")
}

func TestUpdate_LowerReleaseIsRefusedWithoutTheSwitch(t *testing.T) {
	t.Parallel()
	dep := newSite(t)
	dep.set(t, "labels",
		signerRepo+":latest v0.4.0-rc.1",
		signerRepo+"@"+signerDigest+" v0.3.0",
	)

	r := dep.run(t, "", "--signer", "v0.3.0", "--backup-dir", dep.backup, "--yes")
	r.requireUntouched(t, dep)
	require.Contains(t, r.output, "--allow-downgrade")

	r = dep.run(t, "", "--signer", "v0.3.0", "--backup-dir", dep.backup, "--yes", "--allow-downgrade")
	require.NoError(t, r.err, r.output)
	require.Contains(t, dep.env(t), "SIGNER_IMAGE="+signerRepo+"@"+signerDigest+"\n")
}

func TestUpdate_ReleaseComparisonIsNumeric(t *testing.T) {
	t.Parallel()
	dep := newSite(t)
	dep.set(t, "digests", signerRepo+":v0.10.0 "+signerDigest)
	dep.set(t, "labels",
		signerRepo+":latest v0.9.3",
		signerRepo+"@"+signerDigest+" v0.10.0",
	)

	r := dep.run(t, "", "--signer", "v0.10.0", "--backup-dir", dep.backup, "--yes")

	require.NoError(t, r.err, r.output)
}

func TestUpdate_UnknownRunningReleaseNeedsTheSwitchOrAnInteractiveYes(t *testing.T) {
	t.Parallel()
	unknown := func(t *testing.T) *site {
		t.Helper()
		dep := newSite(t)
		dep.set(t, "labels", signerRepo+"@"+signerDigest+" v0.3.0")

		return dep
	}

	refused := unknown(t)
	// --yes never answers this question, even with a "y" waiting on stdin.
	r := refused.run(t, "y\n", "--signer", "v0.3.0", "--backup-dir", refused.backup, "--yes")
	r.requireUntouched(t, refused)
	require.Contains(t, r.output, "unknown")
	require.Contains(t, r.output, "--allow-downgrade")
	require.NotContains(t, r.output, "Continue?")
	require.Equal(t, -1, r.index("cosign verify"))

	declined := unknown(t)
	r = declined.run(t, "n\n", "--signer", "v0.3.0", "--backup-dir", declined.backup)
	r.requireUntouched(t, declined)

	switched := unknown(t)
	r = switched.run(t, "", "--signer", "v0.3.0", "--backup-dir", switched.backup, "--yes", "--allow-downgrade")
	require.NoError(t, r.err, r.output)

	confirmed := unknown(t)
	r = confirmed.run(t, "yes\ny\nstored\n", "--signer", "v0.3.0", "--backup-dir", confirmed.backup)
	require.NoError(t, r.err, r.output)
}

func TestUpdate_RunningContainerLabelWinsOverTheImageInEnv(t *testing.T) {
	t.Parallel()
	dep := newSite(t)
	// .env still names latest, which locally is an old image, while the running
	// container is a newer release.
	dep.set(t, "containers", "signer c0ffee")
	dep.set(t, "labels",
		"c0ffee v0.4.0",
		signerRepo+":latest v0.2.0",
		signerRepo+"@"+signerDigest+" v0.3.0",
	)

	r := dep.run(t, "", "--signer", "v0.3.0", "--backup-dir", dep.backup, "--yes")

	r.requireUntouched(t, dep)
	require.Contains(t, r.output, "v0.4.0")
}

func TestUpdate_HigherOfContainerAndEnvImageLabelCounts(t *testing.T) {
	t.Parallel()
	dep := newSite(t)
	// .env was pinned by hand to a newer image while an older container still runs.
	dep.set(t, "containers", "signer c0ffee")
	dep.set(t, "labels",
		"c0ffee v0.2.0",
		signerRepo+":latest v0.4.0",
		signerRepo+"@"+signerDigest+" v0.3.0",
	)

	r := dep.run(t, "", "--signer", "v0.3.0", "--backup-dir", dep.backup, "--yes")

	r.requireUntouched(t, dep)
	require.Contains(t, r.output, "running v0.4.0")
}

func TestUpdate_PreReleaseComparesByItsRelease(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		running, target string
		accepted        bool
	}{
		"pre-release of the running release": {running: "v0.3.0", target: "v0.3.0-rc.2", accepted: true},
		"release of the running pre-release": {running: "v0.3.0-rc.1", target: "v0.3.0", accepted: true},
		"pre-release of a lower release":     {running: "v0.3.1", target: "v0.3.0-rc.1", accepted: false},
	} {
		dep := newSite(t)
		dep.set(t, "digests", signerRepo+":"+tc.target+" "+signerDigest)
		dep.set(t, "labels",
			signerRepo+":latest "+tc.running,
			signerRepo+"@"+signerDigest+" "+tc.target,
		)

		r := dep.run(t, "", "--signer", tc.target, "--backup-dir", dep.backup, "--yes")

		if tc.accepted {
			require.NoError(t, r.err, "%s: %s", name, r.output)
		} else {
			r.requireUntouched(t, dep)
		}
	}
}

func TestUpdate_BackupFailureLeavesEnvAndPrintsTheWayBack(t *testing.T) {
	t.Parallel()
	dep := newSite(t)
	dep.set(t, "fail", "pg_dump")

	r := dep.run(t, "", "--signer", "v0.3.0", "--backup-dir", dep.backup, "--yes")

	require.Error(t, r.err, r.output)
	require.Equal(t, baseEnv, dep.env(t))
	require.Equal(t, -1, r.index("docker compose --profile https --profile ui pull"))
	require.Contains(t, r.output, "docker compose --profile https --profile ui up -d --wait")
	require.Contains(t, r.output, ".env is unchanged")
	require.NotContains(t, r.output, "cp .env.previous .env")
}

func TestUpdate_FailureAfterPinningPrintsHowToRestoreEnv(t *testing.T) {
	t.Parallel()
	dep := newSite(t)
	dep.set(t, "fail", "up -d --wait")

	r := dep.run(t, "", "--signer", "v0.3.0", "--backup-dir", dep.backup, "--yes")

	require.Error(t, r.err, r.output)
	require.Contains(t, dep.env(t), "SIGNER_IMAGE="+signerRepo+"@"+signerDigest+"\n")
	require.Contains(t, r.output, "cp .env.previous .env")
	require.Contains(t, r.output, "docker compose --profile https --profile ui up -d --wait")
	// Migrations may have run: the way back names the database restore and does
	// not claim a stopped node.
	require.Contains(t, r.output, "docker compose logs migrate")
	require.Contains(t, r.output, "restore it from '"+dep.backup+"/database.dump'")
	require.Contains(t, r.output, "docker compose stop api signer")
	require.NotContains(t, r.output, "node is stopped")
}

func TestUpdate_PullFailureNamesTheWayBackForAStoppedNode(t *testing.T) {
	t.Parallel()
	dep := newSite(t)
	dep.set(t, "fail", " pull ")

	r := dep.run(t, "", "--signer", "v0.3.0", "--backup-dir", dep.backup, "--yes")

	require.Error(t, r.err, r.output)
	require.Contains(t, r.output, "node is stopped")
	require.Contains(t, r.output, "cp .env.previous .env")
	require.NotContains(t, r.output, "logs migrate")
}

func TestUpdate_AsksForConfirmationUnlessYes(t *testing.T) {
	t.Parallel()

	declined := newSite(t)
	r := declined.run(t, "n\n", "--signer", "v0.3.0", "--backup-dir", declined.backup)
	r.requireUntouched(t, declined)
	require.Contains(t, r.output, signerRepo+"@"+signerDigest)

	noAnswer := newSite(t)
	r = noAnswer.run(t, "", "--signer", "v0.3.0", "--backup-dir", noAnswer.backup)
	r.requireUntouched(t, noAnswer)

	accepted := newSite(t)
	r = accepted.run(t, "y\nstored\n", "--signer", "v0.3.0", "--backup-dir", accepted.backup)
	require.NoError(t, r.err, r.output)
	require.NotEqual(t, -1, r.index("docker compose --profile https --profile ui up -d --wait"))
}

func TestUpdate_PausesAfterTheBackupUntilStored(t *testing.T) {
	t.Parallel()

	for name, stdin := range map[string]string{"no answer": "y\n", "another answer": "y\nlater\n"} {
		dep := newSite(t)

		r := dep.run(t, stdin, "--signer", "v0.3.0", "--backup-dir", dep.backup)

		require.Error(t, r.err, name)
		require.NotEqual(t, -1, r.index("docker compose images --format json"), name)
		require.Equal(t, -1, r.index("docker compose --profile https --profile ui pull"), name)
		require.Equal(t, baseEnv, dep.env(t), name)
		require.NoFileExists(t, filepath.Join(dep.dir, ".env.previous"), name)
		require.Contains(t, r.output, "type stored", name)
		require.Contains(t, r.output, "docker compose --profile https --profile ui up -d --wait", name)
	}
}

func TestUpdate_EnvKeepsItsModeAndOtherLines(t *testing.T) {
	t.Parallel()
	dep := newSite(t)
	body := "POSTGRES_PASSWORD=secret\nCOMPOSE_PROFILES=https # the bundled proxy\n"
	dep.writeEnv(t, body)
	envPath := filepath.Join(dep.dir, ".env")
	require.NoError(t, os.Chmod(envPath, 0o640))

	r := dep.run(t, "", "--signer", "v0.3.0", "--backup-dir", dep.backup, "--yes")

	require.NoError(t, r.err, r.output)
	require.Equal(t, body+"SIGNER_IMAGE="+signerRepo+"@"+signerDigest+"\n", dep.env(t))
	info, err := os.Stat(envPath)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o640), info.Mode().Perm())
	require.NotEqual(
		t,
		-1,
		r.index("docker compose --profile https pull"),
		"the inline comment is not part of the value",
	)
	require.NotContains(t, r.output, "does not set COMPOSE_PROFILES")
}

func TestUpdate_WarnsWhenEnvSetsNoProfiles(t *testing.T) {
	t.Parallel()
	dep := newSite(t)
	dep.writeEnv(t, "SIGNER_IMAGE=ghcr.io/vilna-io/vks-signer:latest\n")

	r := dep.run(t, "", "--signer", "v0.3.0", "--backup-dir", dep.backup, "--yes")

	require.NoError(t, r.err, r.output)
	require.Contains(t, r.output, "does not set COMPOSE_PROFILES")
	require.NotEqual(t, -1, r.index("docker compose pull migrate signer api"))
}

func TestUpdate_ExistingBackupDirIsMadePrivate(t *testing.T) {
	t.Parallel()
	dep := newSite(t)
	require.NoError(t, os.Mkdir(dep.backup, 0o755))

	r := dep.run(t, "", "--signer", "v0.3.0", "--backup-dir", dep.backup, "--yes")

	require.NoError(t, r.err, r.output)
	info, err := os.Stat(dep.backup)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o700), info.Mode().Perm())
}

func TestUpdate_RefusesBadInputBeforeAnyNetworkCall(t *testing.T) {
	t.Parallel()

	for name, args := range map[string][]string{
		"no signer release":  {"--yes"},
		"yes without backup": {"--signer", "v0.3.0", "--yes"},
		"not a release tag":  {"--signer", "latest", "--yes"},
		"no v prefix":        {"--signer", "0.3.0", "--yes"},
		"unknown option":     {"--signer", "v0.3.0", "--profile", "https"},
		"ui release not tag": {"--signer", "v0.3.0", "--ui", "main"},
	} {
		dep := newSite(t)
		r := dep.run(t, "", args...)
		require.Error(t, r.err, name)
		require.Equal(t, -1, r.index("docker buildx"), name)
		require.Equal(t, -1, r.index("cosign verify"), name)
	}

	missingEnv := newSite(t)
	require.NoError(t, os.Remove(filepath.Join(missingEnv.dir, ".env")))
	r := missingEnv.run(t, "", "--signer", "v0.3.0", "--backup-dir", missingEnv.backup, "--yes")
	require.Error(t, r.err)
	require.Contains(t, r.output, ".env")

	linkedEnv := newSite(t)
	envPath := filepath.Join(linkedEnv.dir, ".env")
	require.NoError(t, os.Rename(envPath, envPath+".real"))
	require.NoError(t, os.Symlink(".env.real", envPath))
	r = linkedEnv.run(t, "", "--signer", "v0.3.0", "--backup-dir", linkedEnv.backup, "--yes")
	require.Error(t, r.err)
	require.Contains(t, r.output, "symbolic link")
	require.Equal(t, -1, r.index("cosign verify"))
}
