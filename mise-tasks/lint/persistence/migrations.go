package main

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/gokern/werr/v2"
)

const (
	defaultMarker = "lint:default-ok"
	safeMarker    = "lint:safe-down"
)

// migrationVerbs are the verbs a migration name may open with.
//
//nolint:gochecknoglobals // a fixed lookup table, not mutable state
var migrationVerbs = []string{
	"create", "add", "drop", "rename", "tighten", "grant", "index", "initialize", "retire",
	"enable", "remove", "alter", "replace", "backfill",
}

var (
	migrationName  = regexp.MustCompile(`^([0-9]{6})_([a-z]+)_([a-z0-9_]+)\.(up|down)\.sql$`)
	checkClause    = regexp.MustCompile(`(?i)\bCHECK\s*\(`)
	namedBefore    = regexp.MustCompile(`(?i)\bCONSTRAINT\s+("[^"]+"|\w+)\s*$`)
	policyCheck    = regexp.MustCompile(`(?i)\bWITH\s+$`)
	raiseException = regexp.MustCompile(`(?i)\bRAISE\s+EXCEPTION\b`)
	lockTimeout    = regexp.MustCompile(`(?i)^SET\s+LOCAL\s+lock_timeout\b`)
	stmtTimeout    = regexp.MustCompile(`(?i)^SET\s+LOCAL\s+statement_timeout\b`)
	beginWord      = regexp.MustCompile(`(?i)^(BEGIN|START\s+TRANSACTION)\b`)
	concurrently   = regexp.MustCompile(`(?i)\bINDEX\s+CONCURRENTLY\b`)
	batchedBlock   = regexp.MustCompile(`(?is)^\s*DO\b.*\bCOMMIT\b`)
	addWord        = regexp.MustCompile(`\bADD\s+(\w+)`)
	dropWord       = regexp.MustCompile(`\bDROP\s+(\w+)`)
	defaultWord    = regexp.MustCompile(`(?i)\bDEFAULT\b`)
	defaultExempt  = regexp.MustCompile(`(?i)\b(DROP\s+DEFAULT|DEFAULT\s+(PRIVILEGES|VALUES)|BY\s+DEFAULT)\b`)
	createTable    = regexp.MustCompile(`(?i)\bCREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?("[^"]+"|[\w.]+)`)
	dropTable      = regexp.MustCompile(`(?i)^\s*DROP\s+TABLE\s+(?:IF\s+EXISTS\s+)?(.+?)\s*(?:CASCADE|RESTRICT)?\s*$`)
)

// migration is one .sql file of the migrations directory.
type migration struct {
	name     string
	sequence int
	verb     string
	up       bool
	text     string
}

// checkMigrations is N7: names, named CHECKs, no domain DEFAULT, bounded locks and a
// destructive down that refuses or says why it is safe.
func checkMigrations(root string) ([]string, error) {
	dir := filepath.Join(root, filepath.FromSlash(migrationsRoot))

	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}

	if err != nil {
		return nil, werr.Wrapf(errUnreadable, "read %s: %v", migrationsRoot, err)
	}

	highWater, err := readHighWater(root)
	if err != nil {
		return nil, err
	}

	migrations, findings, err := readMigrations(dir, entries)
	if err != nil {
		return nil, err
	}

	findings = append(findings, checkPairs(migrations)...)

	for _, current := range migrations {
		findings = append(findings, checkTimeouts(current)...)

		switch {
		case !current.up:
			findings = append(findings, checkDown(current, migrations)...)
		case current.sequence > highWater:
			findings = append(findings, checkUp(current)...)
		default:
		}
	}

	return findings, nil
}

// readMigrations reads every .sql file; the names that are not migration names come
// back as findings.
func readMigrations(dir string, entries []os.DirEntry) ([]migration, []string, error) {
	var (
		migrations []migration
		findings   []string
	)

	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
			continue
		}

		found, finding, err := readMigration(dir, entry.Name())
		if err != nil {
			return nil, nil, err
		}

		if finding != "" {
			findings = append(findings, finding)
		} else {
			migrations = append(migrations, found)
		}
	}

	return migrations, findings, nil
}

// readHighWater reads the sequence above which a migration must also meet the
// constraint-naming and default rules: the last one that predates this check. A
// repository with none checks them all.
func readHighWater(root string) (int, error) {
	// #nosec G304 -- The path is the repository's own record.
	raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(highWaterPath)))
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}

	if err != nil {
		return 0, werr.Wrapf(errUnreadable, "read %s: %v", highWaterPath, err)
	}

	sequence, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil {
		return 0, werr.Wrapf(err, "%s holds a sequence number", highWaterPath)
	}

	return sequence, nil
}

// readMigration reads one file; a name that is not NNNNNN_verb_object.{up,down}.sql with
// a listed verb is a finding.
func readMigration(dir, name string) (migration, string, error) {
	empty := migration{name: "", sequence: 0, verb: "", up: false, text: ""}

	parts := migrationName.FindStringSubmatch(name)
	if parts == nil {
		return empty, "N7 " + migrationsRoot + "/" + name +
			": not NNNNNN_verb_object.{up,down}.sql", nil
	}

	if !slices.Contains(migrationVerbs, parts[2]) {
		return empty, "N7 " + migrationsRoot + "/" + name + ": " + parts[2] +
			" is not a migration verb", nil
	}

	// #nosec G304 -- Paths come from a listing of the repository's own migrations directory.
	text, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return empty, "", werr.Wrapf(errUnreadable, "read %s: %v", name, err)
	}

	sequence, err := strconv.Atoi(parts[1])
	if err != nil {
		return empty, "", werr.Wrapf(err, "sequence of %s", name)
	}

	return migration{name: name, sequence: sequence, verb: parts[2], up: parts[4] == "up", text: string(text)}, "", nil
}

// checkPairs reports an up without its down and a down without its up.
func checkPairs(migrations []migration) []string {
	type pairKey struct {
		stem string
		up   bool
	}

	have := make(map[pairKey]bool, len(migrations))

	for _, current := range migrations {
		stem := strings.TrimSuffix(strings.TrimSuffix(current.name, ".up.sql"), ".down.sql")
		have[pairKey{stem: stem, up: current.up}] = true
	}

	var findings []string

	for key := range have {
		if !have[pairKey{stem: key.stem, up: !key.up}] {
			missing := "down"
			if !key.up {
				missing = "up"
			}

			findings = append(
				findings,
				"N7 "+migrationsRoot+"/"+key.stem+": has no "+missing+" file",
			)
		}
	}

	return findings
}

// sqlLine is one line of a migration: its text without the comment and its number.
type sqlLine struct {
	number int
	code   string
}

// codeLines strips `--` comments, keeping the numbering.
func codeLines(text string) []sqlLine {
	raw := strings.Split(text, "\n")
	lines := make([]sqlLine, len(raw))

	for index, line := range raw {
		code, _, _ := strings.Cut(line, "--")

		lines[index] = sqlLine{number: index + 1, code: code}
	}

	return lines
}

// checkUp reports an anonymous CHECK and an undeclared domain DEFAULT of one up file.
func checkUp(current migration) []string {
	var findings []string

	lines := codeLines(current.text)

	var code strings.Builder

	offsets := make([]int, 0, len(lines))

	for _, line := range lines {
		offsets = append(offsets, code.Len())
		code.WriteString(line.code + "\n")
	}

	text := code.String()

	for _, match := range checkClause.FindAllStringIndex(text, -1) {
		before := text[:match[0]]
		if namedBefore.MatchString(before) || policyCheck.MatchString(before) {
			continue
		}

		findings = append(findings, "N7 "+migrationsRoot+"/"+current.name+":"+strconv.Itoa(lineAt(offsets, match[0]))+
			": an anonymous CHECK; name it with CONSTRAINT <table>_<purpose>_check")
	}

	return append(findings, checkDefaults(current, text, offsets)...)
}

// checkDefaults reports a DEFAULT on a domain column: in a CREATE TABLE or a SET
// DEFAULT, not in the ADD COLUMN backfill mechanic, unless the line or the one above it
// says `-- lint:default-ok <reason>`.
func checkDefaults(current migration, text string, offsets []int) []string {
	var findings []string

	raw := strings.Split(current.text, "\n")

	for _, statement := range splitStatements(text) {
		if !definesDomainColumns(statement.text) {
			continue
		}

		cleaned := defaultExempt.ReplaceAllString(statement.text, "")

		for _, match := range defaultWord.FindAllStringIndex(cleaned, -1) {
			line := lineAt(offsets, statement.start+match[0])
			if !declaredDefault(raw, line) {
				findings = append(findings, "N7 "+migrationsRoot+"/"+current.name+":"+strconv.Itoa(line)+
					": a DEFAULT on a domain column; the domain owns the value,"+
					" or say `-- "+defaultMarker+" <reason>` beside it")
			}
		}
	}

	return findings
}

// definesDomainColumns reports whether a statement is one where a DEFAULT is a domain
// column's: CREATE TABLE and ALTER TABLE, except ADD COLUMN, the backfill mechanic.
func definesDomainColumns(statement string) bool {
	head := strings.ToUpper(strings.TrimSpace(statement))

	switch {
	case strings.HasPrefix(head, "CREATE TABLE"):
		return true
	case strings.HasPrefix(head, "ALTER TABLE"):
		return !changesColumn(addWord, head, notColumnAdds)
	default:
		return false
	}
}

// declaredDefault reports whether line (1-based) or the line above carries the marker
// with a reason.
func declaredDefault(raw []string, line int) bool {
	for _, candidate := range []int{line - 1, line - 2} {
		if candidate < 0 || candidate >= len(raw) {
			continue
		}

		_, rest, found := strings.Cut(raw[candidate], "--")
		if !found {
			continue
		}

		reason, marked := strings.CutPrefix(strings.TrimSpace(rest), defaultMarker)
		if marked && strings.TrimSpace(reason) != "" {
			return true
		}
	}

	return false
}

// statement is one SQL statement of a migration and where its text starts.
type statement struct {
	text  string
	start int
}

// splitStatements cuts comment-free SQL at its semicolons.
func splitStatements(text string) []statement {
	var statements []statement

	start := 0

	for index, char := range text {
		if char == ';' {
			statements = append(statements, statement{text: text[start:index], start: start})
			start = index + 1
		}
	}

	if strings.TrimSpace(text[start:]) != "" {
		statements = append(statements, statement{text: text[start:], start: start})
	}

	return statements
}

// lineAt maps an offset into the comment-free text to its 1-based line.
func lineAt(offsets []int, offset int) int {
	line := 1

	for index, start := range offsets {
		if start > offset {
			break
		}

		line = index + 1
	}

	return line
}

// checkTimeouts is N7d: a migration opens by bounding its locks and its statements with
// SET LOCAL lock_timeout and SET LOCAL statement_timeout. The two shapes that run outside
// a transaction block, where SET LOCAL has nothing to scope to, take no preamble: a
// concurrent index build and a DO block that commits its own batches.
func checkTimeouts(current migration) []string {
	text := codeText(current.text)
	if concurrently.MatchString(text) || batchedBlock.MatchString(text) {
		return nil
	}

	if opensWithTimeouts(splitStatements(text)) {
		return nil
	}

	return []string{"N7 " + migrationsRoot + "/" + current.name +
		": a migration opens with `SET LOCAL lock_timeout` and `SET LOCAL statement_timeout` before" +
		" its first statement"}
}

// opensWithTimeouts reports whether both timeouts are set before the first statement that
// is neither of them nor the opening of an explicit transaction.
func opensWithTimeouts(statements []statement) bool {
	var lock, stmt bool

	for _, statement := range statements {
		head := strings.TrimSpace(statement.text)

		switch {
		case head == "", beginWord.MatchString(head):
		case lockTimeout.MatchString(head):
			lock = true
		case stmtTimeout.MatchString(head):
			stmt = true
		default:
			return lock && stmt
		}
	}

	return lock && stmt
}

// checkDown is N7c: a down that destroys data refuses to run on it, or says why nothing
// irreplaceable is lost. Dropping a table the matching up created is the up's exact
// inverse and is plain DDL.
func checkDown(current migration, all []migration) []string {
	created := tablesCreatedBy(current, all)
	text := codeText(current.text)
	destructive := slices.ContainsFunc(splitStatements(text), func(statement statement) bool {
		return destroys(statement.text, created)
	})

	if !destructive || raiseException.MatchString(text) || declaredSafe(current.text) {
		return nil
	}

	return []string{"N7 " + migrationsRoot + "/" + current.name +
		": a data-losing down refuses on populated data (RAISE EXCEPTION), or says `-- " + safeMarker +
		" <reason>` when what it removes is rebuilt or restored"}
}

// declaredSafe reports whether a down says `-- lint:safe-down <reason>` with a reason.
func declaredSafe(text string) bool {
	for line := range strings.SplitSeq(text, "\n") {
		_, rest, found := strings.Cut(line, "--")
		if !found {
			continue
		}

		reason, marked := strings.CutPrefix(strings.TrimSpace(rest), safeMarker)
		if marked && strings.TrimSpace(reason) != "" {
			return true
		}
	}

	return false
}

// codeText is a file's text without its comments.
func codeText(text string) string {
	lines := codeLines(text)
	parts := make([]string, len(lines))

	for index, line := range lines {
		parts[index] = line.code
	}

	return strings.Join(parts, "\n")
}

// tablesCreatedBy returns the tables the up file paired with a down creates.
func tablesCreatedBy(down migration, all []migration) map[string]bool {
	created := make(map[string]bool)
	upName := strings.TrimSuffix(down.name, ".down.sql") + ".up.sql"

	for _, candidate := range all {
		if candidate.name != upName {
			continue
		}

		for _, match := range createTable.FindAllStringSubmatch(codeText(candidate.text), -1) {
			created[normalizeTable(match[1])] = true
		}
	}

	return created
}

// normalizeTable lowercases a table name and drops its quotes and `public.` schema.
func normalizeTable(name string) string {
	bare := strings.ToLower(strings.Trim(strings.TrimSpace(name), "\""))

	return strings.TrimPrefix(bare, "public.")
}

// destroys reports whether a statement discards stored data: UPDATE, DELETE FROM and
// TRUNCATE, ALTER TABLE … DROP COLUMN, and DROP TABLE of a table the up did not create.
func destroys(text string, created map[string]bool) bool {
	head := strings.ToUpper(strings.Join(strings.Fields(text), " "))

	switch {
	case strings.HasPrefix(head, "UPDATE "),
		strings.HasPrefix(head, "DELETE FROM "),
		strings.HasPrefix(head, "TRUNCATE"):
		return true
	case strings.HasPrefix(head, "ALTER TABLE") && changesColumn(dropWord, head, notColumnDrops):
		return true
	}

	match := dropTable.FindStringSubmatch(strings.Join(strings.Fields(text), " "))
	if match == nil {
		return false
	}

	for table := range strings.SplitSeq(match[1], ",") {
		if !created[normalizeTable(table)] {
			return true
		}
	}

	return false
}

// notColumnAdds are the words after ADD that start something other than a column.
//
//nolint:gochecknoglobals // a fixed lookup table, not mutable state
var notColumnAdds = []string{"CONSTRAINT", "PRIMARY", "UNIQUE", "FOREIGN", "CHECK", "EXCLUDE"}

// notColumnDrops are the words after DROP that name something other than a column: a
// constraint, or what an ALTER COLUMN removes.
//
//nolint:gochecknoglobals // a fixed lookup table, not mutable state
var notColumnDrops = []string{"CONSTRAINT", "DEFAULT", "NOT", "IDENTITY", "EXPRESSION"}

// changesColumn reports whether an ALTER TABLE statement adds or drops a column, with or
// without the optional COLUMN keyword: the word after ADD or DROP is not one of skip.
func changesColumn(verb *regexp.Regexp, head string, skip []string) bool {
	for _, match := range verb.FindAllStringSubmatch(head, -1) {
		if !slices.Contains(skip, match[1]) {
			return true
		}
	}

	return false
}
