package main

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/gokern/werr/v2"
	"go.yaml.in/yaml/v3"
)

// sqlcConfig is the part of configs/sqlc.yaml this check reads.
type sqlcConfig struct {
	SQL []sqlcBlock `yaml:"sql"`
}

// sqlcBlock is one entry of the `sql:` list.
type sqlcBlock struct {
	Gen    sqlcGen   `yaml:"gen"`
	Schema yaml.Node `yaml:"schema"`
}

// sqlcGen is a block's `gen:` mapping.
type sqlcGen struct {
	Go sqlcGo `yaml:"go"`
}

// sqlcGo is a block's Go generator settings.
type sqlcGo struct {
	Overrides []sqlcOverride `yaml:"overrides"`
}

// sqlcOverride is one entry of a block's `overrides:` list. GoType is a string
// ("github.com/google/uuid.UUID") or a mapping with an import and a type. The key names
// are sqlc's own.
//
//nolint:tagliatelle // the keys are the generator's, not this program's to rename
type sqlcOverride struct {
	DBType   string    `yaml:"db_type"`
	Column   string    `yaml:"column"`
	Nullable bool      `yaml:"nullable"`
	GoType   yaml.Node `yaml:"go_type"`
}

// canonicalOverrides is the override set, keyed by the column
// type, and whether it applies to the nullable form, to the Go type it generates.
//
//nolint:gochecknoglobals // a fixed lookup table, not mutable state
var canonicalOverrides = map[string]string{
	"uuid|false":  "github.com/google/uuid.UUID",
	"jsonb|false": "encoding/json.RawMessage",
	"jsonb|true":  "encoding/json.RawMessage",
}

// checkSqlcConfig is N5: the type mapping is the same in every repository, and a
// service's own deviations are column entries, each stating the column it is for.
func checkSqlcConfig(root string) ([]string, error) {
	file := filepath.Join(root, filepath.FromSlash(sqlcConfigPath))

	// #nosec G304 -- The path is the repository's own configuration file.
	source, err := os.ReadFile(file)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}

	if err != nil {
		return nil, werr.Wrapf(errUnreadable, "read %s: %v", sqlcConfigPath, err)
	}

	var config sqlcConfig

	err = yaml.Unmarshal(source, &config)
	if err != nil {
		return nil, werr.Wrapf(err, "parse %s", sqlcConfigPath)
	}

	var findings []string

	for index, block := range config.SQL {
		prefix := "N5 " + sqlcConfigPath + " sql[" + strconv.Itoa(index) + "]: "
		findings = append(findings, checkSchemaEntries(prefix, block.Schema)...)
		findings = append(findings, checkOverrideBlock(prefix, block.Gen.Go.Overrides)...)
	}

	return findings, nil
}

// checkOverrideBlock checks one block's overrides against the canonical set.
func checkOverrideBlock(prefix string, overrides []sqlcOverride) []string {
	var findings []string

	seen := make(map[string]bool)

	for _, override := range overrides {
		findings = append(findings, checkOverride(prefix, override, seen)...)
	}

	for key := range canonicalOverrides {
		if !seen[key] {
			findings = append(findings, prefix+"the canonical override of "+key+" is missing")
		}
	}

	return findings
}

// checkOverride checks one override and records the canonical entry it satisfies.
func checkOverride(prefix string, override sqlcOverride, seen map[string]bool) []string {
	goType := override.goType()

	if strings.Contains(goType, "NullUUID") || strings.Contains(goType, "sql.Null") {
		return []string{prefix + "go_type " + goType + " is a database carrier; nullable columns stay pgtype" +
			""}
	}

	if override.Column != "" {
		return nil
	}

	key := override.DBType + "|" + strconv.FormatBool(override.Nullable)

	want, canonical := canonicalOverrides[key]
	if !canonical {
		return []string{prefix + "override of " + key + " is outside the canonical set;" +
			" a column-specific deviation is a `column:` entry"}
	}

	seen[key] = true

	if goType != want {
		return []string{prefix + "override of " + key + " maps to " + goType + ", the canonical type is " + want +
			""}
	}

	return nil
}

// goType renders the override's go_type as `import.Type`, or the scalar as written.
func (o sqlcOverride) goType() string {
	switch o.GoType.Kind {
	case yaml.ScalarNode:
		return o.GoType.Value
	case yaml.DocumentNode, yaml.SequenceNode, yaml.AliasNode:
		return ""
	case yaml.MappingNode:
		var mapped struct {
			Import string `yaml:"import"`
			Type   string `yaml:"type"`
		}

		err := o.GoType.Decode(&mapped)
		if err != nil {
			return ""
		}

		if mapped.Import == "" {
			return mapped.Type
		}

		return mapped.Import + "." + mapped.Type
	}

	return ""
}

// checkSchemaEntries checks a block's `schema:`: the up migrations, and at most files that
// describe relations an outside owner created (the migration tool's own table, sequences),
// named `*_external.sql`, which sqlc needs to resolve a query and no migration may create.
func checkSchemaEntries(prefix string, schema yaml.Node) []string {
	entries, ok := schemaEntries(schema)
	if !ok {
		return []string{prefix + "schema is neither a path nor a list of paths"}
	}

	var findings []string

	migrations := false

	for _, entry := range entries {
		switch {
		case strings.HasSuffix(entry, "migrations/*.up.sql"):
			migrations = true
		case strings.HasSuffix(entry, "_external.sql"):
		default:
			findings = append(findings, prefix+"schema entry "+entry+" is neither the up migrations nor an"+
				" *_external.sql file of externally owned relations")
		}
	}

	if !migrations && len(entries) > 0 {
		findings = append(findings, prefix+"schema does not read the up migrations")
	}

	return findings
}

// schemaEntries lists the paths of a `schema:` value: a scalar, a list, or nothing.
func schemaEntries(schema yaml.Node) ([]string, bool) {
	switch schema.Kind {
	case yaml.ScalarNode:
		return []string{schema.Value}, true
	case yaml.SequenceNode:
		entries := make([]string, 0, len(schema.Content))
		for _, item := range schema.Content {
			entries = append(entries, item.Value)
		}

		return entries, true
	case yaml.DocumentNode, yaml.MappingNode, yaml.AliasNode:
		return nil, false
	default:
		return nil, true
	}
}
