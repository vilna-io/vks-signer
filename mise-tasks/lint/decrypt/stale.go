package main

import (
	"fmt"
	"go/types"
	"path/filepath"

	"golang.org/x/tools/go/packages"
)

// markDeclared records every guarded object the packages or their imports
// declare.
func (c *checker) markDeclared(pkgs []*packages.Package) {
	byPath := typesByPath(pkgs)

	for key := range guarded {
		if declared(byPath[key.pkg], key) {
			c.declared[key] = true
		}
	}
}

// declared reports whether pkg declares the function or the method key
// names.
func declared(pkg *types.Package, key object) bool {
	if pkg == nil {
		return false
	}

	if key.recv == "" {
		_, isFunc := pkg.Scope().Lookup(key.name).(*types.Func)

		return isFunc
	}

	return methodSignature(pkg, key) != nil
}

// stale returns a finding for every guarded object of the table that no pass
// found declared, for every one the product must name that is not
// referenced in its file, and for every one reached through an object the
// table does not guard. The table then names what the tree holds: a guarded
// object renamed or removed fails the check instead of dropping out of it.
// Each finding is placed in the object's file, under moduleDir.
func stale(declaredObjects map[object]bool, refs map[object]map[string]reference, moduleDir string) []string {
	var findings []string

	for key, file := range guarded {
		place := filepath.Join(moduleDir, filepath.FromSlash(file)) + ":1"

		if !declaredObjects[key] {
			findings = append(findings, fmt.Sprintf("%s: %s is guarded but declared nowhere the module reaches",
				place, key))

			continue
		}

		through, indirect := reachedThrough[key]

		switch {
		case indirect && guarded[through] == "":
			findings = append(findings, fmt.Sprintf("%s: %s is reached through %s, which is not guarded",
				place, key, through))
		case !indirect && !referencedIn(refs[key], file):
			findings = append(findings, fmt.Sprintf("%s: %s is guarded but not referenced in %s", place, key, file))
		default:
		}
	}

	return findings
}

// referencedIn reports whether one of uses is in file.
func referencedIn(uses map[string]reference, file string) bool {
	for _, use := range uses {
		if use.rel == file {
			return true
		}
	}

	return false
}
