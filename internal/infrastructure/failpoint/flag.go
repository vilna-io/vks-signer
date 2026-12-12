package failpoint

import "strings"

// failAtFlag names the one stage whose cleanup fails. Only the qualification
// build reads it; a production binary has no such flag.
const failAtFlag = "--fail-at"

// failStage returns the value of --fail-at=<stage> or --fail-at <stage>, or ""
// when the flag is absent.
func failStage(args []string) string {
	for index, arg := range args {
		if value, found := strings.CutPrefix(arg, failAtFlag+"="); found {
			return value
		}

		if arg == failAtFlag && index+1 < len(args) {
			return args[index+1]
		}
	}

	return ""
}
