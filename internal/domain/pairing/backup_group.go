package pairing

// BackupGroup names the group of backup frame classes a session treats
// alike: the frames of a backup round, the frames of a restore of a seat,
// the try abort, and the inventory request. The session's gates and the
// budgets its log lines are counted in read the group of a frame's class,
// never a list of classes of their own.
//
// ENUM(round, restore, try_abort, inventory)
//
//go:generate go tool go-enum --values
type BackupGroup string

// Group is the group class belongs to, and the zero group for a class this
// build does not declare. The switch names every class, so a class added to
// the enum fails the exhaustive lint here until it is given its group.
func (c BackupClass) Group() BackupGroup {
	switch c {
	case BackupClassRoundStart, BackupClassShareBackups, BackupClassRoundResult:
		return BackupGroupRound
	case BackupClassRestoreRequest, BackupClassRestoreBundle:
		return BackupGroupRestore
	case BackupClassTryAbort:
		return BackupGroupTryAbort
	case BackupClassInventoryRequest:
		return BackupGroupInventory
	default:
		return ""
	}
}
