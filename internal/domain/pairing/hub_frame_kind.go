package pairing

// HubFrameKind classifies one inbound Hub frame into the plane that handles
// it. HubFrameUnknown is a frame whose payload this build does not recognise,
// as a Hub speaking a newer contract sends one: after the handshake it is
// answered with UNSUPPORTED_MESSAGE and the session goes on, and before it the
// attempt ends. A frame that carries no kind at all is treated the same way.
//
// Ceremony_abort is the Hub's own statement that one ceremony attempt is over.
// It travels the MPC lane rather than the control one (route(),
// transport/announcementresponder): an abort must reach a run that can hold
// the control strand for the whole of a multi-round ceremony, and the MPC lane
// is the path already built to carry an attempt-scoped instruction past that.
// Directory_activity records a correlated reply already consumed by the
// adapter.
//
// Update_required is the Hub's signed refusal of this signer's hello. It is
// valid only in place of the Hub's hello, never inside an established session.
//
// Backup is one of the three frames of a backup round (BackupFrame). It has a
// plane of its own: one backup strand per session takes them in turn from a
// bounded queue, apart from the control and MPC lanes.
//
// ENUM(unknown, hello, update_required, heartbeat, control, envelope, relay_stored, error, ceremony_abort, directory_activity, backup)
//
//go:generate go tool go-enum --values --noprefix --prefix HubFrame
type HubFrameKind string
