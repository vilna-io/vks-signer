// Package announcementresponder manages relay sessions and bounded dispatch.
// The supervisor owns admission, lanes, and strand ordering. Business reactions
// live in workers/announcementresponder and are bound through the ports
// declared here by the composition root.
//
// Loop kind: E, a session runtime: a message-driven state machine with its own
// reconnect. (The kinds are A, a drain loop that claims one unit at a time; B, a
// periodic strand; C, a fan-out dispatcher; D, a scheduled strand whose next run
// is data-driven; E, a session runtime; F, a library run supervised by the
// entrypoint; G, a broker consumer.) The supervisor is the one process-lifetime
// task; each connected session runs a task group of its own because its lifetime
// is a reconnect, not the process: the reader, the writer, the control strands,
// the MPC strand, the relay retry strand and the backup strand. A strand that
// returns ends its session; a panic in any of them but the backup strand
// travels in that group's result, and the supervisor ends the process on it
// through its shutdown sequence. The backup strand contains its own panic and
// ends the session alone: everything it handles is a hub's backup frame or the
// node's own recovery key pass, and none of it may end the process. The retry
// strand is kind D and a local loop: the worker says when the next pass is due
// (its cadence survives a reconnect) and this package owns the timer.
//
// Scaling: one process serves one signer identity and holds one Hub session at a
// time. A second process for the same identity is not a way to share work: the
// durable session generation is advanced before every connect and the Hub fences
// on it, so the newer stream preempts the older one, and native MPC state lives
// in the process and cannot be handed over. The degree inside a session is fixed
// and each number is a decision: one reader, one writer, ControlConcurrency
// control strands (reactions are independent, bounded by the control queue),
// exactly one MPC strand (envelopes and stored receipts share it so a receipt
// cannot overtake the envelope it acknowledges), one retry strand and one
// backup strand (backup frames one at a time, from a bounded queue that serves
// vaults in turn). Each of these strands may hold a connection of the
// SIGNER_DATABASE_URL pool for a whole unit of work. The pool is sized in that
// URL. A pool with fewer connections than strands makes them wait for one,
// and the pool metrics show whether they do.
package announcementresponder
