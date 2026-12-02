// Package announcement_responder manages relay sessions and bounded dispatch.
// The supervisor owns admission, lanes, and strand ordering. Business reactions
// live in workers/announcement_responder and are bound through the ports
// declared here by the composition root.
package announcement_responder
