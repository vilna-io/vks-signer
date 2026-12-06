// Package announcementresponder manages relay sessions and bounded dispatch.
// The supervisor owns admission, lanes, and strand ordering. Business reactions
// live in workers/announcementresponder and are bound through the ports
// declared here by the composition root.
package announcementresponder
