// Package transferservice admits the runs of a change of access: it reads
// what the judgement of a change frame needs from the node's own records,
// judges the frame (transfer.JudgeChange), and stores a run it admits, with
// the account's place and epoch row a run needs, in one unit taken under the
// locks that keep the judgement true until it commits.
//
// Kind: noun service.
package transferservice
