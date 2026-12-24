package transferservice

type restorer interface{ RestoreShare() []byte }

type holder struct{ Library }

func (r *Restorer) Leak() (restorer, restorer) { return r.library, holder{r.library} }
