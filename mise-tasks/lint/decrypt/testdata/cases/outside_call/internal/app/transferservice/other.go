package transferservice

func (r *Restorer) Again() []byte { return r.library.RestoreShare() }
