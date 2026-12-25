package transferservice

func (r *Restorer) Later() func() []byte { return r.library.RestoreShare }
