package transferservice

import "github.com/vilna-io/vks-signer/internal/domain/transfer"

func decidedLook(admitted SelfTestAdmitted) testLook {
	var result testLook
	result.decided = &admitted

	return result
}

func orNone(decided *SelfTestAdmitted) SelfTestAdmitted {
	var none SelfTestAdmitted
	if decided == nil {
		return none
	}

	return *decided
}

func orDecided(decided *SelfTestAdmitted) testLook {
	var none testLook
	if decided == nil {
		return none
	}

	return decidedLook(*decided)
}

func refusedTest(reason transfer.Reason) SelfTestAdmitted {
	var result SelfTestAdmitted
	result.Refusal = &transfer.Refusal{Expired: reason == transfer.ReasonExpired, Reason: reason}

	return result
}

func silentTest(reason transfer.Reason) SelfTestAdmitted {
	var result SelfTestAdmitted
	result.Silent = reason

	return result
}
