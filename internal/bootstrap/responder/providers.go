package responder

import (
	"github.com/vilna-io/vks-signer/internal/app/accountservice"
	"github.com/vilna-io/vks-signer/internal/app/transactionservice"
	"github.com/vilna-io/vks-signer/internal/workers/announcementresponder"
)

// ProvideAdmissions binds the account admission to the announcement
// responder's port.
func ProvideAdmissions(admissions *accountservice.Admissions) announcementresponder.Admissions {
	return admissionsAdapter{admissions: admissions}
}

// ProvideCeremonies binds the ceremony service to the announcement
// responder's port.
func ProvideCeremonies(ceremonies *accountservice.Ceremonies) announcementresponder.Ceremonies {
	return ceremoniesAdapter{Ceremonies: ceremonies}
}

// ProvideCloser narrows the account service to the one method the control
// plane may call on the Hub's word: the terminal statement about an account.
func ProvideCloser(lifecycle *accountservice.Lifecycle) announcementresponder.Closer {
	return closerAdapter{service: lifecycle}
}

// ProvideTransactions binds the transaction announcements to the announcement
// responder's port.
func ProvideTransactions(announcements *transactionservice.Announcements) announcementresponder.Transactions {
	return transactionsAdapter{Announcements: announcements}
}
