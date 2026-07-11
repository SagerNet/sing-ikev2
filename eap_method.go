package ikev2

type eapServerOutcome uint8

const (
	eapServerOutcomeContinue eapServerOutcome = iota + 1
	eapServerOutcomeAuthenticated
	eapServerOutcomeRejected
)

type eapServerResult struct {
	packet  []byte
	outcome eapServerOutcome
}

type eapServerMethod interface {
	start() (eapServerResult, error)
	process(responseData []byte) (eapServerResult, error)
	reject() (eapServerResult, error)
	masterSessionKey() []byte
	authenticatedIdentity() string
	close()
}

type eapClientMethod interface {
	process(requestData []byte) ([]byte, bool, error)
	masterSessionKey() []byte
	close()
}
