package core

type Capability string

const (
	// Network capabilities
	CapNetLimit Capability = "netlimit"
	CapTLS      Capability = "tls"
	CapProxyTLS Capability = "proxy_tls" // TLS ends at a trusted reverse proxy
	CapAuth     Capability = "auth"

	// Session capabilities
	CapSessionAware Capability = "session_aware"
	CapMultiSession Capability = "multi_session"

	// Flow capabilities
	CapBackpressure Capability = "backpressure" // a full input stalls the pipeline instead of dropping
	CapConfirm      Capability = "confirm"      // settles its events' receipts once they are written or delivered
)
