package platform

// RecoveryStep is one thing the recovery did.
type RecoveryStep struct {
	Title  string `json:"title"`
	Detail string `json:"detail"`
	Failed bool   `json:"failed,omitempty"`
}

type RecoveryOptions struct {
	DataDir         string // where the program keeps its files, among them the backup of the desktop's proxy
	ProxyAddr       string
	UIBypassAddress string
	OnlyProxy       bool // the counterpart of reset_proxy.bat: only CobwebLLM and the proxy
	NoSystemd       bool // COBWEBLLM_NO_SYSTEMD=1: there is no service to stop
}
