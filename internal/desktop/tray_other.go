//go:build !windows

package desktop

type Callbacks struct {
	OnOpenUI       func()
	OnToggleBypass func(bypass bool)
	IsBypassed     func() bool
	OnToggleFW     func(enabled bool)
	IsFirewallOn   func() bool
	OnResetProxy   func()
	OnExit         func()
}

type Controller struct{}

func New(cb Callbacks) *Controller { return &Controller{} }
func (c *Controller) Start()       {}
func (c *Controller) Update()      {}
func (c *Controller) Stop()        {}
