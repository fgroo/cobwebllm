//go:build windows

package desktop

import (
	_ "embed"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"
)

//go:embed icon_active.png
var iconActivePNG []byte

//go:embed icon_bypass.png
var iconBypassPNG []byte

var (
	modUser32   = syscall.NewLazyDLL("user32.dll")
	modShell32  = syscall.NewLazyDLL("shell32.dll")
	modKernel32 = syscall.NewLazyDLL("kernel32.dll")

	procGetModuleHandleW         = modKernel32.NewProc("GetModuleHandleW")
	procRegisterClassExW         = modUser32.NewProc("RegisterClassExW")
	procCreateWindowExW          = modUser32.NewProc("CreateWindowExW")
	procDefWindowProcW           = modUser32.NewProc("DefWindowProcW")
	procGetMessageW              = modUser32.NewProc("GetMessageW")
	procTranslateMessage         = modUser32.NewProc("TranslateMessage")
	procDispatchMessageW         = modUser32.NewProc("DispatchMessageW")
	procPostQuitMessage          = modUser32.NewProc("PostQuitMessage")
	procPostMessageW             = modUser32.NewProc("PostMessageW")
	procDestroyWindow            = modUser32.NewProc("DestroyWindow")
	procCreatePopupMenu          = modUser32.NewProc("CreatePopupMenu")
	procAppendMenuW              = modUser32.NewProc("AppendMenuW")
	procTrackPopupMenu           = modUser32.NewProc("TrackPopupMenu")
	procDestroyMenu              = modUser32.NewProc("DestroyMenu")
	procSetForegroundWindow      = modUser32.NewProc("SetForegroundWindow")
	procGetCursorPos             = modUser32.NewProc("GetCursorPos")
	procCreateIconFromResourceEx = modUser32.NewProc("CreateIconFromResourceEx")
	procLoadIconW                = modUser32.NewProc("LoadIconW")
	procDestroyIcon              = modUser32.NewProc("DestroyIcon")
	procRegisterWindowMessageW   = modUser32.NewProc("RegisterWindowMessageW")
	procShellNotifyIconW         = modShell32.NewProc("Shell_NotifyIconW")
)

const (
	wmNull           = 0x0000
	wmDestroy        = 0x0002
	wmCommand        = 0x0111
	wmApp            = 0x8000
	wmTrayCallback   = wmApp + 1
	wmTrayUpdateIcon = wmApp + 2
	wmTrayQuit       = wmApp + 3

	wmLButtonUp     = 0x0202
	wmLButtonDblClk = 0x0203
	wmRButtonUp     = 0x0205
	wmContextMenu   = 0x007B

	nimAdd    = 0x00000000
	nimModify = 0x00000001
	nimDelete = 0x00000002

	nifMessage = 0x00000001
	nifIcon    = 0x00000002
	nifTip     = 0x00000004

	mfString    = 0x00000000
	mfSeparator = 0x00000800
	mfChecked   = 0x00000008
	mfUnchecked = 0x00000000
	mfGrayed    = 0x00000001

	tpmLeftAlign   = 0x0000
	tpmBottomAlign = 0x0020
	tpmRightButton = 0x0002

	idiApplication = 32512

	cmdOpenUI       = 1001
	cmdToggleBypass = 1002
	cmdToggleFW     = 1003
	cmdResetProxy   = 1004
	cmdExit         = 1005
)

type wndClassExW struct {
	cbSize        uint32
	style         uint32
	lpfnWndProc   uintptr
	cbClsExtra    int32
	cbWndExtra    int32
	hInstance     uintptr
	hIcon         uintptr
	hCursor       uintptr
	hbrBackground uintptr
	lpszMenuName  *uint16
	lpszClassName *uint16
	hIconSm       uintptr
}

type point struct {
	X int32
	Y int32
}

type msg struct {
	HWnd    uintptr
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      point
}

type notifyIconDataW struct {
	cbSize           uint32
	hWnd             uintptr
	uID              uint32
	uFlags           uint32
	uCallbackMessage uint32
	hIcon            uintptr
	szTip            [128]uint16
	dwState          uint32
	dwStateMask      uint32
	szInfo           [256]uint16
	uVersion         uint32
	szInfoTitle      [64]uint16
	dwInfoFlags      uint32
	guidItem         [16]byte
	hBalloonIcon     uintptr
}

// Callbacks connects the native Windows System Tray right-click menu to CobwebLLM Core.
type Callbacks struct {
	OnOpenUI       func()
	OnToggleBypass func(bypass bool)
	IsBypassed     func() bool
	OnToggleFW     func(enabled bool)
	IsFirewallOn   func() bool
	OnResetProxy   func()
	OnExit         func()
}

// Controller manages the live Windows Notification Area (System Tray) icon and popup menu.
type Controller struct {
	cb             Callbacks
	mu             sync.Mutex
	hwnd           uintptr
	hIconActive    uintptr
	hIconBypass    uintptr
	taskbarCreated uint32
	running        atomic.Bool
}

var (
	globalMu   sync.Mutex
	globalCtrl *Controller
)

// New creates a new Windows System Tray controller.
func New(cb Callbacks) *Controller {
	return &Controller{cb: cb}
}

// Start runs the Win32 Tray message loop on a dedicated OS-locked goroutine (non-blocking).
func (c *Controller) Start() {
	if !c.running.CompareAndSwap(false, true) {
		return
	}
	go c.runLoop()
}

// Update refreshes the tray icon color (green=active, amber=paused/bypass) and tooltip safely from any goroutine.
func (c *Controller) Update() {
	c.mu.Lock()
	h := c.hwnd
	c.mu.Unlock()
	if h != 0 {
		_, _, _ = procPostMessageW.Call(h, wmTrayUpdateIcon, 0, 0)
	}
}

// Stop removes the tray icon cleanly and exits the Win32 message loop.
func (c *Controller) Stop() {
	if !c.running.CompareAndSwap(true, false) {
		return
	}
	c.mu.Lock()
	h := c.hwnd
	c.mu.Unlock()
	if h != 0 {
		_, _, _ = procPostMessageW.Call(h, wmTrayQuit, 0, 0)
	}
}

func (c *Controller) runLoop() {
	// Win32 message loops MUST stay locked to a single OS thread!
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	globalMu.Lock()
	globalCtrl = c
	globalMu.Unlock()

	hInst, _, _ := procGetModuleHandleW.Call(0)
	className, _ := syscall.UTF16PtrFromString("CobwebLLMTrayWindowClass")
	tbMsgName, _ := syscall.UTF16PtrFromString("TaskbarCreated")
	tbMsg, _, _ := procRegisterWindowMessageW.Call(uintptr(unsafe.Pointer(tbMsgName)))
	c.taskbarCreated = uint32(tbMsg)

	c.hIconActive = loadIconFromPNG(iconActivePNG)
	c.hIconBypass = loadIconFromPNG(iconBypassPNG)

	wc := wndClassExW{
		cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		lpfnWndProc:   syscall.NewCallback(trayWndProc),
		hInstance:     hInst,
		hIcon:         c.hIconActive,
		lpszClassName: className,
	}
	_, _, _ = procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))

	winTitle, _ := syscall.UTF16PtrFromString("CobwebLLM Tray")
	hwnd, _, _ := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(className)),
		uintptr(unsafe.Pointer(winTitle)),
		0, 0, 0, 0, 0,
		0, 0, hInst, 0,
	)
	if hwnd == 0 {
		return
	}

	c.mu.Lock()
	c.hwnd = hwnd
	c.mu.Unlock()

	c.addOrModifyIcon(nimAdd)

	var m msg
	for {
		ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(ret) <= 0 {
			break
		}
		_, _, _ = procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		_, _, _ = procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}

	c.removeIcon()
	if c.hIconActive != 0 {
		_, _, _ = procDestroyIcon.Call(c.hIconActive)
	}
	if c.hIconBypass != 0 {
		_, _, _ = procDestroyIcon.Call(c.hIconBypass)
	}
	c.mu.Lock()
	c.hwnd = 0
	c.mu.Unlock()
}

func trayWndProc(hwnd uintptr, message uint32, wParam, lParam uintptr) uintptr {
	globalMu.Lock()
	c := globalCtrl
	globalMu.Unlock()
	if c == nil {
		ret, _, _ := procDefWindowProcW.Call(hwnd, uintptr(message), wParam, lParam)
		return ret
	}

	if c.taskbarCreated != 0 && message == c.taskbarCreated {
		// Windows Explorer restarted -> re-register tray icon automatically!
		c.addOrModifyIcon(nimAdd)
		return 0
	}

	switch message {
	case wmTrayCallback:
		ev := uint32(lParam & 0xFFFF)
		switch ev {
		case wmLButtonDblClk, wmLButtonUp:
			if c.cb.OnOpenUI != nil {
				go c.cb.OnOpenUI()
			}
		case wmRButtonUp, wmContextMenu:
			c.showContextMenu(hwnd)
		}
		return 0

	case wmTrayUpdateIcon:
		c.addOrModifyIcon(nimModify)
		return 0

	case wmTrayQuit:
		_, _, _ = procDestroyWindow.Call(hwnd)
		return 0

	case wmCommand:
		cmdID := uint32(wParam & 0xFFFF)
		switch cmdID {
		case cmdOpenUI:
			if c.cb.OnOpenUI != nil {
				go c.cb.OnOpenUI()
			}
		case cmdToggleBypass:
			bypass := false
			if c.cb.IsBypassed != nil {
				bypass = c.cb.IsBypassed()
			}
			if c.cb.OnToggleBypass != nil {
				go func(next bool) {
					c.cb.OnToggleBypass(next)
					c.Update()
				}(!bypass)
			}
		case cmdToggleFW:
			fw := false
			if c.cb.IsFirewallOn != nil {
				fw = c.cb.IsFirewallOn()
			}
			if c.cb.OnToggleFW != nil {
				go c.cb.OnToggleFW(!fw)
			}
		case cmdResetProxy:
			if c.cb.OnResetProxy != nil {
				go c.cb.OnResetProxy()
			}
		case cmdExit:
			if c.cb.OnExit != nil {
				go c.cb.OnExit()
			}
			_, _, _ = procDestroyWindow.Call(hwnd)
		}
		return 0

	case wmDestroy:
		_, _, _ = procPostQuitMessage.Call(0)
		return 0
	}

	ret, _, _ := procDefWindowProcW.Call(hwnd, uintptr(message), wParam, lParam)
	return ret
}

func (c *Controller) showContextMenu(hwnd uintptr) {
	hMenu, _, _ := procCreatePopupMenu.Call()
	if hMenu == 0 {
		return
	}
	defer procDestroyMenu.Call(hMenu)

	bypassed := c.cb.IsBypassed != nil && c.cb.IsBypassed()
	fwOn := c.cb.IsFirewallOn != nil && c.cb.IsFirewallOn()

	statusText := "CobwebLLM — Filter aktiv"
	bypassLabel := "Filter pausieren (ungefilterter Durchlauf)"
	bypassFlag := uintptr(mfString | mfUnchecked)
	if bypassed {
		statusText = "CobwebLLM — Pausiert (Durchlauf)"
		bypassLabel = "Filter pausiert (klicken zum Aktivieren)"
		bypassFlag = uintptr(mfString | mfChecked)
	}

	fwFlag := uintptr(mfString | mfUnchecked)
	if fwOn {
		fwFlag = uintptr(mfString | mfChecked)
	}

	appendMenuItem(hMenu, mfString|mfGrayed, 0, statusText)
	appendMenuItem(hMenu, mfSeparator, 0, "")
	appendMenuItem(hMenu, mfString, cmdOpenUI, "Oberfläche öffnen")
	appendMenuItem(hMenu, bypassFlag, cmdToggleBypass, bypassLabel)
	appendMenuItem(hMenu, fwFlag, cmdToggleFW, "Agent-Firewall (Tool-Freigabe)")
	appendMenuItem(hMenu, mfSeparator, 0, "")
	appendMenuItem(hMenu, mfString, cmdResetProxy, "Proxy-Notfall-Reset")
	appendMenuItem(hMenu, mfString, cmdExit, "CobwebLLM vollständig beenden")

	var pt point
	_, _, _ = procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	_, _, _ = procSetForegroundWindow.Call(hwnd)
	_, _, _ = procTrackPopupMenu.Call(
		hMenu,
		tpmLeftAlign|tpmBottomAlign|tpmRightButton,
		uintptr(pt.X),
		uintptr(pt.Y),
		0,
		hwnd,
		0,
	)
	// KB135788: required so menu dismisses cleanly when clicking outside
	_, _, _ = procPostMessageW.Call(hwnd, wmNull, 0, 0)
}

func appendMenuItem(hMenu, flags, id uintptr, label string) {
	if flags == mfSeparator {
		_, _, _ = procAppendMenuW.Call(hMenu, mfSeparator, 0, 0)
		return
	}
	p, _ := syscall.UTF16PtrFromString(label)
	_, _, _ = procAppendMenuW.Call(hMenu, flags, id, uintptr(unsafe.Pointer(p)))
}

func (c *Controller) addOrModifyIcon(action uintptr) {
	c.mu.Lock()
	h := c.hwnd
	c.mu.Unlock()
	if h == 0 {
		return
	}

	bypassed := c.cb.IsBypassed != nil && c.cb.IsBypassed()
	icon := c.hIconActive
	tip := "CobwebLLM — PII-Filter aktiv (Rechtsklick für Menü)"
	if bypassed {
		icon = c.hIconBypass
		tip = "CobwebLLM — Pausiert / Durchlauf-Modus (Rechtsklick für Menü)"
	}

	nid := notifyIconDataW{
		cbSize:           uint32(unsafe.Sizeof(notifyIconDataW{})),
		hWnd:             h,
		uID:              1,
		uFlags:           nifMessage | nifIcon | nifTip,
		uCallbackMessage: wmTrayCallback,
		hIcon:            icon,
	}
	copyUTF16(nid.szTip[:], tip)
	_, _, _ = procShellNotifyIconW.Call(action, uintptr(unsafe.Pointer(&nid)))
}

func (c *Controller) removeIcon() {
	c.mu.Lock()
	h := c.hwnd
	c.mu.Unlock()
	if h == 0 {
		return
	}
	nid := notifyIconDataW{
		cbSize: uint32(unsafe.Sizeof(notifyIconDataW{})),
		hWnd:   h,
		uID:    1,
	}
	_, _, _ = procShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&nid)))
}

func loadIconFromPNG(pngData []byte) uintptr {
	if len(pngData) > 0 {
		h, _, _ := procCreateIconFromResourceEx.Call(
			uintptr(unsafe.Pointer(&pngData[0])),
			uintptr(len(pngData)),
			1,          // fIcon = TRUE
			0x00030000, // Windows Vista+ PNG icon format version
			32, 32,
			0,
		)
		if h != 0 {
			return h
		}
	}
	fallback, _, _ := procLoadIconW.Call(0, idiApplication)
	return fallback
}

func copyUTF16(dst []uint16, s string) {
	u, err := syscall.UTF16FromString(s)
	if err != nil {
		return
	}
	n := len(u)
	if n > len(dst) {
		n = len(dst)
		u[n-1] = 0
	}
	copy(dst[:n], u[:n])
}
