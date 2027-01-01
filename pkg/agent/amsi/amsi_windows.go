//go:build windows

package amsi

import (
	"syscall"
	"unsafe"
)

var (
	amsiDLL          = syscall.NewLazyDLL("amsi.dll")
	procAmsiInit     = amsiDLL.NewProc("AmsiInitialize")
	procAmsiUninit   = amsiDLL.NewProc("AmsiUninitialize")
	procAmsiScanBuff = amsiDLL.NewProc("AmsiScanBuffer")
)

const amsiResultDetected = 32768

// nativeAMSIScan invokes Windows AMSI (amsi.dll) when available as a secondary
// signal. Any unavailable API or error fails open to the Go de-obfuscator.
func nativeAMSIScan(contentName, script string) (bool, string) {
	if len(script) == 0 || procAmsiInit.Find() != nil || procAmsiScanBuff.Find() != nil {
		return false, ""
	}
	appName, err := syscall.UTF16PtrFromString("SentinelEDR")
	if err != nil {
		return false, ""
	}
	if contentName == "" {
		contentName = "script"
	}
	namePtr, err := syscall.UTF16PtrFromString(contentName)
	if err != nil {
		return false, ""
	}
	var ctx uintptr
	hr, _, _ := procAmsiInit.Call(uintptr(unsafe.Pointer(appName)), uintptr(unsafe.Pointer(&ctx)))
	if hr != 0 || ctx == 0 {
		return false, ""
	}
	defer procAmsiUninit.Call(ctx)

	raw := []byte(script)
	var result uint32
	hr, _, _ = procAmsiScanBuff.Call(
		ctx,
		uintptr(unsafe.Pointer(&raw[0])),
		uintptr(len(raw)),
		uintptr(unsafe.Pointer(namePtr)),
		0,
		uintptr(unsafe.Pointer(&result)),
	)
	if hr != 0 {
		return false, ""
	}
	if result >= amsiResultDetected {
		return true, "Windows native AMSI flagged script content as malicious"
	}
	return false, ""
}
