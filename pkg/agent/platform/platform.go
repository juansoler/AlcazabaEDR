package platform

import (
	"runtime"
)

type Platform int

const (
	Unknown Platform = iota
	Windows
	Linux
	Darwin
)

func Detect() Platform {
	switch runtime.GOOS {
	case "windows":
		return Windows
	case "linux":
		return Linux
	case "darwin":
		return Darwin
	default:
		return Unknown
	}
}

func (p Platform) String() string {
	switch p {
	case Windows:
		return "windows"
	case Linux:
		return "linux"
	case Darwin:
		return "darwin"
	default:
		return "unknown"
	}
}

func IsWindows() bool {
	return Detect() == Windows
}

func IsLinux() bool {
	return Detect() == Linux
}

func IsDarwin() bool {
	return Detect() == Darwin
}
