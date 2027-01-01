//go:build !windows

package amsi

func nativeAMSIScan(contentName, script string) (bool, string) {
	return false, ""
}
