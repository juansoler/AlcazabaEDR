//go:build darwin && !(cgo && esf)

package collectors

// ESFSubscriber represents the macOS EndpointSecurity.framework subscriber.
// When compiled without CGO/`-tags esf`, macOS uses the pure-Go collectors.
type ESFSubscriber struct{}

func NewESFSubscriber() *ESFSubscriber {
	return &ESFSubscriber{}
}

func (e *ESFSubscriber) Available() bool {
	return false
}

func (e *ESFSubscriber) Mode() string {
	return "pure_go_fallback"
}
