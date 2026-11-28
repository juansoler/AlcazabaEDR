package collectors

import (
	"os"
	"strconv"
	"time"
)

// envDuration reads an optional duration setting from the environment and
// falls back to def when it is unset or not a valid duration.
func envDuration(key string, def time.Duration) time.Duration {
	v := os.Getenv(key)
	if v == "" {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil || d < 200*time.Millisecond {
		return def
	}
	return d
}

// envInt reads an optional integer setting from the environment.
func envInt(key string, def int64) int64 {
	v := os.Getenv(key)
	if v == "" {
		return def
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n <= 0 {
		return def
	}
	return n
}
