package common

// EndpointAuthSyncPayload carries the bcrypt-hashed admin override password
// and pause policy from the server to connected agents.
// The plaintext password is never transmitted or stored.
type EndpointAuthSyncPayload struct {
	PasswordHash    string `json:"password_hash"`
	MaxPauseMinutes int    `json:"max_pause_minutes"`
	UpdatedAt       int64  `json:"updated_at"`
}
