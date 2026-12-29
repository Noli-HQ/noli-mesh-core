//go:build unix && !linux && !darwin

package fdbridge

const (
	watcherUsesShared = false
	watcherUsesEpoll  = false
)

func watcherIsIdle() bool { return true }
