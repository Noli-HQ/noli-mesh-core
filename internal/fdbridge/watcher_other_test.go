//go:build unix && !linux && !darwin

package fdbridge

func watcherIsIdle() bool { return true }
