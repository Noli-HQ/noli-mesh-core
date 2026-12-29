//go:build unix && !linux && !darwin

package desktop

import "net"

func verifyPeerUID(net.Conn) error { return nil }

func checkPeerUID(uint32, uint32) error { return nil }
