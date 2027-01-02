//go:build ios || android

package mesh

import "net/http"

// Mobile builds exclude the container registry, C2C transport, broker adapter,
// and container SSH implementation completely. These zero-cost placeholders
// allow shared Node lifecycle methods to compile without mobile dependencies.

type containerState struct{}

type containerTeardown struct{}

func (t *containerTeardown) execute() {}

func initContainerHost(_ Host) bool { return false }

func (h *Node) setContainerDiscoveryHeaders(_ *networkRun, _ connTransportInfo, _ []byte, _ http.ResponseWriter) {
}

func (h *Node) acceptContainerC2C(_ *networkRun, w http.ResponseWriter, _ *http.Request) {
	http.Error(w, "not found", http.StatusNotFound)
}

func (h *Node) acceptContainerSSH(_ *networkRun, w http.ResponseWriter, _ *http.Request) {
	http.Error(w, "not found", http.StatusNotFound)
}

func (h *Node) closeContainerByTransportLocked(_ TransportKind, _ uint64) {}
func (h *Node) closeAllRemoteContainerLocked()                            {}
func (h *Node) retireIncomingContainerGrantsLocked(_ string, _ string) containerTeardown {
	return containerTeardown{}
}
func (h *Node) closeIncomingContainerTransportsLocked(_ string) containerTeardown {
	return containerTeardown{}
}
func (h *Node) retireOutgoingContainerGrantsLocked(_ string, _ string) containerTeardown {
	return containerTeardown{}
}
func (h *Node) retireAllContainerGrantsLocked(_ string) containerTeardown {
	return containerTeardown{}
}
func (h *Node) fenceAllContainerGrantsLocked(_ string) containerTeardown {
	return containerTeardown{}
}
func (h *Node) revalidateContainerLeasesLocked() containerTeardown {
	return containerTeardown{}
}
