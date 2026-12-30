//go:build ios || android || (darwin && !cgo) || (!linux && !darwin && !windows)

package mesh

type noopMDNSService struct{}

func startPlatformMDNS(_ mdnsConfig) (mdnsService, error) { return noopMDNSService{}, nil }
func (noopMDNSService) Update(string, bool)               {}
func (noopMDNSService) BrowseNow()                        {}
func (noopMDNSService) Close() error                      { return nil }
