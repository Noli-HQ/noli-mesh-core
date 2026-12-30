//go:build ios || android || (!linux && !darwin && !windows)

package mesh

func platformInterfaceGateways() map[int]platformGatewayInfo {
	return nil
}
