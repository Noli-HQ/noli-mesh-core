//go:build !ts_omit_logtail

package mesh

import "tailscale.com/logtail"

func disableLogtail() { logtail.Disable() }
