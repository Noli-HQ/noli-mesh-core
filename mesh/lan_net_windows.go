//go:build windows

package mesh

import (
	"net"
	"net/netip"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modIphlpapi                  = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetIpForwardTable2       = modIphlpapi.NewProc("GetIpForwardTable2")
	procGetIpNetTable2           = modIphlpapi.NewProc("GetIpNetTable2")
	procFreeMibTable             = modIphlpapi.NewProc("FreeMibTable")
	procConvertInterfaceGuidLuid = modIphlpapi.NewProc("ConvertInterfaceGuidToLuid")
	procConvertInterfaceLuidIdx  = modIphlpapi.NewProc("ConvertInterfaceLuidToIndex")

	modOle32             = windows.NewLazySystemDLL("ole32.dll")
	procCoInitializeEx   = modOle32.NewProc("CoInitializeEx")
	procCoUninitialize   = modOle32.NewProc("CoUninitialize")
	procCoCreateInstance = modOle32.NewProc("CoCreateInstance")
)

const (
	winAF_INET             = 2
	winCLSCTX_ALL          = 0x17
	winCOINIT_MULTITHREAD  = 0x0
	winNlmCategoryPublic   = 0
	winNlmCategoryPrivate  = 1
	winNlmCategoryDomain   = 2
	winNlnsProbe           = 2
	winNlnsPermanent       = 6
)

var (
	clsidNetworkListManager = windows.GUID{
		Data1: 0xDCB00C01, Data2: 0x570F, Data3: 0x4A9B,
		Data4: [8]byte{0x8D, 0x69, 0x19, 0x9F, 0xDB, 0xA5, 0x72, 0x3B},
	}
	iidINetworkListManager = windows.GUID{
		Data1: 0xDCB00000, Data2: 0x570F, Data3: 0x4A9B,
		Data4: [8]byte{0x8D, 0x69, 0x19, 0x9F, 0xDB, 0xA5, 0x72, 0x3B},
	}
)

// SOCKADDR_INET union (28 bytes, 4-byte aligned).
type winSockaddrInet struct {
	Family uint16
	Data   [26]byte
}

func (s *winSockaddrInet) ipv4() (netip.Addr, bool) {
	if s.Family != winAF_INET {
		return netip.Addr{}, false
	}
	// SOCKADDR_IN: Family(0..1), Port(2..3), Addr(4..7) => Data[2..5]
	return netip.AddrFrom4([4]byte{s.Data[2], s.Data[3], s.Data[4], s.Data[5]}), true
}

// MIB_IPFORWARD_ROW2 (104 bytes, 8-byte aligned).
type mibIPForwardRow2 struct {
	InterfaceLuid        uint64
	InterfaceIndex       uint32
	DestinationPrefix    winSockaddrInet
	DestinationPrefixLen uint8
	_                    [3]byte
	NextHop              winSockaddrInet
	SitePrefixLength     uint8
	_                    [3]byte
	ValidLifetime        uint32
	PreferredLifetime    uint32
	Metric               uint32
	Protocol             uint32
	Loopback             uint8
	AutoconfigureAddress uint8
	Publish              uint8
	Immortal             uint8
	Age                  uint32
	Origin               uint32
}

type mibIPForwardTable2 struct {
	NumEntries uint32
	_          uint32
	Table      [1]mibIPForwardRow2
}

// MIB_IPNET_ROW2 (88 bytes, 8-byte aligned).
type mibIPNetRow2 struct {
	Address               winSockaddrInet
	InterfaceIndex        uint32
	InterfaceLuid         uint64
	PhysicalAddress       [32]byte
	PhysicalAddressLength uint32
	State                 uint32
	Flags                 uint8
	_                     [3]byte
	ReachabilityTime      uint32
}

type mibIPNetTable2 struct {
	NumEntries uint32
	_          uint32
	Table      [1]mibIPNetRow2
}

func platformInterfaceGateways() map[int]platformGatewayInfo {
	gws := readWindowsGateways()
	if len(gws) == 0 {
		return gws
	}
	macs := readWindowsNeighbors()
	cats := readWindowsAdapterCategories()
	for idx, info := range gws {
		if mac, ok := macs[winNeighKey{ifaceIndex: idx, ip: info.GatewayIP}]; ok {
			info.GatewayMAC = mac
		}
		if cat, ok := cats[idx]; ok {
			info.WinCategory = cat
		} else {
			// Fail closed to "public" when NLM COM cannot classify the adapter.
			info.WinCategory = "public"
		}
		gws[idx] = info
	}
	return gws
}

type winNeighKey struct {
	ifaceIndex int
	ip         netip.Addr
}

func readWindowsGateways() map[int]platformGatewayInfo {
	var table *mibIPForwardTable2
	r, _, _ := procGetIpForwardTable2.Call(uintptr(winAF_INET), uintptr(unsafe.Pointer(&table)))
	if r != 0 || table == nil {
		return nil
	}
	defer procFreeMibTable.Call(uintptr(unsafe.Pointer(table)))
	rows := unsafe.Slice(&table.Table[0], table.NumEntries)
	out := make(map[int]platformGatewayInfo)
	bestMetric := make(map[int]uint32)
	for i := range rows {
		row := &rows[i]
		if row.DestinationPrefixLen != 0 {
			continue
		}
		gw, ok := row.NextHop.ipv4()
		if !ok || gw.IsUnspecified() {
			continue
		}
		idx := int(row.InterfaceIndex)
		if idx <= 0 {
			continue
		}
		if prev, exists := bestMetric[idx]; !exists || row.Metric < prev {
			bestMetric[idx] = row.Metric
			out[idx] = platformGatewayInfo{GatewayIP: gw}
		}
	}
	return out
}

func readWindowsNeighbors() map[winNeighKey]string {
	var table *mibIPNetTable2
	r, _, _ := procGetIpNetTable2.Call(uintptr(winAF_INET), uintptr(unsafe.Pointer(&table)))
	if r != 0 || table == nil {
		return nil
	}
	defer procFreeMibTable.Call(uintptr(unsafe.Pointer(table)))
	rows := unsafe.Slice(&table.Table[0], table.NumEntries)
	out := make(map[winNeighKey]string)
	for i := range rows {
		row := &rows[i]
		// Reject NlnsUnreachable(0) and NlnsIncomplete(1).
		if row.State < winNlnsProbe || row.State > winNlnsPermanent || row.PhysicalAddressLength != 6 {
			continue
		}
		ip, ok := row.Address.ipv4()
		if !ok {
			continue
		}
		mac, ok := normalizeMAC(net.HardwareAddr(row.PhysicalAddress[:6]).String())
		if !ok {
			continue
		}
		out[winNeighKey{ifaceIndex: int(row.InterfaceIndex), ip: ip}] = mac
	}
	return out
}

// Zero-dependency ole32.dll COM vtable wrappers for INetworkListManager,
// IEnumNetworkConnections, INetworkConnection, and INetwork.

type comObj struct {
	vtbl *uintptr
}

func comMethod(obj *comObj, slot uintptr) uintptr {
	return *(*uintptr)(unsafe.Add(unsafe.Pointer(obj.vtbl), slot*unsafe.Sizeof(uintptr(0))))
}

func comRelease(obj *comObj) {
	if obj != nil {
		_, _, _ = syscall.SyscallN(comMethod(obj, 2), uintptr(unsafe.Pointer(obj)))
	}
}

func readWindowsAdapterCategories() map[int]string {
	// Run COM on a dedicated OS-locked goroutine so CoInitializeEx/CoUninitialize
	// never disturb caller goroutine thread apartments.
	resCh := make(chan map[int]string, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		resCh <- queryNLMCategoriesOnLockedThread()
	}()
	return <-resCh
}

func queryNLMCategoriesOnLockedThread() map[int]string {
	hr, _, _ := procCoInitializeEx.Call(0, winCOINIT_MULTITHREAD)
	// S_OK (0) or S_FALSE (1) both require CoUninitialize.
	// RPC_E_CHANGED_MODE (0x80010106) means already initialized in another apartment.
	if int32(hr) >= 0 {
		defer procCoUninitialize.Call()
	} else if uint32(hr) != 0x80010106 {
		return nil
	}

	var nlm *comObj
	hr, _, _ = procCoCreateInstance.Call(
		uintptr(unsafe.Pointer(&clsidNetworkListManager)),
		0,
		winCLSCTX_ALL,
		uintptr(unsafe.Pointer(&iidINetworkListManager)),
		uintptr(unsafe.Pointer(&nlm)),
	)
	if int32(hr) < 0 || nlm == nil {
		return nil
	}
	defer comRelease(nlm)

	// INetworkListManager::GetNetworkConnections = vtable slot 9
	var enumConns *comObj
	hr, _, _ = syscall.SyscallN(
		comMethod(nlm, 9),
		uintptr(unsafe.Pointer(nlm)),
		uintptr(unsafe.Pointer(&enumConns)),
	)
	if int32(hr) < 0 || enumConns == nil {
		return nil
	}
	defer comRelease(enumConns)

	categories := make(map[int]string)
	for {
		// IEnumNetworkConnections::Next = vtable slot 8
		var conn *comObj
		var fetched uint32
		hr, _, _ = syscall.SyscallN(
			comMethod(enumConns, 8),
			uintptr(unsafe.Pointer(enumConns)),
			1,
			uintptr(unsafe.Pointer(&conn)),
			uintptr(unsafe.Pointer(&fetched)),
		)
		if int32(hr) < 0 || fetched == 0 || conn == nil {
			break
		}
		func(c *comObj) {
			defer comRelease(c)
			// INetworkConnection::GetAdapterId = vtable slot 12
			var adapterGUID windows.GUID
			hrAdapter, _, _ := syscall.SyscallN(
				comMethod(c, 12),
				uintptr(unsafe.Pointer(c)),
				uintptr(unsafe.Pointer(&adapterGUID)),
			)
			if int32(hrAdapter) < 0 {
				return
			}
			var luid uint64
			if r, _, _ := procConvertInterfaceGuidLuid.Call(uintptr(unsafe.Pointer(&adapterGUID)), uintptr(unsafe.Pointer(&luid))); r != 0 {
				return
			}
			var ifaceIdx uint32
			if r, _, _ := procConvertInterfaceLuidIdx.Call(uintptr(unsafe.Pointer(&luid)), uintptr(unsafe.Pointer(&ifaceIdx))); r != 0 || ifaceIdx == 0 {
				return
			}
			// INetworkConnection::GetNetwork = vtable slot 7
			var network *comObj
			hrNet, _, _ := syscall.SyscallN(
				comMethod(c, 7),
				uintptr(unsafe.Pointer(c)),
				uintptr(unsafe.Pointer(&network)),
			)
			if int32(hrNet) < 0 || network == nil {
				return
			}
			defer comRelease(network)
			// INetwork::GetCategory = vtable slot 18
			var cat uint32
			hrCat, _, _ := syscall.SyscallN(
				comMethod(network, 18),
				uintptr(unsafe.Pointer(network)),
				uintptr(unsafe.Pointer(&cat)),
			)
			if int32(hrCat) < 0 {
				return
			}
			idx := int(ifaceIdx)
			switch cat {
			case winNlmCategoryPublic:
				// Any public connection on this adapter unconditionally forces "public".
				categories[idx] = "public"
			case winNlmCategoryPrivate:
				if categories[idx] != "public" {
					categories[idx] = "private"
				}
			case winNlmCategoryDomain:
				if categories[idx] != "public" {
					categories[idx] = "domain"
				}
			}
		}(conn)
	}
	return categories
}
