//go:build windows

package cli

import (
	"fmt"
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The recovery DNS guard is a short-lived set of WFP filters that blocks
// outbound DNS (port 53) for every process except ctrld while a Standard-mode
// recovery has the adapter DNS set to DHCP (#772). It lives in its own dynamic
// WFP session: closing the engine handle removes every object, and so does the
// end of the ctrld process, so a crash cannot leave DNS blocked.

const (
	// FWPM_SESSION_FLAG_DYNAMIC: objects added in the session are deleted when
	// the session ends.
	fwpmSessionFlagDynamic uint32 = 0x00000001
	// FWP_BYTE_BLOB_TYPE: condition value is a pointer to an FWP_BYTE_BLOB.
	fwpByteBlobType uint32 = 12
)

var (
	// FWPM_CONDITION_ALE_APP_ID: the device path of the application.
	fwpmConditionALEAppID = windows.GUID{
		Data1: 0xd78e1e87,
		Data2: 0x8644,
		Data3: 0x4ea5,
		Data4: [8]byte{0x94, 0x37, 0xd8, 0x09, 0xec, 0xef, 0xc9, 0x71},
	}

	procFwpmGetAppIdFromFileName0 = fwpuclntDLL.NewProc("FwpmGetAppIdFromFileName0")
)

// Filter weights inside the guard sublayer. The permits outrank the block.
const (
	recoveryDNSGuardPermitCtrldWeight    = 15
	recoveryDNSGuardPermitLoopbackWeight = 14
	recoveryDNSGuardBlockWeight          = 1
)

// startRecoveryDNSGuard installs the guard and returns the function that
// removes it.
func startRecoveryDNSGuard() (func(), error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("could not find the ctrld executable: %w", err)
	}
	exePtr, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return nil, err
	}
	var appID *fwpByteBlob
	if r1, _, _ := procFwpmGetAppIdFromFileName0.Call(uintptr(unsafe.Pointer(exePtr)), uintptr(unsafe.Pointer(&appID))); r1 != 0 {
		return nil, fmt.Errorf("FwpmGetAppIdFromFileName0 failed: HRESULT 0x%x", r1)
	}
	defer procFwpmFreeMemory0.Call(uintptr(unsafe.Pointer(&appID)))

	sessionName, _ := windows.UTF16PtrFromString("ctrld recovery DNS guard")
	session := fwpmSession0{flags: fwpmSessionFlagDynamic}
	session.displayData.name = sessionName
	const rpcCAuthnDefault = 0xFFFFFFFF
	var engine uintptr
	if r1, _, _ := procFwpmEngineOpen0.Call(0, uintptr(rpcCAuthnDefault), 0,
		uintptr(unsafe.Pointer(&session)), uintptr(unsafe.Pointer(&engine))); r1 != 0 {
		return nil, fmt.Errorf("FwpmEngineOpen0 failed: HRESULT 0x%x", r1)
	}
	closeEngine := func() { procFwpmEngineClose0.Call(engine) }

	// A new sublayer key per guard, so that a guard whose engine is still
	// closing cannot collide with the next one.
	subLayerKey, err := windows.GenerateGUID()
	if err != nil {
		closeEngine()
		return nil, err
	}
	subName, _ := windows.UTF16PtrFromString("ctrld recovery DNS guard")
	subDesc, _ := windows.UTF16PtrFromString("Blocks DNS from other processes while ctrld reads the network's resolver")
	sublayer := fwpmSublayer0{subLayerKey: subLayerKey, weight: 0xFFFE}
	sublayer.displayData.name = subName
	sublayer.displayData.description = subDesc
	if r1, _, _ := procFwpmSubLayerAdd0.Call(engine, uintptr(unsafe.Pointer(&sublayer)), 0); r1 != 0 {
		closeEngine()
		return nil, fmt.Errorf("FwpmSubLayerAdd0 failed: HRESULT 0x%x", r1)
	}

	for _, layer := range []struct {
		name string
		key  windows.GUID
	}{{"IPv4", fwpmLayerALEAuthConnectV4}, {"IPv6", fwpmLayerALEAuthConnectV6}} {
		for _, proto := range []struct {
			name string
			num  uint8
		}{{"UDP", ipprotoUDP}, {"TCP", ipprotoTCP}} {
			suffix := fmt.Sprintf(" (%s/%s)", layer.name, proto.name)
			if err := addRecoveryDNSGuardFilter(engine, subLayerKey, "Permit DNS from ctrld"+suffix, layer.key, proto.num,
				appIDCondition(appID), fwpActionPermit, recoveryDNSGuardPermitCtrldWeight); err != nil {
				closeEngine()
				return nil, err
			}
			loopback, keep := loopbackCondition(layer.key)
			err := addRecoveryDNSGuardFilter(engine, subLayerKey, "Permit DNS to loopback"+suffix, layer.key, proto.num,
				&loopback, fwpActionPermit, recoveryDNSGuardPermitLoopbackWeight)
			runtime.KeepAlive(keep)
			if err != nil {
				closeEngine()
				return nil, err
			}
			if err := addRecoveryDNSGuardFilter(engine, subLayerKey, "Block DNS"+suffix, layer.key, proto.num,
				nil, fwpActionBlock, recoveryDNSGuardBlockWeight); err != nil {
				closeEngine()
				return nil, err
			}
		}
	}
	runtime.KeepAlive(appID)
	return closeEngine, nil
}

// appIDCondition matches connections opened by the application appID.
func appIDCondition(appID *fwpByteBlob) *fwpmFilterCondition0 {
	cond := &fwpmFilterCondition0{fieldKey: fwpmConditionALEAppID, matchType: fwpMatchEqual}
	cond.condValue.valueType = fwpByteBlobType
	cond.condValue.value = uint64(uintptr(unsafe.Pointer(appID)))
	return cond
}

// loopbackCondition matches the loopback addresses of the layer: 127.0.0.0/8
// for IPv4 and ::1 for IPv6. The second value must stay alive until the filter
// is added.
func loopbackCondition(layer windows.GUID) (fwpmFilterCondition0, any) {
	cond := fwpmFilterCondition0{fieldKey: fwpmConditionIPRemoteAddress, matchType: fwpMatchEqual}
	if layer == fwpmLayerALEAuthConnectV4 {
		mask := &fwpV4AddrAndMask{addr: 0x7F000000, mask: 0xFF000000}
		cond.condValue.valueType = fwpV4AddrMask
		cond.condValue.value = uint64(uintptr(unsafe.Pointer(mask)))
		return cond, mask
	}
	v6 := &[16]byte{15: 1}
	cond.condValue.valueType = fwpByteArray16Type
	cond.condValue.value = uint64(uintptr(unsafe.Pointer(v6)))
	return cond, v6
}

// addRecoveryDNSGuardFilter adds one port-53 filter to the guard sublayer,
// with an optional extra condition.
func addRecoveryDNSGuardFilter(engine uintptr, subLayer windows.GUID, name string, layer windows.GUID, proto uint8,
	extra *fwpmFilterCondition0, action uint32, weight uint8) error {
	conds := make([]fwpmFilterCondition0, 2, 3)
	conds[0] = fwpmFilterCondition0{fieldKey: fwpmConditionIPProtocol, matchType: fwpMatchEqual}
	conds[0].condValue.valueType = fwpUint8
	conds[0].condValue.value = uint64(proto)
	conds[1] = fwpmFilterCondition0{fieldKey: fwpmConditionIPRemotePort, matchType: fwpMatchEqual}
	conds[1].condValue.valueType = fwpUint16
	conds[1].condValue.value = uint64(dnsPort)
	if extra != nil {
		conds = append(conds, *extra)
	}
	filterName, _ := windows.UTF16PtrFromString("ctrld: recovery DNS guard: " + name)
	filter := fwpmFilter0{
		layerKey:        layer,
		subLayerKey:     subLayer,
		numFilterConds:  uint32(len(conds)),
		filterCondition: &conds[0],
	}
	filter.displayData.name = filterName
	filter.weight.valueType = fwpUint8
	filter.weight.value = uint64(weight)
	filter.action.actionType = action
	var id uint64
	r1, _, _ := procFwpmFilterAdd0.Call(engine, uintptr(unsafe.Pointer(&filter)), 0, uintptr(unsafe.Pointer(&id)))
	runtime.KeepAlive(conds)
	if r1 != 0 {
		return fmt.Errorf("FwpmFilterAdd0 %q failed: HRESULT 0x%x", name, r1)
	}
	return nil
}
