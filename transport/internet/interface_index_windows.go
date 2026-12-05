package internet

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modiphlpapi                     = windows.NewLazySystemDLL("iphlpapi.dll")
	procConvertInterfaceIndexToLuid = modiphlpapi.NewProc("ConvertInterfaceIndexToLuid")
	procConvertInterfaceLuidToAlias = modiphlpapi.NewProc("ConvertInterfaceLuidToAlias")
)

// The alias is the friendly name net.InterfaceByName matches
func interfaceHasName(index int, name string) bool {
	var luid uint64
	if r, _, _ := procConvertInterfaceIndexToLuid.Call(uintptr(index), uintptr(unsafe.Pointer(&luid))); r != 0 {
		return false
	}
	var alias [windows.IF_MAX_STRING_SIZE + 1]uint16
	if r, _, _ := procConvertInterfaceLuidToAlias.Call(uintptr(unsafe.Pointer(&luid)), uintptr(unsafe.Pointer(&alias[0])), uintptr(len(alias))); r != 0 {
		return false
	}
	return windows.UTF16ToString(alias[:]) == name
}
