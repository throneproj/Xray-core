//go:build windows || darwin

package internet

import (
	"net"
	"sync"
)

var interfaceIndexes sync.Map

func interfaceIndexByName(name string) (int, error) {
	if index, loaded := interfaceIndexes.Load(name); loaded && interfaceHasName(index.(int), name) {
		return index.(int), nil
	}
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return 0, err
	}
	interfaceIndexes.Store(name, iface.Index)
	return iface.Index, nil
}
