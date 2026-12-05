package internet

import "net"

func interfaceHasName(index int, name string) bool {
	iface, err := net.InterfaceByIndex(index)
	return err == nil && iface.Name == name
}
