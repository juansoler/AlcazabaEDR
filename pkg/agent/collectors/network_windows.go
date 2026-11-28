//go:build windows

package collectors

import (
	"encoding/binary"
	"fmt"
	"net"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// listConnections returns the current TCP connections through the IP Helper
// API (GetExtendedTcpTable), which is what netstat itself uses. Going straight
// to the API avoids spawning processes and gives the owning PID of every row.
func (c *NetworkCollector) listConnections() ([]*NetworkData, error) {
	var out []*NetworkData
	for _, family := range []struct {
		af uint32
		v6 bool
	}{{windows.AF_INET, false}, {windows.AF_INET6, true}} {
		table, err := extendedTCPTable(family.af)
		if err != nil {
			return nil, err
		}
		out = append(out, parseTCPTable(table, family.v6)...)
	}
	return filterReportable(out), nil
}

func filterReportable(conns []*NetworkData) []*NetworkData {
	var out []*NetworkData
	for _, conn := range conns {
		if isReportable(conn) {
			out = append(out, conn)
		}
	}
	return out
}

var (
	modIphlpapi             = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedTcpTable = modIphlpapi.NewProc("GetExtendedTcpTable")
)

const (
	tcpTableOwnerPIDAll     = 5 // TCP_TABLE_OWNER_PID_ALL
	errorInsufficientBuffer = 122
	tcpRowSizeV4            = 24
	tcpRowSizeV6            = 56
)

var tcpStateNames = map[uint32]string{
	1:  "CLOSED",
	2:  "LISTEN",
	3:  "SYN_SENT",
	4:  "SYN_RCVD",
	5:  "ESTABLISHED",
	6:  "TIME_WAIT",
	7:  "FIN_WAIT_1",
	8:  "FIN_WAIT_2",
	9:  "CLOSE_WAIT",
	10: "LAST_ACK",
	11: "DELETE_TCB",
}

// extendedTCPTable returns the raw MIB_TCPTABLE_OWNER_PID /
// MIB_TCP6TABLE_OWNER_PID buffer: a DWORD with the number of rows followed by
// the packed rows.
func extendedTCPTable(af uint32) ([]byte, error) {
	var size uint32
	// A zero-length buffer makes the call fail with ERROR_INSUFFICIENT_BUFFER
	// and report the required size.
	r, _, _ := procGetExtendedTcpTable.Call(0, uintptr(unsafe.Pointer(&size)), 0,
		uintptr(af), tcpTableOwnerPIDAll, 0)
	if r != 0 && r != errorInsufficientBuffer {
		return nil, fmt.Errorf("GetExtendedTcpTable: %w", syscall.Errno(r))
	}
	if size < 4 {
		return nil, nil
	}

	// The table can grow between the size query and the real call; retry a
	// few times with the new size.
	for attempt := 0; attempt < 3; attempt++ {
		buf := make([]byte, size)
		r, _, _ = procGetExtendedTcpTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)),
			0, uintptr(af), tcpTableOwnerPIDAll, 0)
		if r == 0 {
			return buf, nil
		}
		if r != errorInsufficientBuffer {
			return nil, fmt.Errorf("GetExtendedTcpTable: %w", syscall.Errno(r))
		}
	}
	return nil, fmt.Errorf("GetExtendedTcpTable: the table kept growing")
}

func parseTCPTable(table []byte, v6 bool) []*NetworkData {
	if len(table) < 4 {
		return nil
	}
	rows := binary.LittleEndian.Uint32(table[:4])
	rowSize := tcpRowSizeV4
	if v6 {
		rowSize = tcpRowSizeV6
	}
	if uint64(len(table)) < 4+uint64(rows)*uint64(rowSize) {
		rows = uint32((len(table) - 4) / rowSize)
	}

	var out []*NetworkData
	for i := uint32(0); i < rows; i++ {
		row := table[4+i*uint32(rowSize):]
		conn := rowV4(row)
		if v6 {
			conn = rowV6(row)
		}
		out = append(out, &conn)
	}
	return out
}

// rowV4 decodes a MIB_TCPROW_OWNER_PID. Addresses are stored in network byte
// order and ports as 16-bit values in the low half of a DWORD, also in
// network byte order.
func rowV4(row []byte) NetworkData {
	state := binary.LittleEndian.Uint32(row[0:4])
	local := binary.LittleEndian.Uint32(row[4:8])
	localPort := binary.LittleEndian.Uint32(row[8:12])
	remote := binary.LittleEndian.Uint32(row[12:16])
	remotePort := binary.LittleEndian.Uint32(row[16:20])
	pid := binary.LittleEndian.Uint32(row[20:24])

	return NetworkData{
		Protocol:      "tcp",
		LocalAddress:  dwordToIPv4(local).String(),
		LocalPort:     ntohs(localPort),
		RemoteAddress: dwordToIPv4(remote).String(),
		RemotePort:    ntohs(remotePort),
		State:         tcpStateNames[state],
		PID:           int(pid),
	}
}

// rowV6 decodes a MIB_TCP6ROW_OWNER_PID.
func rowV6(row []byte) NetworkData {
	localPort := binary.LittleEndian.Uint32(row[20:24])
	remotePort := binary.LittleEndian.Uint32(row[44:48])
	state := binary.LittleEndian.Uint32(row[48:52])
	pid := binary.LittleEndian.Uint32(row[52:56])

	return NetworkData{
		Protocol:      "tcp",
		LocalAddress:  net.IP(row[0:16]).String(),
		LocalPort:     ntohs(localPort),
		RemoteAddress: net.IP(row[24:40]).String(),
		RemotePort:    ntohs(remotePort),
		State:         tcpStateNames[state],
		PID:           int(pid),
	}
}

func dwordToIPv4(v uint32) net.IP {
	return net.IPv4(byte(v), byte(v>>8), byte(v>>16), byte(v>>24))
}

// ntohs converts a port from network to host byte order.
func ntohs(v uint32) int {
	return int((v&0xff)<<8 | (v>>8)&0xff)
}
