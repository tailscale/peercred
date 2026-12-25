// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package peercred

import (
	"fmt"
	"net"
	"strconv"
	"unsafe"

	"golang.org/x/sys/unix"
)

func init() {
	osGet = getNetBSD
}

func getNetBSD(c net.Conn) (*Creds, error) {
	switch c := c.(type) {
	case *net.UnixConn:
		return getUnix(c)
	case *net.TCPConn:
	}
	return nil, ErrUnsupportedConnType
}

// These constants come from NetBSD <sys/un.h>.
const (
	solLocal     = 0
	localPeereid = 0x0003
)

// unpcbid matches NetBSD's struct unpcbid from <sys/un.h>.
type unpcbid struct {
	pid  int32
	euid uint32
	egid uint32
}

func getUnix(c *net.UnixConn) (*Creds, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return nil, fmt.Errorf("SyscallConn: %w", err)
	}

	var cred unpcbid
	var errno unix.Errno
	cerr := raw.Control(func(fd uintptr) {
		credLen := uint32(unsafe.Sizeof(cred))
		_, _, errno = unix.Syscall6(
			unix.SYS_GETSOCKOPT,
			fd,
			solLocal,
			localPeereid,
			uintptr(unsafe.Pointer(&cred)),
			uintptr(unsafe.Pointer(&credLen)),
			0,
		)
	})
	if cerr != nil {
		return nil, fmt.Errorf("raw.Control: %w", cerr)
	}
	if errno != 0 {
		return nil, fmt.Errorf("getsockopt LOCAL_PEEREID: %w", errno)
	}
	return &Creds{
		pid: int(cred.pid),
		uid: strconv.FormatUint(uint64(cred.euid), 10),
	}, nil
}
