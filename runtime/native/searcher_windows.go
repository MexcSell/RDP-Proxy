// Adapted from common/process/searcher_windows.go, revision b5576563db0e9cd475f2140d40c269e99dab0085.
// Copyright (C) 2022 by nekohasekai <contact-sagernet@sekai.icu>
// SPDX-License-Identifier: GPL-3.0-or-later
// Modified 2026-12-16: enumerate only current-user processes for the Windows
// picker, using the standard library. This build has no TUN or device manager.
package main

import (
	"encoding/json"
	"os"
	"sort"
	"strings"
	"syscall"
	"unsafe"
)

var queryImageName = syscall.NewLazyDLL("kernel32.dll").NewProc("QueryFullProcessImageNameW")

func getProcessPath(pid uint32, owner string) (string, error) {
	const queryLimitedInformation = 0x1000
	handle, err := syscall.OpenProcess(queryLimitedInformation, false, pid)
	if err != nil {
		return "", err
	}
	defer syscall.CloseHandle(handle)
	var token syscall.Token
	if err := syscall.OpenProcessToken(handle, syscall.TOKEN_QUERY, &token); err != nil {
		return "", err
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil {
		return "", err
	}
	sid, err := user.User.Sid.String()
	if err != nil || sid != owner {
		return "", syscall.ERROR_ACCESS_DENIED
	}
	size := uint32(syscall.MAX_LONG_PATH)
	buf := make([]uint16, size)
	ok, _, failure := queryImageName.Call(uintptr(handle), 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)))
	if ok == 0 {
		return "", failure
	}
	return syscall.UTF16ToString(buf[:size]), nil
}

func runningPrograms() ([]string, error) {
	token, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		return nil, err
	}
	defer token.Close()
	owner, err := token.GetTokenUser()
	if err != nil {
		return nil, err
	}
	sid, err := owner.User.Sid.String()
	if err != nil {
		return nil, err
	}
	snapshot, err := syscall.CreateToolhelp32Snapshot(syscall.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer syscall.CloseHandle(snapshot)
	var entry syscall.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	seen := make(map[string]bool)
	paths := make([]string, 0)
	for err = syscall.Process32First(snapshot, &entry); err == nil; err = syscall.Process32Next(snapshot, &entry) {
		path, pathErr := getProcessPath(entry.ProcessID, sid)
		if pathErr != nil {
			continue
		}
		key := strings.ToLower(path)
		if strings.HasSuffix(key, ".exe") && !seen[key] {
			paths = append(paths, path)
			seen[key] = true
		}
	}
	if err != syscall.ERROR_NO_MORE_FILES {
		return nil, err
	}
	sort.Strings(paths)
	return paths, nil
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "--filter" {
		if serveFilter() != nil {
			os.Exit(1)
		}
		return
	}
	paths, err := runningPrograms()
	if err != nil || json.NewEncoder(os.Stdout).Encode(paths) != nil {
		os.Exit(1)
	}
}
