// Derived from route/rule/rule_item_process_path.go at b5576563db0e9cd475f2140d40c269e99dab0085.
// Copyright (C) 2022 by nekohasekai <contact-sagernet@sekai.icu>
// SPDX-License-Identifier: GPL-3.0-or-later
// Modified 2026-12-16 for current-user Windows executable matching over a
// private inherited pipe. No network listener, adapter access or shell.
package main

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

type ProcessPathItem struct {
	processMap map[string]bool
}

func NewProcessPathItem(paths []string) *ProcessPathItem {
	rule := &ProcessPathItem{processMap: make(map[string]bool)}
	for _, path := range paths {
		rule.processMap[strings.ToLower(filepath.Clean(path))] = true
	}
	return rule
}

func (r *ProcessPathItem) Match(path string) bool {
	return path != "" && r.processMap[strings.ToLower(filepath.Clean(path))]
}

func serveFilter() error {
	token, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		return err
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil {
		return err
	}
	sid, err := user.User.Sid.String()
	if err != nil {
		return err
	}
	decoder := json.NewDecoder(os.Stdin)
	encoder := json.NewEncoder(os.Stdout)
	var paths []string
	if err = decoder.Decode(&paths); err != nil {
		return err
	}
	if len(paths) == 0 || len(paths) > 256 {
		return syscall.EINVAL
	}
	rule := NewProcessPathItem(paths)
	for {
		var pid uint32
		if err = decoder.Decode(&pid); err == io.EOF {
			return nil
		} else if err != nil {
			return err
		}
		path, lookup := getProcessPath(pid, sid)
		// Unknown ownership is a separate result. It must never be interpreted
		// as a negative match, which might allow a direct connection.
		if lookup != nil || path == "" {
			err = encoder.Encode(nil)
		} else {
			err = encoder.Encode(rule.Match(path))
		}
		if err != nil {
			return err
		}
	}
}
