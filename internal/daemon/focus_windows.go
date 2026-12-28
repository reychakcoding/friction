// SPDX-FileCopyrightText: 2026 The Struggle Tracker Authors
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published
// by the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

//go:build windows

package daemon

import (
	"fmt"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	user32                       = windows.NewLazySystemDLL("user32.dll")
	kernel32                     = windows.NewLazySystemDLL("kernel32.dll")
	procGetForegroundWindow      = user32.NewProc("GetForegroundWindow")
	procGetWindowTextW           = user32.NewProc("GetWindowTextW")
	procGetWindowThreadProcessId = user32.NewProc("GetWindowThreadProcessId")
	procGetLastInputInfo         = user32.NewProc("GetLastInputInfo")
	procGetTickCount             = kernel32.NewProc("GetTickCount")
)

type lastInputInfo struct {
	cbSize uint32
	dwTime uint32
}

type windowsFocusMonitor struct{}

// NewFocusMonitor returns a zero-CGO Windows active window and idle monitor
// backed by user32.dll and kernel32.dll via golang.org/x/sys/windows.
func NewFocusMonitor() FocusMonitor {
	return &windowsFocusMonitor{}
}

func (m *windowsFocusMonitor) Sample() (FocusSample, error) {
	now := time.Now().UTC()
	idle := windowsIdleSeconds()

	hwnd, _, _ := procGetForegroundWindow.Call()
	if hwnd == 0 {
		return FocusSample{
			Timestamp:   now,
			FocusTarget: "unknown",
			IdleSeconds: idle,
		}, nil
	}

	var pid uint32
	_, _, _ = procGetWindowThreadProcessId.Call(hwnd, uintptr(unsafe.Pointer(&pid)))

	titleBuf := make([]uint16, 256)
	titleLen, _, _ := procGetWindowTextW.Call(hwnd, uintptr(unsafe.Pointer(&titleBuf[0])), uintptr(len(titleBuf)))
	title := ""
	if titleLen > 0 {
		title = windows.UTF16ToString(titleBuf[:titleLen])
	}

	procPath := ""
	if pid != 0 {
		if h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid); err == nil {
			defer func() { _ = windows.CloseHandle(h) }()
			pathBuf := make([]uint16, windows.MAX_PATH)
			size := uint32(len(pathBuf))
			if err := windows.QueryFullProcessImageName(h, 0, &pathBuf[0], &size); err == nil && size > 0 {
				procPath = windows.UTF16ToString(pathBuf[:size])
			}
		}
	}

	target := ClassifyFocusTarget(procPath, title)
	if idle >= 60 {
		target = "afk_idle"
	}
	return FocusSample{
		Timestamp:   now,
		FocusTarget: target,
		IdleSeconds: idle,
	}, nil
}

func windowsIdleSeconds() float64 {
	var lii lastInputInfo
	lii.cbSize = uint32(unsafe.Sizeof(lii))
	ok, _, err := procGetLastInputInfo.Call(uintptr(unsafe.Pointer(&lii)))
	if ok == 0 {
		_ = fmt.Errorf("GetLastInputInfo: %w", err)
		return 0
	}
	ticks, _, _ := procGetTickCount.Call()
	// Unsigned 32-bit subtraction handles the ~49.7-day GetTickCount wraparound.
	elapsedMS := uint32(ticks) - lii.dwTime
	return float64(elapsedMS) / 1000.0
}
