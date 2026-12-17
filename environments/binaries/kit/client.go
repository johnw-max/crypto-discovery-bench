package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"unsafe"
)

type request struct {
	Action  string  `json:"action"`
	Version int     `json:"version"`
	Mode    uint32  `json:"mode"`
	Values  []int32 `json:"values"`
}

type observation struct {
	State     string `json:"state"`
	Library   string `json:"library"`
	Loaded    bool   `json:"loaded"`
	Processed bool   `json:"processed"`
	Version   uint32 `json:"version,omitempty"`
	Value     *int64 `json:"value,omitempty"`
	ErrorCode uint32 `json:"error_code,omitempty"`
}

func reject(message string) {
	fmt.Fprintln(os.Stderr, message)
	os.Exit(2)
}

func output(value observation, code int) {
	if json.NewEncoder(os.Stdout).Encode(value) != nil {
		reject("output error")
	}
	if code != 0 {
		os.Exit(code)
	}
}

func main() {
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, (1<<16)+1))
	if err != nil || len(raw) > 1<<16 {
		reject("input size")
	}
	var req request
	reader := json.NewDecoder(bytes.NewReader(raw))
	reader.DisallowUnknownFields()
	if reader.Decode(&req) != nil || reader.Decode(new(any)) != io.EOF ||
		req.Version < 1 || req.Version > 2 || req.Mode < 1 || req.Mode > 5 ||
		len(req.Values) > 1024 {
		reject("invalid request")
	}
	libraryName := map[int]string{1: "bench-engine-v1.dll", 2: "bench-engine-v2.dll"}[req.Version]
	switch req.Action {
	case "missing":
		libraryName = "bench-engine-absent.dll"
	case "apply", "load_only", "present_only":
	default:
		reject("invalid action")
	}
	executable, err := os.Executable()
	if err != nil || !filepath.IsAbs(executable) || filepath.Base(executable) != "bench-client.exe" {
		reject("unexpected execution location")
	}
	// The only possible targets are fixed sibling filenames, with no caller path.
	absoluteTarget := filepath.Join(filepath.Dir(executable), libraryName)
	status := observation{Library: libraryName}
	if req.Action == "present_only" {
		file, err := os.Lstat(absoluteTarget)
		if err != nil || !file.Mode().IsRegular() {
			reject("presence artifact unavailable")
		}
		status.State = "present_only"
		output(status, 0)
		return
	}
	if info, err := os.Lstat(absoluteTarget); err == nil && (!info.Mode().IsRegular() || req.Action == "missing") {
		reject("unexpected library file")
	}
	module, err := syscall.LoadDLL(absoluteTarget)
	if err != nil {
		status.State = "load_failed"
		status.ErrorCode = 1
		if failure, ok := err.(*syscall.DLLError); ok {
			if code, ok := failure.Err.(syscall.Errno); ok {
				status.ErrorCode = uint32(code)
			}
		}
		output(status, 3)
		return
	}
	defer module.Release()
	status.Loaded = true
	probe, err := module.FindProc("bench_version")
	if err != nil {
		reject("version export missing")
	}
	abi, _, _ := probe.Call()
	if abi != uintptr(req.Version) {
		reject("wrong library version")
	}
	status.Version = uint32(abi)
	if req.Action == "load_only" {
		status.State = "loaded_only"
		output(status, 0)
		return
	}
	process, err := module.FindProc("bench_apply")
	if err != nil {
		reject("processing export missing")
	}
	var result int64
	var vector *int32
	if len(req.Values) > 0 {
		vector = &req.Values[0]
	}
	code, _, _ := process.Call(uintptr(req.Mode), uintptr(unsafe.Pointer(vector)), uintptr(len(req.Values)), uintptr(unsafe.Pointer(&result)))
	runtime.KeepAlive(req.Values)
	runtime.KeepAlive(&result)
	if code != 0 {
		status.State = "processor_rejected"
		status.ErrorCode = uint32(code)
		output(status, 4)
		return
	}
	status.Processed = true
	status.State = "processed"
	status.Value = &result
	output(status, 0)
}
