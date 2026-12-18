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

type reversalCheck struct {
    Positive int32 `json:"positive"`
    Negative int32 `json:"negative"`
    Result   int64 `json:"result"`
}

type observation struct {
    Reversal *reversalCheck `json:"reversal_check,omitempty"`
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
	measure := func(values []int32) (int64, uintptr) {
		var result int64
		var vector *int32
		if len(values) > 0 {
			vector = &values[0]
		}
		code, _, _ := process.Call(uintptr(req.Mode), uintptr(unsafe.Pointer(vector)), uintptr(len(values)), uintptr(unsafe.Pointer(&result)))
		runtime.KeepAlive(values)
		runtime.KeepAlive(&result)
		return result, code
	}
	result, code := measure(req.Values)
	if code != 0 {
		status.State = "processor_rejected"
		status.ErrorCode = uint32(code)
		output(status, 4)
		return
	}
	status.Processed = true
	status.State = "processed"
    status.Value = &result
    // This diagnostic stays outside the business value and never writes a transaction.
    if req.Mode == 1 {
        seen := make(map[int32]bool)
        for _, v := range req.Values {
            if v > 0 && seen[v] {
                net, rc := measure([]int32{v, -v})
                if rc != 0 { reject("quantity control failed") }
                status.Reversal = &reversalCheck{Positive:v, Negative:-v, Result:net}
                break
            }
            seen[v] = true
        }
    }
	output(status, 0)
}
