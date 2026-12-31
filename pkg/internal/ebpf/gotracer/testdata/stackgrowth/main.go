// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build ignore

// Command stackgrowth is a helper binary for the gotracer entry probe privileged
// test. For each function named on stdin, it calls the function once from every one
// of 200 goroutines, each at another stack depth, so that some calls grow the stack.
package main

import (
	"bufio"
	"fmt"
	"os"
	"sync"
)

const goroutines = 200

//go:noinline
func use(frame []byte) {
	if len(frame) > 0 {
		frame[0] = 1
	}
}

//go:noinline
func smallFrame() { use(nil) }

//go:noinline
func mediumFrame() {
	var frame [1024]byte
	use(frame[:])
}

//go:noinline
func largeFrame() {
	var frame [8192]byte
	use(frame[:])
}

//go:nosplit
//go:noinline
func noStackCheck() {}

func callAtDepth(depth int, function func()) {
	if depth > 0 {
		callAtDepth(depth-1, function)
		return
	}
	function()
}

func main() {
	functions := map[string]func(){
		"main.smallFrame":   smallFrame,
		"main.mediumFrame":  mediumFrame,
		"main.largeFrame":   largeFrame,
		"main.noStackCheck": noStackCheck,
	}

	fmt.Println("READY")
	scanner := bufio.NewScanner(os.Stdin)
	for scanner.Scan() {
		var called sync.WaitGroup
		for depth := range goroutines {
			called.Add(1)
			go func() {
				callAtDepth(depth, functions[scanner.Text()])
				called.Done()
				// a goroutine that exits would give its address to a later one
				select {}
			}()
		}
		called.Wait()
		fmt.Printf("CALLS=%d\n", goroutines)
	}
}
