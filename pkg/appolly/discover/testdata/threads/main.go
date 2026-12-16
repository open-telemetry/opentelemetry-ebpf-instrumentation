// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build ignore

package main

import (
	"io"
	"log"
	"os"
	"runtime"
	"syscall"
)

func init() {
	runtime.LockOSThread()
}

func main() {
	if len(os.Args) < 2 {
		log.Fatalf("usage: %s <idle|leader-exit|thread-exec|after-exec>", os.Args[0])
	}

	switch os.Args[1] {
	case "idle":
		announce("R")
		waitForInput()
	case "after-exec":
		announce("S")
		waitForInput()
	case "leader-exit":
		go parkThread()
		announce("R")
		waitForInput()
		syscall.RawSyscall(syscall.SYS_EXIT, 0, 0, 0)
	case "thread-exec":
		go func() {
			runtime.LockOSThread()
			waitForInput()
			log.Fatal(syscall.Exec(os.Args[0], []string{os.Args[0], "after-exec"}, os.Environ()))
		}()
		announce("R")
		select {}
	}
}

func announce(s string) {
	if _, err := io.WriteString(os.Stdout, s); err != nil {
		log.Fatal(err)
	}
}

func waitForInput() {
	var b [1]byte
	if _, err := io.ReadFull(os.Stdin, b[:]); err != nil {
		log.Fatal(err)
	}
}

func parkThread() {
	runtime.LockOSThread()
	select {}
}
