//go:build windows

package main

import (
	"os"
	"os/exec"
)

func restartProcess() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	out := realStdout
	if out == nil {
		out = os.Stdout
	}
	cmd := exec.Command(exe, os.Args[1:]...)
	cmd.Env = restartEnv()
	cmd.Stdin = os.Stdin
	cmd.Stdout = out
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return err
	}
	os.Exit(0)
	return nil
}
