package main

import (
	"net"
	"os"
	"strings"
	"time"
)

const (
	restartEnvVar   = "KITEZH_RESTARTED"
	restartWait     = 1500 * time.Millisecond
	listenRetryFor  = 10 * time.Second
	listenRetryStep = 250 * time.Millisecond
)

func restarted() bool { return os.Getenv(restartEnvVar) == "1" }

func restartEnv() []string {
	env := make([]string, 0, len(os.Environ())+1)
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, restartEnvVar+"=") {
			env = append(env, kv)
		}
	}
	return append(env, restartEnvVar+"=1")
}

func listenRetry(open func() (net.Listener, error)) (net.Listener, error) {
	deadline := time.Now().Add(listenRetryFor)
	for {
		ln, err := open()
		if err == nil || !restarted() || time.Now().After(deadline) {
			return ln, err
		}
		time.Sleep(listenRetryStep)
	}
}
