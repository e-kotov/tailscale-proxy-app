package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"

	"tailscale-proxy/internal/proxy"
)

func TestDaemonCommandHelper(t *testing.T) {
	switch os.Getenv("PROXY_TEST_COMMAND") {
	case "status":
		statusDaemon()
	case "start":
		startDaemon()
	default:
		return
	}
}

func TestDaemonHealthCommands(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", home)
	pidPath, err := proxy.GetPidFilePath(appName)
	if err != nil {
		t.Fatal(err)
	}
	statePath, err := proxy.GetStateFilePath(appName)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pidPath, []byte(fmt.Sprint(os.Getpid())), 0600); err != nil {
		t.Fatal(err)
	}
	run := func(command, want string, success bool) {
		t.Helper()
		cmd := exec.Command(os.Args[0], "-test.run=^TestDaemonCommandHelper$")
		cmd.Env = append(os.Environ(), "PROXY_TEST_COMMAND="+command)
		output, err := cmd.CombinedOutput()
		if (err == nil) != success || !strings.Contains(string(output), want) {
			t.Fatalf("%s: output %q, error %v; want %q, success %v", command, output, err, want, success)
		}
	}
	run("status", "Unhealthy", false)
	run("start", "unhealthy", false)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	writeState := func(pid int) {
		t.Helper()
		b, err := json.Marshal(proxy.ProxyState{PID: pid, Port: port})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(statePath, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	writeState(os.Getpid() + 1)
	run("status", "Unhealthy", false)
	writeState(os.Getpid())
	run("status", "Running", true)
	run("start", "already running", true)
	if err := os.Remove(pidPath); err != nil {
		t.Fatal(err)
	}
	run("status", "Running", true) // Foreground proxy, which has no PID file.
	if err := os.WriteFile(pidPath, []byte(fmt.Sprint(os.Getpid())), 0600); err != nil {
		t.Fatal(err)
	}
	listener.Close()
	run("status", "Unhealthy", false)
	run("start", "unhealthy", false)
	if err := os.WriteFile(pidPath, []byte("0"), 0600); err != nil {
		t.Fatal(err)
	}
	run("status", "Not Running", false)
}
