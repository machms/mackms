package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/machms/mackms/internal/locale"
	"github.com/machms/mackms/internal/session"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

func sshCommand(args []string, send client) error {
	invalid := errors.New(locale.Text("请使用 mkms ssh 别名 [命令…]", "Use mkms ssh ALIAS [COMMAND...]"))
	if len(args) == 0 || !validAlias(args[0]) {
		return invalid
	}
	data, err := send(request{Action: "ssh", Name: args[0]})
	if err != nil {
		return err
	}
	v := data.Env
	port, err := strconv.Atoi(v["port"])
	if err != nil || port < 1024 || port > 65535 || v["host"] != "127.0.0.1" || v["username"] == "" || v["password"] == "" || len(data.SSHPublicKey) != ed25519.PublicKeySize {
		return invalid
	}
	host, err := ssh.NewPublicKey(ed25519.PublicKey(data.SSHPublicKey))
	if err != nil {
		return invalid
	}
	dir, err := os.MkdirTemp("/private/tmp", "mkms-ssh-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	alias := fmt.Sprintf("mackms-%x", sha256.Sum256([]byte(args[0])))
	known := filepath.Join(dir, "known_hosts")
	if err = os.WriteFile(known, append([]byte(alias+" "), ssh.MarshalAuthorizedKey(host)...), 0600); err != nil {
		return err
	}
	sock := filepath.Join(dir, "agent")
	l, err := net.Listen("unix", sock)
	if err != nil {
		return err
	}
	defer l.Close()
	ring := agent.NewKeyring()
	if err = ring.Add(agent.AddedKey{PrivateKey: session.SSHKey(v["password"]), LifetimeSecs: 60}); err != nil {
		return err
	}
	go func() {
		for {
			c, e := l.Accept()
			if e != nil {
				return
			}
			go func() { defer c.Close(); _ = agent.ServeAgent(ring, c) }()
		}
	}()
	// The parent owns the PID-bound grant and waits for OpenSSH. No password
	// or private key is stored on disk, passed in argv or exported in env.
	opts := []string{"-F", "/dev/null", "-o", "IdentityAgent=" + sock, "-o", "IdentityFile=none", "-o", "ForwardAgent=no", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "HostKeyAlias=" + alias, "-o", "UserKnownHostsFile=" + known, "-o", "GlobalKnownHostsFile=/dev/null", "-p", v["port"], "-l", v["username"], "--", "127.0.0.1"}
	cmd := exec.Command("/usr/bin/ssh", append(opts, args[1:]...)...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "SSH_AUTH_SOCK=") {
			cmd.Env = append(cmd.Env, kv)
		}
	}
	return cmd.Run()
}
