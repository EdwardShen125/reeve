package control

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// tempHome is a fresh reeve data root with no run directory. On unix it lives
// under /tmp rather than t.TempDir(): a socket path is capped at 104 bytes
// on macOS, and the user's TMPDIR is longer than that on its own. Windows has
// no /tmp and no path limit for a pipe.
func tempHome(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		return t.TempDir()
	}
	home, err := os.MkdirTemp("/tmp", "reeve-ctl-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(home) })
	return home
}

// serveEcho accepts connections until the listener closes, echoes every
// line, and reports each server side so a test can ask who the peer is.
func serveEcho(t *testing.T, ln net.Listener) <-chan net.Conn {
	t.Helper()
	got := make(chan net.Conn, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			got <- c
			go func(c net.Conn) {
				// Closed when the client goes: on Windows an accepted
				// handle left open keeps the pipe instance alive, and the
				// name stays taken for the next listener.
				defer c.Close()
				sc := bufio.NewScanner(c)
				for sc.Scan() {
					if _, err := io.WriteString(c, sc.Text()+"\n"); err != nil {
						return
					}
				}
			}(c)
		}
	}()
	return got
}

func roundTrip(t *testing.T, c net.Conn, line string) string {
	t.Helper()
	if _, err := io.WriteString(c, line+"\n"); err != nil {
		t.Fatalf("write: %v", err)
	}
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	got, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	return got[:len(got)-1]
}

// The CLI reaches its daemon over the control endpoint and nothing else can:
// the directory is 0700 and the socket 0600 (Go creates a socket with the
// umask's permission, so the mode is set after listening).
func TestListenCreatesAPrivateSocket(t *testing.T) {
	home := tempHome(t)
	ln, err := Listen(home)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	serveEcho(t, ln)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := DialContext(ctx, home)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if got := roundTrip(t, c, "hello"); got != "hello" {
		t.Fatalf("echo: %q", got)
	}

	if runtime.GOOS != "windows" {
		dir, err := os.Stat(filepath.Join(home, "run"))
		if err != nil {
			t.Fatal(err)
		}
		if m := dir.Mode().Perm(); m != 0o700 {
			t.Errorf("run dir mode %o, want 700", m)
		}
		sock, err := os.Stat(Path(home))
		if err != nil {
			t.Fatal(err)
		}
		if m := sock.Mode().Perm(); m != 0o600 {
			t.Errorf("socket mode %o, want 600", m)
		}
		if sock.Mode()&os.ModeSocket == 0 {
			t.Errorf("%s is not a socket", Path(home))
		}
	}
}

// Two daemons on one data root would answer the same control socket; the
// second must refuse, and must not disturb the first listener.
func TestSecondListenerIsRefused(t *testing.T) {
	home := tempHome(t)
	first, err := Listen(home)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	server := serveEcho(t, first)

	_, err = Listen(home)
	if !errors.Is(err, ErrRunning) {
		t.Fatalf("second listen: %v, want ErrRunning", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := DialContext(ctx, home)
	if err != nil {
		t.Fatalf("first listener no longer reachable: %v", err)
	}
	defer c.Close()
	if got := roundTrip(t, c, "still here"); got != "still here" {
		t.Fatalf("echo: %q", got)
	}
	select {
	case s := <-server:
		s.Close()
	case <-time.After(2 * time.Second):
		t.Fatal("the first listener never saw the connection")
	}
}

// A daemon killed without cleanup leaves its socket file behind; the next
// start must take the endpoint over, not fail on a dead file.
func TestAStaleSocketIsTakenOver(t *testing.T) {
	home := tempHome(t)
	stale := Path(home)
	if runtime.GOOS != "windows" {
		if err := os.MkdirAll(filepath.Dir(stale), 0o700); err != nil {
			t.Fatal(err)
		}
		// A socket nobody listens on, left on disk the way a crashed daemon
		// leaves it: unlink-on-close is turned off before the listener closes.
		ln, err := net.Listen("unix", stale)
		if err != nil {
			t.Fatal(err)
		}
		ln.(*net.UnixListener).SetUnlinkOnClose(false)
		ln.Close()
		if fi, err := os.Lstat(stale); err != nil || fi.Mode()&os.ModeSocket == 0 {
			t.Fatalf("stale socket: %v %v", fi, err)
		}
	} else {
		if err := os.MkdirAll(filepath.Join(home, "run"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	ln, err := Listen(home)
	if err != nil {
		t.Fatalf("listen over a stale endpoint: %v", err)
	}
	ln.Close()
	// And again, over the socket this process just closed.
	ln, err = Listen(home)
	if err != nil {
		t.Fatalf("listen after close: %v", err)
	}
	ln.Close()
}

// Something at the socket path that is not a socket is not the daemon's to
// remove: listen refuses, and the file is left exactly where it was.
func TestListenRefusesAPathThatIsNotASocket(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a named pipe leaves no file to collide with")
	}
	home := tempHome(t)
	p := Path(home)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("not a socket"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Listen(home)
	if err == nil || errors.Is(err, ErrRunning) || !strings.Contains(err.Error(), p+" exists and is not a socket") {
		t.Fatalf("listen over a regular file: %v", err)
	}
	data, err := os.ReadFile(p)
	if err != nil || string(data) != "not a socket" {
		t.Fatalf("the file was disturbed: %q %v", data, err)
	}
	// A directory there is refused the same way.
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(p, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Listen(home); err == nil || !strings.Contains(err.Error(), "exists and is not a socket") {
		t.Fatalf("listen over a directory: %v", err)
	}
	if fi, err := os.Lstat(p); err != nil || !fi.IsDir() {
		t.Fatalf("the directory was disturbed: %v %v", fi, err)
	}
}

// A unix socket path is capped at 104 bytes on macOS and 108 on Linux; a
// data root under a long TMPDIR hits it. The error must say so, not "bind:
// invalid argument".
func TestListenRefusesAPathThePlatformCannotBind(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no path limit on a named pipe")
	}
	home := tempHome(t)
	long := filepath.Join(home, strings.Repeat("x/", 40), "reeve")
	_, err := Listen(long)
	if err == nil {
		t.Fatal("a path past the socket limit was accepted")
	}
	if !strings.Contains(err.Error(), "too long") || !strings.Contains(err.Error(), "REEVE_HOME") {
		t.Fatalf("error does not name the limit and the way out: %v", err)
	}
}

// Both ends of a control connection are this user: the daemon closes any
// connection whose peer uid is not its own.
func TestOwnerSeesThisUserOnBothEnds(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the named pipe ACL is the check on Windows")
	}
	home := tempHome(t)
	ln, err := Listen(home)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	server := serveEcho(t, ln)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := DialContext(ctx, home)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if !Owner(c) {
		t.Fatal("the client end did not see its own user as the peer")
	}
	roundTrip(t, c, "ping")
	select {
	case s := <-server:
		if !Owner(s) {
			t.Fatal("the server end did not see its own user as the peer")
		}
		s.Close()
	case <-time.After(2 * time.Second):
		t.Fatal("no connection arrived")
	}
	if isOwner(os.Getuid()+1, os.Getuid()) {
		t.Fatal("a different uid passed as the owner")
	}
	if isOwner(-1, os.Getuid()) {
		t.Fatal("an unknown uid (-1) passed as the owner")
	}
}

// Alive is the liveness the service verbs wait for: nothing under the root
// answers false, a listener behind the endpoint true, and the endpoint
// gone again with its listener. The connection it makes sends nothing:
// the listener sees a client that closes.
func TestAliveIsAListenerBehindTheEndpoint(t *testing.T) {
	home := tempHome(t)
	if Alive(home) {
		t.Fatal("nothing listens and Alive said yes")
	}
	ln, err := Listen(home)
	if err != nil {
		t.Fatal(err)
	}
	server := serveEcho(t, ln)
	if !Alive(home) {
		t.Fatal("a listener is behind the endpoint and Alive said no")
	}
	select {
	case s := <-server:
		s.Close()
	case <-time.After(2 * time.Second):
		t.Fatal("the listener never saw Alive's connection")
	}
	_ = ln.Close()
	if Alive(home) {
		t.Fatal("the listener is gone and Alive said yes")
	}
}
