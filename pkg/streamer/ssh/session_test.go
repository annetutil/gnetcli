package ssh

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/annetutil/gnetcli/pkg/credentials"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
	gossh "golang.org/x/crypto/ssh"
)

func TestSSHCloseStopsSessionReader(t *testing.T) {
	for _, tc := range []struct {
		name       string
		backlog    bool
		closeOnEOF bool
	}{
		{name: "idle"},
		{name: "blocked_timer_flush", backlog: true},
		{name: "blocked_eof_flush", backlog: true, closeOnEOF: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sendOutput := make(chan struct{})
			core, logs := observer.New(zap.DebugLevel)
			client := newSessionTestClient(t, zap.New(core), func(channel gossh.Channel, requests <-chan *gossh.Request) {
				if _, err := channel.Write([]byte("x")); err != nil {
					return
				}
				<-sendOutput
				if tc.backlog {
					if _, err := channel.Write([]byte("pending output")); err != nil {
						return
					}
				}
				if !tc.closeOnEOF {
					gossh.DiscardRequests(requests)
				}
			})
			closeDone := make(chan struct{})
			closeStarted := false
			outputSent := false
			t.Cleanup(func() {
				if !outputSent {
					close(sendOutput)
				}
				// Also release a blocked flush when the regression check fails.
				if client.session != nil {
					for len(client.session.stdoutBuffer) > 0 {
						<-client.session.stdoutBuffer
					}
				}
				if closeStarted {
					select {
					case <-closeDone:
					case <-time.After(time.Second):
						t.Error("Close did not return after draining stdout")
					}
				}
			})
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			initial, err := client.Read(ctx, 1)
			require.NoError(t, err)
			require.Equal(t, []byte("x"), initial)
			if tc.backlog {
				// Make backpressure deterministic without timing a large remote output.
				for range cap(client.session.stdoutBuffer) {
					client.session.stdoutBuffer <- []byte("queued output")
				}
			}
			close(sendOutput)
			outputSent = true
			if tc.backlog {
				require.Eventually(t, func() bool {
					return logs.FilterMessage("read").FilterField(zap.ByteString("data", []byte("pending output"))).Len() == 1
				}, time.Second, time.Millisecond, "session reader did not receive the pending output")
			}
			closeStarted = true
			go func() {
				client.Close()
				close(closeDone)
			}()
			select {
			case <-closeDone:
			case <-time.After(time.Second):
				t.Fatal("Close blocked with an unread stdout buffer")
			}
			select {
			case <-client.session.chanReaderDone:
			default:
				t.Fatal("Close returned before the session reader stopped")
			}
		})
	}
}

func TestSSHReadFlushesOutputOnEOF(t *testing.T) {
	want := bytes.Repeat([]byte("output\n"), 2000)
	client := newSessionTestClient(t, zap.NewNop(), func(channel gossh.Channel, _ <-chan *gossh.Request) {
		_, _ = channel.Write(want)
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	got, err := client.Read(ctx, len(want))
	require.NoError(t, err)
	require.Equal(t, want, got)
}

func TestSSHCmdLogsSessionCloseError(t *testing.T) {
	for _, status := range []uint32{0, 1} {
		t.Run(strconv.Itoa(int(status)), func(t *testing.T) {
			core, logs := observer.New(zap.ErrorLevel)
			client := newSessionTestClient(t, zap.New(core), func(channel gossh.Channel, _ <-chan *gossh.Request) {
				_, _ = channel.SendRequest("exit-status", false, gossh.Marshal(struct{ Status uint32 }{status}))
			})
			callbackErr := errors.New("session close callback failed")
			client.WithCloseSessionCallback(func(*gossh.Session) error { return callbackErr })
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			result, err := client.Cmd(ctx, "show version")
			require.NoError(t, err)
			require.Equal(t, int(status), result.Status())
			entries := logs.All()
			require.Len(t, entries, 1)
			require.Equal(t, "onSessionCloseCallbacks error", entries[0].Message)
			require.Equal(t, callbackErr.Error(), entries[0].ContextMap()["error"])
		})
	}
}

func newSessionTestClient(t *testing.T, logger *zap.Logger, onProgram func(gossh.Channel, <-chan *gossh.Request)) *Streamer {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	signer, err := gossh.NewSignerFromKey(key)
	require.NoError(t, err)
	config := &gossh.ServerConfig{NoClientAuth: true}
	config.AddHostKey(signer)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	stop := make(chan struct{})
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		raw, err := listener.Accept()
		if err != nil {
			return
		}
		defer raw.Close()
		_ = raw.SetDeadline(time.Now().Add(10 * time.Second))
		go func() {
			select {
			case <-stop:
				_ = raw.Close()
			case <-serverDone:
			}
		}()
		conn, channels, requests, err := gossh.NewServerConn(raw, config)
		if err != nil {
			return
		}
		defer conn.Close()
		go gossh.DiscardRequests(requests)
		incoming, ok := <-channels
		if !ok {
			return
		}
		channel, reqs, err := incoming.Accept()
		if err != nil {
			return
		}
		defer channel.Close()
		for request := range reqs {
			if err := request.Reply(true, nil); err != nil {
				return
			}
			if request.Type == "shell" || request.Type == "exec" {
				onProgram(channel, reqs)
				return
			}
		}
	}()
	t.Cleanup(func() {
		close(stop)
		_ = listener.Close()
		select {
		case <-serverDone:
		case <-time.After(time.Second):
			t.Error("SSH test server did not stop")
		}
	})
	client := NewStreamer("127.0.0.1", credentials.NewSimpleCredentials(credentials.WithUsername("tester")), WithPort(listener.Addr().(*net.TCPAddr).Port), WithLogger(logger))
	t.Cleanup(client.Close)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	require.NoError(t, client.Init(ctx))
	return client
}
