package ssh

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	gossh "golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/annetutil/gnetcli/pkg/credentials"

	"github.com/annetutil/gnetcli/pkg/streamer"
)

func TestSSHInterface(t *testing.T) {
	val := Streamer{}

	_, ok := interface{}(&val).(streamer.Connector)
	assert.True(t, ok, "not a Connector interface")
}

func TestSSHAgentConnectionClosedAfterInit(t *testing.T) {
	for _, acceptKey := range []bool{true, false} {
		t.Run(map[bool]string{true: "authenticated", false: "authentication failed"}[acceptKey], func(t *testing.T) {
			socket, connections, keyring, signer := newTestAgent(t)
			serveTestAgent(t, socket, connections, keyring)
			port := newTestSSHServer(t, signer, acceptKey)
			observer := &authRecorder{}
			s := NewStreamer("127.0.0.1", testAgentCredentials(socket), WithPort(port), WithAuthAttemptObserver(observer))
			t.Cleanup(s.Close)

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			err := s.Init(ctx)
			if acceptKey {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
			// Agent keys have no index in GetPrivateKeys.
			observer.check(t, err)
			assertAgentConnectionClosed(t, connections)
			runtime.KeepAlive(s)
		})
	}
}

func TestSSHAgentConnectionClosedWithStreamer(t *testing.T) {
	socket, connections, keyring, _ := newTestAgent(t)
	serveTestAgent(t, socket, connections, keyring)
	s := NewStreamer("localhost", testAgentCredentials(socket))
	t.Cleanup(s.Close)

	var configs []*gossh.ClientConfig
	for i := 0; i < 3; i++ {
		config, err := s.GetConfig(context.Background())
		require.NoError(t, err)
		configs = append(configs, config)
	}
	s.Close()
	s.Close()
	for range configs {
		assertAgentConnectionClosed(t, connections)
	}
	runtime.KeepAlive(configs)
}

func TestSSHAgentConnectionClosedOnConfigError(t *testing.T) {
	for _, failList := range []bool{true, false} {
		t.Run(map[bool]string{true: "list failed", false: "config callback failed"}[failList], func(t *testing.T) {
			socket, connections, keyring, _ := newTestAgent(t)
			var handler agent.Agent = keyring
			if failList {
				handler = failingListAgent{Agent: keyring}
			}
			serveTestAgent(t, socket, connections, handler)
			s := NewStreamer("localhost", testAgentCredentials(socket), WithOnConfig(func(*gossh.ClientConfig) error {
				return errors.New("config callback failed")
			}))
			t.Cleanup(s.Close)

			_, err := s.GetConfig(context.Background())
			require.Error(t, err)
			assertAgentConnectionClosed(t, connections)
			runtime.KeepAlive(s)
		})
	}
}

func TestSSHTunnelClosesAgentConnection(t *testing.T) {
	for _, acceptKey := range []bool{true, false} {
		t.Run(map[bool]string{true: "authenticated", false: "authentication failed"}[acceptKey], func(t *testing.T) {
			socket, connections, keyring, signer := newTestAgent(t)
			serveTestAgent(t, socket, connections, keyring)
			port := newTestSSHServer(t, signer, acceptKey)
			tunnel := NewSSHTunnel("127.0.0.1", testAgentCredentials(socket), SSHTunnelWithPort(port))
			t.Cleanup(tunnel.Close)

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			err := tunnel.CreateConnect(ctx)
			if acceptKey {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
			assertAgentConnectionClosed(t, connections)
			runtime.KeepAlive(tunnel)
		})
	}
}

type failingListAgent struct {
	agent.Agent
}

func (failingListAgent) List() ([]*agent.Key, error) {
	return nil, errors.New("list failed")
}

func testAgentCredentials(socket string) *credentials.SimpleCredentials {
	return credentials.NewSimpleCredentials(credentials.WithUsername("test"), credentials.WithSSHAgentSocket(socket))
}

func newTestAgent(t *testing.T) (string, chan chan struct{}, agent.Agent, gossh.Signer) {
	t.Helper()
	// Keep the Unix socket path below the platform-specific length limit.
	dir, err := os.MkdirTemp("", "agent-")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	signer, err := gossh.NewSignerFromKey(privateKey)
	require.NoError(t, err)
	keyring := agent.NewKeyring()
	require.NoError(t, keyring.Add(agent.AddedKey{PrivateKey: privateKey}))
	return filepath.Join(dir, "sock"), make(chan chan struct{}, 3), keyring, signer
}

func serveTestAgent(t *testing.T, socket string, connections chan chan struct{}, handler agent.Agent) {
	t.Helper()
	listener, err := net.Listen("unix", socket)
	require.NoError(t, err)
	var mu sync.Mutex
	var clients []net.Conn
	t.Cleanup(func() {
		_ = listener.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, conn := range clients {
			_ = conn.Close()
		}
	})
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			clients = append(clients, conn)
			mu.Unlock()
			closed := make(chan struct{})
			connections <- closed
			go func() {
				defer close(closed)
				defer conn.Close()
				_ = agent.ServeAgent(handler, conn)
			}()
		}
	}()
}

func assertAgentConnectionClosed(t *testing.T, connections chan chan struct{}) {
	t.Helper()
	select {
	case closed := <-connections:
		select {
		case <-closed:
		case <-time.After(time.Second):
			t.Error("SSH agent connection is still open")
		}
	case <-time.After(time.Second):
		t.Error("SSH agent did not accept a connection")
	}
}

func newTestSSHServer(t *testing.T, signer gossh.Signer, acceptKey bool) int {
	t.Helper()
	var allowed gossh.PublicKey
	if acceptKey {
		allowed = signer.PublicKey()
	}
	return serveTestSSH(t, signer, &gossh.ServerConfig{PublicKeyCallback: allowKey(allowed)})
}

func allowKey(allowed gossh.PublicKey) func(gossh.ConnMetadata, gossh.PublicKey) (*gossh.Permissions, error) {
	return func(_ gossh.ConnMetadata, key gossh.PublicKey) (*gossh.Permissions, error) {
		if allowed != nil && bytes.Equal(key.Marshal(), allowed.Marshal()) {
			return nil, nil
		}
		return nil, errors.New("key rejected")
	}
}

func serveTestSSH(t *testing.T, signer gossh.Signer, config *gossh.ServerConfig) int {
	t.Helper()
	config.AddHostKey(signer)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				sshConn, channels, requests, err := gossh.NewServerConn(conn, config)
				if err != nil {
					return
				}
				defer sshConn.Close()
				go gossh.DiscardRequests(requests)
				for ch := range channels {
					_ = ch.Reject(gossh.Prohibited, "not used by this test")
				}
			}()
		}
	}()
	return listener.Addr().(*net.TCPAddr).Port
}

type authEvent struct {
	method string
	index  int
}

type authRecorder struct {
	events []authEvent
	result error
}

func (r *authRecorder) PasswordOffered(method string, index int) {
	r.events = append(r.events, authEvent{method, index})
}

func (r *authRecorder) KeySigned(index int) {
	r.events = append(r.events, authEvent{"publickey", index})
}

func (r *authRecorder) AuthFinished(err error) {
	r.events = append(r.events, authEvent{method: "finished"})
	r.result = err
}

func (r *authRecorder) check(t *testing.T, result error, attempts ...authEvent) {
	t.Helper()
	require.Equal(t, append(attempts, authEvent{method: "finished"}), r.events)
	require.ErrorIs(t, r.result, result)
}

func TestSSHAuthAttemptObserverCanceledBeforeHandshake(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	observer := &authRecorder{}
	creds := credentials.NewSimpleCredentials(credentials.WithUsername("test"), credentials.WithPassword("first"))
	s := NewStreamer("127.0.0.1", creds, WithAuthAttemptObserver(observer))
	t.Cleanup(s.Close)
	require.ErrorIs(t, s.Init(ctx), context.Canceled)
	require.Empty(t, observer.events)
}

func TestSSHAuthAttemptObserver(t *testing.T) {
	_, first, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	_, second, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	signer, err := gossh.NewSignerFromKey(second)
	require.NoError(t, err)
	firstKey, err := gossh.MarshalPrivateKey(first, "")
	require.NoError(t, err)
	secondKey, err := gossh.MarshalPrivateKey(second, "")
	require.NoError(t, err)
	locked, err := gossh.MarshalPrivateKeyWithPassphrase(first, "", []byte("test"))
	require.NoError(t, err)
	primary := pem.EncodeToMemory(firstKey)
	fallback := pem.EncodeToMemory(secondKey)
	keys := [][]byte{primary, fallback}
	client := func(keys [][]byte, passwords ...credentials.Secret) credentials.Credentials {
		return credentials.NewSimpleCredentials(
			credentials.WithUsername("test"),
			credentials.WithPrivateKeys(keys),
			credentials.WithPasswords(passwords),
		)
	}

	rejected := errors.New("rejected")
	password := func(want string) func(gossh.ConnMetadata, []byte) (*gossh.Permissions, error) {
		return func(_ gossh.ConnMetadata, data []byte) (*gossh.Permissions, error) {
			if string(data) == want {
				return nil, nil
			}
			return nil, rejected
		}
	}
	interactive := func(want string) func(gossh.ConnMetadata, gossh.KeyboardInteractiveChallenge) (*gossh.Permissions, error) {
		return func(_ gossh.ConnMetadata, ask gossh.KeyboardInteractiveChallenge) (*gossh.Permissions, error) {
			answers, err := ask("", "", []string{"Password: "}, []bool{false})
			if err != nil {
				return nil, err
			}
			if len(answers) == 1 && answers[0] == want {
				return nil, nil
			}
			return nil, rejected
		}
	}
	acceptFallback := allowKey(signer.PublicKey())
	afterKey := func(next gossh.ServerAuthCallbacks) gossh.ServerConfig {
		return gossh.ServerConfig{PublicKeyCallback: func(gossh.ConnMetadata, gossh.PublicKey) (*gossh.Permissions, error) {
			return nil, &gossh.PartialSuccessError{Next: next}
		}}
	}

	for _, tc := range []struct {
		name   string
		server gossh.ServerConfig
		creds  credentials.Credentials
		want   []authEvent
		fail   bool
	}{
		{
			name:   "password fallback after rejected keys",
			server: gossh.ServerConfig{PublicKeyCallback: allowKey(nil), PasswordCallback: password("second")},
			creds:  client(keys, "first", "second"),
			want:   []authEvent{{"password", 0}, {"password", 1}},
		},
		{
			name:   "interactive fallback",
			server: gossh.ServerConfig{KeyboardInteractiveCallback: interactive("second")},
			creds:  client(nil, "first", "second"),
			want:   []authEvent{{"keyboard-interactive", 0}, {"keyboard-interactive", 1}},
		},
		{
			name:   "password indices restart when switching methods",
			server: gossh.ServerConfig{KeyboardInteractiveCallback: interactive("reject"), PasswordCallback: password("first")},
			creds:  client(nil, "first", "second"),
			want:   []authEvent{{"keyboard-interactive", 0}, {"keyboard-interactive", 1}, {"password", 0}},
		},
		{
			name:   "all passwords rejected",
			server: gossh.ServerConfig{PasswordCallback: password("reject")},
			creds:  client(nil, "first", "second"),
			want:   []authEvent{{"password", 0}, {"password", 1}},
			fail:   true,
		},
		{
			name:   "key fallback preserves index after skipped and rejected keys",
			server: gossh.ServerConfig{PublicKeyCallback: acceptFallback, PasswordCallback: password("first")},
			creds:  client([][]byte{pem.EncodeToMemory(locked), primary, fallback}, "first"),
			want:   []authEvent{{"publickey", 2}},
		},
		{
			name:   "password after key",
			server: afterKey(gossh.ServerAuthCallbacks{PasswordCallback: password("first")}),
			creds:  client(keys, "first"),
			want:   []authEvent{{"publickey", 0}, {"password", 0}},
		},
		{
			name:   "second key required as an additional factor",
			server: afterKey(gossh.ServerAuthCallbacks{PublicKeyCallback: acceptFallback}),
			creds:  client(keys),
			want:   []authEvent{{"publickey", 0}, {"publickey", 1}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			port := serveTestSSH(t, signer, &tc.server)
			observer := &authRecorder{}
			s := NewStreamer("127.0.0.1", tc.creds, WithPort(port), WithAuthAttemptObserver(observer))
			t.Cleanup(s.Close)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			err := s.Init(ctx)
			if tc.fail {
				require.ErrorContains(t, err, "unable to authenticate")
			} else {
				require.NoError(t, err)
			}
			observer.check(t, err, tc.want...)
		})
	}
}
