package console

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/annetutil/gnetcli/pkg/streamer"
	"github.com/annetutil/gnetcli/pkg/testutils/mock"
	"github.com/annetutil/gnetcli/pkg/trace"
	"github.com/stretchr/testify/require"
)

type consoleTestTunnel struct {
	conn net.Conn
}

func (m *consoleTestTunnel) Close()                                { _ = m.conn.Close() }
func (m *consoleTestTunnel) IsConnected() bool                     { return true }
func (m *consoleTestTunnel) CreateConnect(context.Context) error   { return nil }
func (m *consoleTestTunnel) StartForward(string) (net.Conn, error) { return m.conn, nil }

func TestInitLoginResponse(t *testing.T) {
	for _, tc := range []struct {
		name     string
		response string
		wantErr  string
	}{
		{"password with server", "passwd? consoles.example.net\r\n", "console server unexpectedly requested a password during login; password authentication is not supported"},
		{"password", "passwd?\r\n", "console server unexpectedly requested a password during login; password authentication is not supported"},
		{"unexpected response", "denied\r\n", "unexpected data denied\r\n expected: ok\r\n"},
		{"successful login", "ok\r\n", "bad console port error"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, server := net.Pipe()
			t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
			require.NoError(t, server.SetDeadline(time.Now().Add(5*time.Second)))
			dialog := []mock.Action{
				mock.Send("ok\r\n"),
				mock.Expect("login anonymous\r\n"),
				mock.Send(tc.response),
			}
			if tc.response == "ok\r\n" {
				dialog = append(dialog, mock.Expect("call ttyS1\r\n"), mock.Send("ttyS1 not found\r\n"))
			}
			done := make(chan error, 1)
			go func() {
				for _, action := range dialog {
					if err := action.Exec(server); err != nil {
						done <- err
						return
					}
				}
				done <- nil
			}()
			consoleStreamer := NewStreamer("127.0.0.1", "ttyS1", nil, nil,
				WithSSHTunnelConn(&consoleTestTunnel{conn: client}))
			t.Cleanup(consoleStreamer.Close)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			err := consoleStreamer.Init(ctx)
			require.ErrorContains(t, err, tc.wantErr)
			if tc.response != "ok\r\n" {
				require.ErrorContains(t, err, "unable to login to console server")
				var consoleErr *ConsoleException
				require.ErrorAs(t, err, &consoleErr)
			}
			if tc.name == "password with server" {
				require.ErrorContains(t, err, `response: "passwd? consoles.example.net\r\n"`)
			}
			require.NoError(t, <-done)
		})
	}
}

func TestInitSpy(t *testing.T) {
	for _, initial := range []string{ansSpy, ansAttached, ansReadOnly, "[console is read-only]\r\n"} {
		t.Run(initial, func(t *testing.T) {
			client, server := net.Pipe()
			t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
			require.NoError(t, server.SetDeadline(time.Now().Add(5*time.Second)))
			response := ansOk
			if initial == ansAttached {
				response = "[spying]\r\n"
			}
			dialog := []mock.Action{
				mock.Send("ok\r\n"), mock.Expect("login anonymous\r\n"), mock.Send("ok\r\n"),
				mock.Expect("call ttyS1\r\n"), mock.Send(initial),
				mock.Expect("\x05cs"), mock.Send(response),
				mock.Expect("\x05c="), mock.Send(ansUp),
				mock.Expect("\x05c;"), mock.Send(ansConnected),
				mock.Send("boot output"),
			}
			done := make(chan error, 1)
			go func() {
				for _, action := range dialog {
					if err := action.Exec(server); err != nil {
						done <- err
						return
					}
				}
				extra, err := io.ReadAll(server)
				if err == nil && len(extra) != 0 {
					err = fmt.Errorf("unexpected observer input: %q", extra)
				}
				done <- err
			}()
			connection := NewStreamer("unused", "ttyS1", nil, nil,
				WithSSHTunnelConn(&consoleTestTunnel{conn: client}), WithForceAttache(), WithSpeed(9600))
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			require.NoError(t, connection.InitSpy(ctx))
			result, err := connection.XRead(ctx, len("boot output"), time.Second, nil)
			require.NoError(t, err)
			require.Equal(t, "boot output", string(result.BytesRes))
			connection.Close()
			require.NoError(t, <-done)
		})
	}
}

func TestSetSpy(t *testing.T) {
	for _, refusal := range []string{"", "[no, alice is attached]\r\n", "[console is read-only]\r\n", "[read-only]\r\n"} {
		t.Run(refusal, func(t *testing.T) {
			client, server := net.Pipe()
			t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
			require.NoError(t, server.SetDeadline(time.Now().Add(5*time.Second)))
			dialog := []mock.Action{
				mock.Send(ok), mock.Expect("login anonymous\r\n"), mock.Send(ok),
				mock.Expect("call ttyS1\r\n"), mock.Send(ansSpy),
				mock.Expect("\x05cs"), mock.Send(ansOk),
				mock.Expect("\x05c="), mock.Send(ansUp),
				mock.Expect("\x05c;"), mock.Send(ansConnected),
			}
			if refusal != "" {
				dialog = append(dialog, mock.Expect("\x05ca"), mock.Send("boot\r\n"+refusal),
					mock.Expect("\x05cs"), mock.Send(ansOk))
			}
			dialog = append(dialog,
				mock.Expect("\x05ca"), mock.Send("prompt>"+ansAttached+"after"),
				mock.Expect("\x05ca"), mock.Send("[ok (nologging)]\r\n"),
				mock.Expect("show clock\r"), mock.Send("clock\r\n"),
				mock.Expect("\x05cs"), mock.Send("[spying]\r\n"),
			)
			done := make(chan error, 1)
			go func() {
				for _, action := range dialog {
					if err := action.Exec(server); err != nil {
						done <- err
						return
					}
				}
				extra, err := io.ReadAll(server)
				if err == nil && len(extra) != 0 {
					err = fmt.Errorf("unexpected console input: %q", extra)
				}
				done <- err
			}()
			connection := NewStreamer("unused", "ttyS1", nil, nil,
				WithSSHTunnelConn(&consoleTestTunnel{conn: client}), WithForceAttache())
			t.Cleanup(connection.Close)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			require.NoError(t, connection.InitSpy(ctx))
			if refusal != "" {
				require.ErrorIs(t, connection.SetSpy(ctx, false), &ConsolePortIsLockedException{})
				data, err := connection.XRead(ctx, len("boot\r\n"), time.Second, nil)
				require.NoError(t, err)
				require.Equal(t, "boot\r\n", string(data.BytesRes))
			}
			require.NoError(t, connection.SetSpy(ctx, false))
			data, err := connection.XRead(ctx, len("prompt>after"), time.Second, nil)
			require.NoError(t, err)
			require.Equal(t, "prompt>after", string(data.BytesRes))
			require.NoError(t, connection.SetSpy(ctx, false))
			require.NoError(t, connection.Write([]byte("show clock\r")))
			data, err = connection.XRead(ctx, len("clock\r\n"), time.Second, nil)
			require.NoError(t, err)
			require.Equal(t, "clock\r\n", string(data.BytesRes))
			require.NoError(t, connection.SetSpy(ctx, true))
			connection.Close()
			require.NoError(t, <-done)
		})
	}
}

func TestPrependBufferReturnsConsumedBytesToNextRead(t *testing.T) {
	consoleStreamer := NewStreamer("unused", "ttyS1", nil, nil)
	consoleStreamer.PrependBuffer([]byte("Password:"))

	res, err := consoleStreamer.XRead(context.Background(), len("Password:"), time.Second, nil)
	require.NoError(t, err)
	require.Equal(t, []byte("Password:"), res.BytesRes)
	require.Empty(t, consoleStreamer.GetBuffer())
}

func TestXReadPollingDurationDoesNotBecomeReadTimeout(t *testing.T) {
	consoleStreamer := NewStreamer("unused", "ttyS1", nil, nil)
	consoleStreamer.SetReadTimeout(100 * time.Millisecond)

	for range 20 {
		res, err := consoleStreamer.XRead(context.Background(), 1, time.Millisecond, nil)
		require.NoError(t, err)
		require.Equal(t, streamer.Timeout, res.RetType)
	}
}

func TestReadSomeReturnsAllCurrentlyBufferedData(t *testing.T) {
	consoleStreamer := NewStreamer("unused", "ttyS1", nil, nil)
	consoleStreamer.buffer = make(chan []byte, 2)
	consoleStreamer.buffer <- []byte("abc")
	consoleStreamer.buffer <- []byte("def")

	data, err := consoleStreamer.ReadSome(context.Background(), 4)

	require.NoError(t, err)
	require.Equal(t, []byte("abcd"), data)
	require.Equal(t, []byte("ef"), consoleStreamer.bufferExtra)
}

func TestReadFilterAlsoAppliesToByteReads(t *testing.T) {
	const noise = "[noise]\r\n"
	const input = "a" + noise + "b"
	for _, tc := range []struct {
		name string
		read func(*Streamer, context.Context, int) ([]byte, error)
	}{
		{name: "Read", read: (*Streamer).Read},
		{name: "ReadSome", read: (*Streamer).ReadSome},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := NewStreamer("unused", "ttyS1", nil, nil)
			s.SetReadFilter(streamer.NewReadFilter(func(data []byte) (int, int) {
				if at := bytes.Index(data, []byte(noise)); at >= 0 {
					return at, at + len(noise)
				}
				return len(data), len(data)
			}, time.Second))
			s.buffer = make(chan []byte, 1)
			s.buffer <- []byte(input)
			close(s.buffer)
			var raw []byte
			s.SetTrace(func(operation trace.Operation, data []byte) {
				if operation == trace.Read {
					raw = append(raw, data...)
				}
			})

			got, err := tc.read(s, context.Background(), 2)

			require.NoError(t, err)
			require.Equal(t, "ab", string(got))
			require.Empty(t, s.GetBuffer())
			require.Equal(t, input, string(raw))
		})
	}
}

func TestResetReadFilterFlushesPending(t *testing.T) {
	for _, tc := range []struct {
		name  string
		reset func(*Streamer)
		want  string
	}{
		{name: "FlushBuffer discards pending bytes", reset: (*Streamer).FlushBuffer},
		{name: "disabling the filter preserves pending bytes", reset: func(s *Streamer) { s.SetReadFilter(nil) }, want: "prefix[noi"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := NewStreamer("unused", "ttyS1", nil, nil)
			require.NoError(t, s.PrependBuffer([]byte("prefix[noi")))
			filter := streamer.NewReadFilter(func(data []byte) (int, int) {
				if at := bytes.Index(data, []byte("[noi")); at >= 0 {
					return at, at
				}
				return len(data), len(data)
			}, time.Second)
			s.SetReadFilter(filter)
			require.Equal(t, []byte("[noi"), filter.Pending())

			tc.reset(s)

			require.Empty(t, filter.Pending())
			require.Equal(t, tc.want, string(s.GetBuffer()))
			require.NoError(t, s.PrependBuffer([]byte("next")))
			got, err := s.Read(context.Background(), len("next"+tc.want))
			require.NoError(t, err)
			require.Equal(t, "next"+tc.want, string(got))
		})
	}
}

func TestReadSomeRejectsNonPositiveMaximum(t *testing.T) {
	consoleStreamer := NewStreamer("unused", "ttyS1", nil, nil)

	_, err := consoleStreamer.ReadSome(context.Background(), 0)

	require.ErrorContains(t, err, "maxSize must be positive")
}

func TestParseInfoLine(t *testing.T) {
	line := "ttyS16:consoles-dc.domain,147,10102:/:/dev/ttyMI23,9600n,4::up:rw:,log,noact,nobrk,notask,0,-1:1:noautoup::reinitoncc,autoreinit,login::0:"
	res, err := parseInfoLine([]byte(line))
	require.NoError(t, err)
	require.Equal(t, res.portName, "ttyS16")
	require.Equal(t, res.port, 10102)
	// locked
	line = "ttyS11:consoles-dc.domain,147,10102:/:/dev/ttyMI18,9600n,9:w@login@dc1-srv.net@22:up:rw:,log,noact,nobrk,notask,0,-1:1:noautoup::reinitoncc,autoreinit,login::0:\n"
	res, err = parseInfoLine([]byte(line))
	require.NoError(t, err)
	require.Equal(t, res.portName, "ttyS11")
	require.Equal(t, res.port, 10102)
	// old console ?
	line = "ttyS32:consoles-dc1.domains,12833,10102:/:/dev/ttyS32,9600n,4::up:rw:,log,noact,nobrk,0,-1:1:noautoup::reinitoncc,autoreinit,login::0:"
	res, err = parseInfoLine([]byte(line))
	require.NoError(t, err)
	require.Equal(t, res.portName, "ttyS32")
	require.Equal(t, res.port, 10102)
	line = "ttyS11:consoles-1.domain,151,10102:/:/dev/ttyMI18,9600n,-1::down:rw:,log,noact,nobrk,notask,0,-1:1:noautoup::reinitoncc,autoreinit,login::0:"
	res, err = parseInfoLine([]byte(line))
	require.NoError(t, err)
	require.Equal(t, res.portName, "ttyS11")
	require.Equal(t, res.iostate, "down")
	require.Equal(t, res.port, 10102)
	line = "ttyS23:consoles-1.yndx.net,194,10103:/:/dev/ttyMI14,9600n,13:w@login@::ffff:10.0.0.1@1:up:rw:,log,noact,nobrk,notask,0,-1:1:noautoup::reinitoncc,autoreinit,login::0:\n"
	res, err = parseInfoLine([]byte(line))
	require.NoError(t, err)
	require.Equal(t, res.portName, "ttyS23")
	require.Equal(t, res.iostate, "up")
	require.Equal(t, res.port, 10103)
}

type partialWriteConn struct {
	bytes.Buffer
	maxWrite int
}

func (c *partialWriteConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (c *partialWriteConn) Close() error                     { return nil }
func (c *partialWriteConn) LocalAddr() net.Addr              { return nil }
func (c *partialWriteConn) RemoteAddr() net.Addr             { return nil }
func (c *partialWriteConn) SetDeadline(time.Time) error      { return nil }
func (c *partialWriteConn) SetReadDeadline(time.Time) error  { return nil }
func (c *partialWriteConn) SetWriteDeadline(time.Time) error { return nil }

func (c *partialWriteConn) Write(data []byte) (int, error) {
	if len(data) > c.maxWrite {
		data = data[:c.maxWrite]
	}
	return c.Buffer.Write(data)
}

func TestWriteRetriesPartialWrites(t *testing.T) {
	conn := &partialWriteConn{maxWrite: 3}
	consoleStreamer := NewStreamer("unused", "ttyS1", nil, nil)
	consoleStreamer.conn = conn
	payload := []byte("0123456789")

	err := consoleStreamer.Write(payload)

	require.NoError(t, err)
	require.Equal(t, payload, conn.Bytes())
}

func TestWithSetupReadTimeout(t *testing.T) {
	consoleStreamer := NewStreamer("unused", "ttyS1", nil, nil, WithSetupReadTimeout(42*time.Second))

	require.Equal(t, 42*time.Second, consoleStreamer.setupReadTimeout)
}

func TestValidateRedirectExitAcceptsExpectedConnectionClose(t *testing.T) {
	expectedErrors := []error{
		io.EOF,
		net.ErrClosed,
		io.ErrClosedPipe,
		syscall.EPIPE,
		streamer.ThrowReadTimeoutException(nil),
		streamer.ThrowEOFException(nil),
		fmt.Errorf("wrapped: %w", syscall.EPIPE),
	}
	for _, err := range expectedErrors {
		t.Run(err.Error(), func(t *testing.T) {
			require.NoError(t, validateRedirectExit(nil, err))
		})
	}
}

func TestValidateRedirectExitChecksResponseAndUnexpectedErrors(t *testing.T) {
	require.NoError(t, validateRedirectExit([]byte(ansGoodbye), nil))
	require.ErrorContains(t, validateRedirectExit([]byte("unexpected\r\n"), nil), "expected: goodbye")

	unexpectedErr := errors.New("authentication failed")
	err := validateRedirectExit(nil, unexpectedErr)
	require.ErrorIs(t, err, unexpectedErr)
}

type teardownErrorConn struct{}

func (c *teardownErrorConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (c *teardownErrorConn) Write(data []byte) (int, error)   { return len(data), nil }
func (c *teardownErrorConn) Close() error                     { return errors.New("close failed") }
func (c *teardownErrorConn) LocalAddr() net.Addr              { return nil }
func (c *teardownErrorConn) RemoteAddr() net.Addr             { return nil }
func (c *teardownErrorConn) SetDeadline(time.Time) error      { return errors.New("deadline failed") }
func (c *teardownErrorConn) SetReadDeadline(time.Time) error  { return nil }
func (c *teardownErrorConn) SetWriteDeadline(time.Time) error { return nil }

func TestCloseForChangePortIgnoresDiscardedConnectionErrors(t *testing.T) {
	consoleStreamer := NewStreamer("unused", "ttyS1", nil, nil)
	consoleStreamer.conn = &teardownErrorConn{}

	err := consoleStreamer.closeForChangePort()

	require.NoError(t, err)
	require.Nil(t, consoleStreamer.conn)
}
