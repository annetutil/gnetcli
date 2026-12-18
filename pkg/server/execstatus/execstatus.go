// Package execstatus translates device execution errors into gnetcli gRPC statuses.
package execstatus

import (
	"errors"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/annetutil/gnetcli/pkg/device"
	"github.com/annetutil/gnetcli/pkg/streamer"
)

// Reason is the ErrorInfo reason sent to gnetcli clients.
type Reason string

const (
	// EOF indicates that the device closed the session during the command.
	EOF Reason = "error_eof"
	// Unknown is the native server's fallback for other execution errors.
	Unknown Reason = "error_unknown"
)

// FromExecute translates errors from [device.Device.Execute] or [device.Device.ExecuteCtx].
// It recognizes a wrapped [streamer.EOFException] unless it occurred during
// session setup. Initialization failures and unrecognized errors return (nil, false).
//
// Handle Connect errors separately. A device can also close the connection
// before the session is established.
func FromExecute(err error) (*status.Status, bool) {
	var initErr *device.InitError
	if !errors.Is(err, &streamer.EOFException{}) || errors.As(err, &initErr) {
		return nil, false
	}
	return EOF.Status(err.Error()), true
}

// Status builds the gnetcli execution status for a known reason.
func (r Reason) Status(message string) *status.Status {
	st := status.New(codes.Internal, message)
	detailed, err := st.WithDetails(&errdetails.ErrorInfo{
		Reason:   string(r),
		Metadata: map[string]string{"err": message},
	})
	if err != nil {
		return st
	}
	return detailed
}
