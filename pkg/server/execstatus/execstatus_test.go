package execstatus_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/annetutil/gnetcli/pkg/device"
	"github.com/annetutil/gnetcli/pkg/gerror"
	"github.com/annetutil/gnetcli/pkg/server/execstatus"
	"github.com/annetutil/gnetcli/pkg/streamer"
)

func TestFromExecuteEOF(t *testing.T) {
	eof := streamer.ThrowEOFException([]byte("logout"))
	for _, err := range []error{eof, fmt.Errorf("execute: %w", eof)} {
		st, ok := execstatus.FromExecute(err)
		require.True(t, ok)
		require.Equal(t, codes.Internal, st.Code())
		require.Equal(t, err.Error(), st.Message())
		details := st.Details()
		require.Len(t, details, 1)
		info, ok := details[0].(*errdetails.ErrorInfo)
		require.True(t, ok)
		require.Equal(t, "error_eof", info.Reason)
		require.Equal(t, map[string]string{"err": err.Error()}, info.Metadata)
	}
}

func TestFromExecuteDeclinesOtherErrors(t *testing.T) {
	for _, err := range []error{
		nil,
		fmt.Errorf("execute: %w", &device.InitError{Err: streamer.ThrowEOFException(nil)}),
		gerror.NewAuthException("login failed"),
		io.EOF,
		context.Canceled,
		context.DeadlineExceeded,
		status.Error(codes.PermissionDenied, "denied"),
		errors.New("unknown"),
	} {
		st, ok := execstatus.FromExecute(err)
		require.False(t, ok, "unexpected translation of %v", err)
		require.Nil(t, st)
	}
}
