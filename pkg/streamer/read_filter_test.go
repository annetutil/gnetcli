package streamer

import (
	"bytes"
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/annetutil/gnetcli/pkg/expr"
)

// A synthetic frame splitter keeps these tests independent of device syntax.
func testNoiseFilter(data []byte) (int, int) {
	marker := []byte("[noise]")
	for i := 0; i < len(data); i++ {
		tail := data[i:]
		if bytes.HasPrefix(tail, marker) {
			if newline := bytes.IndexByte(tail, '\n'); newline >= 0 {
				return i, i + newline + 1
			}
			return i, i
		}
		if bytes.HasPrefix(marker, tail) {
			return i, i
		}
	}
	return len(data), len(data)
}

func TestReadFilterFlushReturnsTailOnce(t *testing.T) {
	var disabled *ReadFilter
	require.Empty(t, disabled.Flush())

	filter := NewReadFilter(testNoiseFilter, time.Second)
	require.Empty(t, filter.Flush())
	require.Equal(t, []byte("prefix"), filter.Append(nil, []byte("prefix[noi")))
	require.Equal(t, []byte("[noi"), filter.Flush())
	require.Empty(t, filter.Pending())
	require.Empty(t, filter.Flush())

	// A continuation after Flush must not be joined to the discarded prefix.
	continuation := []byte("se] continuation\r\n")
	require.Equal(t, continuation, filter.Append(nil, continuation))
}

func TestReadFilterFlushResetsHold(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const hold = 2 * time.Second
		filter := NewReadFilter(testNoiseFilter, hold)
		tail := []byte("[noi")
		require.Empty(t, filter.Append(nil, tail))
		time.Sleep(time.Second)
		require.Equal(t, tail, filter.Flush())

		ch := make(chan []byte, 1)
		ch <- tail
		start := time.Now()

		res, extra, raw, err := GenericReadX(context.Background(), nil, ch, 256, 5*time.Second,
			WithMinReadSize(1), WithReadFilter(filter))

		require.NoError(t, err)
		require.Equal(t, hold, time.Since(start), "a new tail must get its own full hold duration")
		require.Equal(t, Size, res.RetType)
		require.Equal(t, tail, res.BytesRes)
		require.Equal(t, tail, raw)
		require.Empty(t, extra)
		require.Empty(t, filter.Pending())
	})
}

func TestGenericReadXFilteredPromptWaitsForCompleteFrame(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ch := make(chan []byte, 1)
		first := []byte("User: [noi")
		ch <- first
		prompt := expr.NewSimpleExpr().FromPattern("User: $")
		ctx := context.Background()
		filter := NewReadFilter(testNoiseFilter, 2*time.Second)
		defer filter.Flush()
		res, extra, read, err := GenericReadX(ctx, nil, ch, 256, time.Second,
			WithRegExpr(prompt), WithReadFilter(filter), WithMaxDuration(5*time.Millisecond))
		require.NoError(t, err)
		require.Equal(t, Timeout, res.RetType)
		require.Empty(t, res.BytesRes, "a partial frame must not expose the preceding prompt")
		require.Equal(t, []byte("User: "), extra)
		require.Equal(t, []byte("[noi"), filter.Pending())
		require.Equal(t, first, read)

		last := []byte("se] background\r\n")
		ch <- last
		res, extra, read, err = GenericReadX(ctx, extra, ch, 256, time.Second,
			WithRegExpr(prompt), WithReadFilter(filter))
		require.NoError(t, err)
		require.Equal(t, Expr, res.RetType)
		require.Equal(t, []byte("User: "), res.ExprRes.GetMatched())
		require.Empty(t, extra)
		require.Equal(t, last, read)
	})
}

func TestGenericReadXFilteredHoldDoesNotExtend(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const hold = 2 * time.Second
		first, next := []byte("User: [noi"), []byte("s")
		ch := make(chan []byte, 2)
		ch <- first
		time.AfterFunc(time.Second, func() { ch <- next })
		filter := NewReadFilter(testNoiseFilter, hold)
		defer filter.Flush()
		start := time.Now()

		res, extra, read, err := GenericReadX(context.Background(), nil, ch, 256, 5*time.Second,
			WithMinReadSize(len(first)+len(next)), WithReadFilter(filter),
			WithRegExpr(expr.NewSimpleExpr().FromPattern("User: $")))
		require.NoError(t, err)
		require.Equal(t, Size, res.RetType, "the incomplete frame must not expose the preceding prompt")
		require.Equal(t, hold, time.Since(start), "more bytes must not restart the hold timer")
		require.Equal(t, []byte("User: [nois"), res.BytesRes)
		require.Equal(t, []byte("User: [nois"), read)
		require.Empty(t, extra)
		require.Empty(t, filter.Pending())
	})
}

func TestGenericReadXFilteredHoldDoesNotExtendReadTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const readTimeout = 3 * time.Second
		raw := []byte("User: [noi")
		ch := make(chan []byte, 1)
		ch <- raw
		filter := NewReadFilter(testNoiseFilter, 2*time.Second)
		defer filter.Flush()
		start := time.Now()

		res, extra, read, err := GenericReadX(context.Background(), nil, ch, 256, readTimeout,
			WithReadFilter(filter), WithRegExpr(expr.NewSimpleExpr().FromPattern("User: $")))
		var timeout *ReadTimeoutException
		require.ErrorAs(t, err, &timeout)
		require.Nil(t, res)
		require.Equal(t, readTimeout, time.Since(start))
		require.Equal(t, raw, extra)
		require.Equal(t, raw, read)
		require.Empty(t, filter.Pending())
	})
}

func TestGenericReadXFilteredMatchKeepsCleanLeftoversAndRawTrace(t *testing.T) {
	ch := make(chan []byte, 1)
	tail := "[noise] before the next read\r\n<device>"
	raw := []byte("Hardware: a[noise] background\r\nddress" + tail)
	ch <- raw

	res, extra, read, err := GenericReadX(context.Background(), nil, ch, 256, time.Second,
		WithRegExpr(expr.NewSimpleExpr().FromPattern("address")), WithReadFilter(NewReadFilter(testNoiseFilter, 2*time.Second)))
	require.NoError(t, err)
	require.Equal(t, Expr, res.RetType)
	require.Equal(t, []byte("Hardware: "), res.ExprRes.GetBefore())
	require.Equal(t, []byte("address"), res.ExprRes.GetMatched())
	require.Equal(t, []byte("<device>"), res.ExprRes.GetAfter())
	require.Equal(t, []byte("<device>"), extra)
	require.Equal(t, raw, read, "the trace must contain both frames and unmodified data")
}

func TestGenericReadXFilteredEOFLeavesIncompleteFrame(t *testing.T) {
	ch := make(chan []byte, 1)
	raw := []byte("prefix[noise] complete\r\nsuffix[noi")
	ch <- raw
	close(ch)
	res, extra, read, err := GenericReadX(context.Background(), nil, ch, 256, time.Second,
		WithRegExpr(expr.NewSimpleExpr().FromPattern("never matches")), WithReadFilter(NewReadFilter(testNoiseFilter, 2*time.Second)))
	require.NoError(t, err)
	require.Equal(t, EOF, res.RetType)
	require.Equal(t, []byte("prefixsuffix[noi"), res.BytesRes)
	require.Empty(t, extra)
	require.Equal(t, raw, read)
}

func TestGenericReadXFlushesFilteredBufferOnCancel(t *testing.T) {
	filter := NewReadFilter(testNoiseFilter, time.Second)
	ch := make(chan []byte, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	extra := filter.Append(nil, []byte("prefix[noi"))
	last := []byte("se] complete\r\nsuffix[noi")
	ch <- last
	cancel()

	res, extra, raw, err := GenericReadX(ctx, extra, ch, 256, time.Second,
		WithMinReadSize(1), WithReadFilter(filter))

	require.ErrorIs(t, err, context.Canceled)
	require.Nil(t, res)
	require.Equal(t, []byte("prefixsuffix[noi"), extra)
	require.Equal(t, last, raw, "bytes already traced before cancellation must not be repeated")
	require.Empty(t, filter.Pending())
}
