package h3c

import (
	"testing"

	"github.com/annetutil/gnetcli/pkg/testutils"
)

func TestDeviceErrors(t *testing.T) {
	errorCases := [][]byte{
		[]byte(" % Error: Unrecognized command found at '^' position."),
		[]byte("                                   ^\r\n % Error:Too many parameters found at '^' position."),
		[]byte("\r\n % Unrecognized command found at '^' position."),
		[]byte("\r\n % Too many parameters found at '^' position."),
		[]byte("\r\n % Incomplete command found at '^' position."),
		[]byte("\r\r\n % Wrong parameter found at '^' position."),
	}
	testutils.ExprTester(t, errorCases, errorExpression)
}

func TestDevicePrompt(t *testing.T) {
	errorCases := [][]byte{
		[]byte("\r\n<test>"),
		[]byte("\r\n<ABC-4#4F-S5120-YU3-8.24>"),            // https://github.com/annetutil/gnetcli/issues/368
		[]byte("\r\n(M)<test-test>"),                       // mmi-mode
		[]byte("\r\n(M)[test-test]"),                       // mmi-mode system-view
		[]byte("\r\n(M)[5-1-1-GigabitEthernet1/0/1]"),      // mmi-mode system-view
		[]byte("\r\n(M)[switch01-Twenty-FiveGigE1/0/1:1]"), // breakout interfaces
	}
	testutils.ExprTester(t, errorCases, promptExpression)
}
