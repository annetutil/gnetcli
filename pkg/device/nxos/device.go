/*
Package nxos implements Cisco Nexus CLI using genericcli.
*/
package nxos

import (
	"bytes"
	"fmt"
	"regexp"

	"github.com/annetutil/gnetcli/pkg/cmd"
	"github.com/annetutil/gnetcli/pkg/device/genericcli"
	"github.com/annetutil/gnetcli/pkg/expr"
	"github.com/annetutil/gnetcli/pkg/streamer"
)

// Some unusual behavior here.
// For example 'n9k-test \r\n\rn9k-test#' - extra \r after typical \r\n.

const (
	promptExpression = `(\r\n\r)?(?P<prompt>[\w\-()+.]+)# $`
	errorExpression  = `(% )?(Invalid|Incomplete) (command at|range at) '\^' marker.`
	pagerExpression  = `\x1b\[7m--More--\x1b\[(27)?m`
)

var autoCommands = []cmd.Cmd{
	cmd.NewCmd("terminal length 0", cmd.WithErrorIgnore()),
}

type terminalCommand struct {
	cmd.Cmd
}

func (c terminalCommand) Value() []byte {
	// Ctrl-V quotes the next keystroke so '?' reaches the command parser.
	return bytes.ReplaceAll(c.Cmd.Value(), []byte("?"), []byte("\x16?"))
}

func NewDevice(connector streamer.Connector, opts ...genericcli.GenericDeviceOption) genericcli.GenericDevice {
	cli := genericcli.MakeGenericCLI(
		expr.NewSimpleExprLast200().FromPattern(promptExpression),
		expr.NewSimpleExprLast200().FromPattern(errorExpression),
		genericcli.WithPager(
			expr.NewSimpleExprLast200().FromPattern(pagerExpression)),
		genericcli.WithEchoExprFn(func(c cmd.Cmd) expr.Expr {
			return expr.NewSimpleExpr().FromPattern(fmt.Sprintf(`%s\r{1,2}\n`, regexp.QuoteMeta(string(c.Value()))))
		}),
		genericcli.WithCommandWrapper(func(command cmd.Cmd) cmd.Cmd {
			return terminalCommand{Cmd: command}
		}),
		genericcli.WithAutoCommands(autoCommands),
		genericcli.WithTerminalParams(400, 0),
	)
	return genericcli.MakeGenericDevice(cli, connector, opts...)
}
