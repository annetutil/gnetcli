/*
Package nokia implements Nokia SR-OS MD-CLI using genericcli.
*/
package nokia

import (
	"github.com/annetutil/gnetcli/pkg/cmd"
	"github.com/annetutil/gnetcli/pkg/device/genericcli"
	"github.com/annetutil/gnetcli/pkg/expr"
	"github.com/annetutil/gnetcli/pkg/streamer"
)

// MD-CLI prompt is two lines: context line like "[/]" or "*(pr)[/configure router \"Base\"]"
// followed by "A:user@host# ". Context line flags: "!" - changed by other sessions, "*" - uncommitted changes.
const (
	promptExpression   = `(\r\n[!*]*(\((pr|ex|gl|ro)\))?\[[^\]\r\n]*\])?(\r\n|^)(?P<prompt>[AB]:[\w\-.]+@[\w\-.]+# ?)$`
	errorExpression    = `(\r\n|^)(MINOR|MAJOR|CRITICAL): [^\r\n]+\r\n`
	pagerExpression    = `\r?\nPress any key to continue \(Q to quit\)$`
	questionExpression = `(?P<question>.*\[(y|n|yes|no)(/(y|n|yes|no))*\][:?]? ?)$`
)

var autoCommands = []cmd.Cmd{
	cmd.NewCmd("environment more false", cmd.WithErrorIgnore()),
	cmd.NewCmd("environment console width 512", cmd.WithErrorIgnore()),
}

func NewDevice(connector streamer.Connector, opts ...genericcli.GenericDeviceOption) genericcli.GenericDevice {
	cli := genericcli.MakeGenericCLI(
		expr.NewSimpleExprLast200().FromPattern(promptExpression),
		expr.NewSimpleExprLast200().FromPattern(errorExpression),
		genericcli.WithPager(
			expr.NewSimpleExprLast200().FromPattern(pagerExpression),
		),
		genericcli.WithQuestion(
			expr.NewSimpleExprLast200().FromPattern(questionExpression),
		),
		genericcli.WithAutoCommands(autoCommands),
		genericcli.WithSFTPEnabled(),
		genericcli.WithTerminalParams(400, 0),
	)
	return genericcli.MakeGenericDevice(cli, connector, opts...)
}
