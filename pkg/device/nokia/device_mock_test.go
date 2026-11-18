package nokia

import (
	"testing"

	"github.com/annetutil/gnetcli/pkg/device"
	"github.com/annetutil/gnetcli/pkg/streamer"
	m "github.com/annetutil/gnetcli/pkg/testutils/mock"
)

var (
	everyDayHello = []m.Action{
		m.Send("\r\nSR OS Software\r\n\r\n"),
		m.Send("[/]\r\nA:admin@sr1# "),
		m.Expect("environment more false\n"),
		m.SendEcho("environment more false\r\n"),
		m.Send("\r\n[/]\r\nA:admin@sr1# "),
		m.Expect("environment console width 512\n"),
		m.SendEcho("environment console width 512\r\n"),
		m.Send("\r\n[/]\r\nA:admin@sr1# "),
	}

	everyDayByeBye = []m.Action{
		m.Send("\r\n[/]\r\nA:admin@sr1# "),
		m.Close(),
	}
)

func TestNokiaValidShowCommands(t *testing.T) {
	testCases := []struct {
		name    string
		command string
		result  string
		dialog  [][]m.Action
	}{
		{
			name:    "Test show uptime",
			command: "show uptime",
			result:  "System Up Time         : 12 days, 03:14:15.92 (hr:min:sec)\n",
			dialog: [][]m.Action{
				everyDayHello,
				{
					m.Expect("show uptime\n"),
					m.SendEcho("show uptime\r\n"),
					m.Send("System Up Time         : 12 days, 03:14:15.92 (hr:min:sec)\r\n"),
				},
				everyDayByeBye,
			},
		},
		{
			name:    "Test show config with brackets in output",
			command: "admin show configuration /configure system name",
			result:  "    name \"sr1\" ## [comment]\n",
			dialog: [][]m.Action{
				everyDayHello,
				{
					m.Expect("admin show configuration /configure system name\n"),
					m.SendEcho("admin show configuration /configure system name\r\n"),
					m.Send("    name \"sr1\" ## [comment]\r\n"),
				},
				everyDayByeBye,
			},
		},
		{
			name:    "Test enter config mode",
			command: "edit-config private",
			result:  "INFO: CLI #2070: Entering private configuration mode\nINFO: CLI #2061: Uncommitted changes are discarded on configuration mode exit\n",
			dialog: [][]m.Action{
				everyDayHello,
				{
					m.Expect("edit-config private\n"),
					m.SendEcho("edit-config private\r\n"),
					m.Send("INFO: CLI #2070: Entering private configuration mode\r\n"),
					m.Send("INFO: CLI #2061: Uncommitted changes are discarded on configuration mode exit\r\n"),
					m.Send("\r\n(pr)[/]\r\nA:admin@sr1# "),
					m.Close(),
				},
			},
		},
	}

	for i := range testCases {
		tc := testCases[i]
		t.Run(tc.name, func(t *testing.T) {
			actions := m.ConcatMultipleSlices(tc.dialog)
			m.RunDialogWithDefaultCreds(t, func(connector streamer.Connector) device.Device {
				dev := NewDevice(connector)
				return &dev
			}, actions, tc.command, tc.result)
		})
	}
}

func TestNokiaInvalidCommands(t *testing.T) {
	testCases := []struct {
		name    string
		command string
		dialog  [][]m.Action
	}{
		{
			name:    "Test unknown element",
			command: "show foo",
			dialog: [][]m.Action{
				everyDayHello,
				{
					m.Expect("show foo\n"),
					m.SendEcho("show foo\r\n"),
					m.Send("     ^^^\r\n"),
					m.Send("MINOR: MGMT_CORE #2201: Unknown element - 'foo'\r\n"),
				},
				everyDayByeBye,
			},
		},
	}

	for i := range testCases {
		tc := testCases[i]
		t.Run(tc.name, func(t *testing.T) {
			actions := m.ConcatMultipleSlices(tc.dialog)
			m.RunInvalidDialog(t, func(connector streamer.Connector) device.Device {
				dev := NewDevice(connector)
				return &dev
			}, actions, tc.command)
		})
	}
}
