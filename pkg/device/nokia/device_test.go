package nokia

import (
	"testing"

	"github.com/annetutil/gnetcli/pkg/testutils"
)

func TestPrompt(t *testing.T) {
	cases := [][]byte{
		[]byte("\r\n[/]\r\nA:admin@sr1# "),
		[]byte("\r\n[/]\r\nB:admin@pe-01.lab# "),
		[]byte("\r\n(pr)[/configure]\r\nA:admin@sr1# "),
		[]byte("\r\n*(pr)[/configure]\r\nA:admin@sr1# "),
		[]byte("\r\n!*(ex)[/configure router \"Base\" interface \"system\"]\r\nA:admin@sr1# "),
		[]byte("\r\n(gl)[/configure port 1/1/c1/1]\r\nA:admin@sr1# "),
		[]byte("A:admin@sr1# "),
	}
	testutils.ExprTester(t, cases, promptExpression)
}

func TestNotPrompt(t *testing.T) {
	cases := [][]byte{
		[]byte("\r\n[/]\r\n"),
		[]byte("\r\n    description \"A:admin@sr1# x\"\r\n"),
		[]byte("\r\nA:admin@sr1> "),
	}
	testutils.ExprTesterFalse(t, cases, promptExpression)
}

func TestError(t *testing.T) {
	cases := [][]byte{
		[]byte("\r\n            ^^^\r\nMINOR: MGMT_CORE #2201: Unknown element - 'foo'\r\n"),
		[]byte("MINOR: CLI #2069: Operation not allowed - currently in configure mode\r\n"),
		[]byte("MAJOR: MGMT_CORE #2501: Commit failed\r\n"),
	}
	testutils.ExprTester(t, cases, errorExpression)
}

func TestNotError(t *testing.T) {
	cases := [][]byte{
		[]byte("    description \"MINOR: not an error\"\r\n"),
	}
	testutils.ExprTesterFalse(t, cases, errorExpression)
}

func TestPager(t *testing.T) {
	cases := [][]byte{
		[]byte("\r\nPress any key to continue (Q to quit)"),
	}
	testutils.ExprTester(t, cases, pagerExpression)
}

func TestQuestion(t *testing.T) {
	cases := [][]byte{
		[]byte("\r\nDiscard uncommitted changes? [y/n]: "),
		[]byte("Are you sure? [yes/no] "),
	}
	testutils.ExprTester(t, cases, questionExpression)
}
