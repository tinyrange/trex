package lab

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/tinyrange/trex/channel"
)

func TestSerialAwaitFindsPatternSplitAcrossOutput(t *testing.T) {
	guest, host, err := channel.NewMemoryPair(1 << 16)
	if err != nil {
		t.Fatal(err)
	}
	serial := &serialConsole{link: host, changed: make(chan struct{})}
	go serial.read()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	found := make(chan bool, 1)
	go func() { found <- serial.await(ctx, []string{"never", "fedora login:"}) }()
	for _, part := range []string{"Starting LightDM...\r\nfedora lo", "gin: "} {
		if err := channel.WriteAll(guest, []byte(part)); err != nil {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !<-found {
		t.Fatal("readiness text was not seen")
	}
}

type textTerminal string

func (t textTerminal) Text() string { return string(t) }
func (textTerminal) Output(context.Context, uint64) ([]byte, uint64, error) {
	return nil, 0, nil
}
func (textTerminal) Input(context.Context, string) error { return nil }

func TestActivityIsLatestConsoleLine(t *testing.T) {
	surfaces := []Surface{{ID: "serial", Kind: "terminal", Terminal: textTerminal("[  OK  ] Started \x1b[0;1;39mlightdm.service\x1b[0m\r\n\x1b]3008;start=x\x1b\\\r\n\r\n")}}
	if got := activity(surfaces); got != "[  OK  ] Started lightdm.service" {
		t.Fatalf("activity = %q", got)
	}
}

func TestLogTimesFollowEntries(t *testing.T) {
	m := &Manager{nodeViews: map[string]NodeView{}, active: Blank()}
	total := nodeLogEntries + 30
	for i := 0; i < total; i++ {
		m.appendLog("n", fmt.Sprintf("entry %d", i))
	}
	m.appendLog("n", strings.Repeat("é", nodeLogLine))
	info := m.nodeViews["n"]
	if len(info.Log) != nodeLogEntries || len(info.LogTimes) != nodeLogEntries {
		t.Fatalf("log %d entries, %d times", len(info.Log), len(info.LogTimes))
	}
	for i := 1; i < len(info.LogTimes); i++ {
		if info.LogTimes[i].Before(info.LogTimes[i-1]) || info.LogTimes[i].IsZero() {
			t.Fatalf("time %d out of order", i)
		}
	}
	entries, ok := m.Log("n")
	if !ok || len(entries) != nodeLogEntries || entries[0].Text != "entry 31" || entries[0].Time.IsZero() {
		t.Fatalf("retained log starts %+v (%d entries)", entries[:1], len(entries))
	}
	long := entries[len(entries)-1].Text
	if !utf8.ValidString(long) || !strings.HasSuffix(long, logTrimmedEntry) || len(long) > nodeLogLine+len(logTrimmedEntry) {
		t.Fatalf("long entry kept %d bytes, valid %v", len(long), utf8.ValidString(long))
	}
	if _, ok := m.Log("absent"); ok {
		t.Fatal("log of an unknown node")
	}
	// The polled view carries only the recent tail, with matching times.
	view := m.View().Nodes["n"]
	if len(view.Log) != viewLogEntries || len(view.LogTimes) != viewLogEntries || view.Log[viewLogEntries-1] != long {
		t.Fatalf("view log %d entries, %d times", len(view.Log), len(view.LogTimes))
	}
}
