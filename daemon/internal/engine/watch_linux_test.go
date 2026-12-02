// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
	"golang.org/x/sys/unix"
)

const (
	testLogind   = ":1.42"
	testIntruder = ":1.99"
)

func sleepSignal(sender string, path dbus.ObjectPath, body ...any) *dbus.Signal {
	return &dbus.Signal{Sender: sender, Path: path, Name: login1Manager + ".PrepareForSleep", Body: body}
}

func ownerChanged(sender string, path dbus.ObjectPath, body ...any) *dbus.Signal {
	return &dbus.Signal{Sender: sender, Path: path, Name: busName + ".NameOwnerChanged", Body: body}
}

func TestResumeSignal(t *testing.T) {
	cases := []struct {
		name   string
		signal *dbus.Signal
		owner  string
		want   bool
	}{
		{"resume from logind", sleepSignal(testLogind, login1Path, false), testLogind, true},
		{"suspend from logind", sleepSignal(testLogind, login1Path, true), testLogind, false},
		{"resume from another connection", sleepSignal(testIntruder, login1Path, false), testLogind, false},
		{"well-known name as sender", sleepSignal(login1Name, login1Path, false), testLogind, false},
		{"no sender while logind is away", sleepSignal("", login1Path, false), "", false},
		{"resume while logind is away", sleepSignal(testLogind, login1Path, false), "", false},
		{"other path", sleepSignal(testLogind, "/org/freedesktop/login1/session/self", false), testLogind, false},
		{"other member", &dbus.Signal{Sender: testLogind, Path: login1Path, Name: login1Manager + ".PrepareForShutdown", Body: []any{false}}, testLogind, false},
		{"other interface", &dbus.Signal{Sender: testLogind, Path: login1Path, Name: "org.example.Manager.PrepareForSleep", Body: []any{false}}, testLogind, false},
		{"no argument", sleepSignal(testLogind, login1Path), testLogind, false},
		{"two arguments", sleepSignal(testLogind, login1Path, false, false), testLogind, false},
		{"string argument", sleepSignal(testLogind, login1Path, "false"), testLogind, false},
		{"variant argument", sleepSignal(testLogind, login1Path, dbus.MakeVariant(false)), testLogind, false},
		{"no signal", nil, testLogind, false},
	}
	for _, c := range cases {
		if got := resumeSignal(c.signal, c.owner); got != c.want {
			t.Errorf("%s: resumeSignal = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestLogin1OwnerChange(t *testing.T) {
	cases := []struct {
		name    string
		signal  *dbus.Signal
		owner   string
		changed bool
	}{
		{"logind starts", ownerChanged(busName, busPath, login1Name, "", testLogind), testLogind, true},
		{"logind stops", ownerChanged(busName, busPath, login1Name, testLogind, ""), "", true},
		{"other name", ownerChanged(busName, busPath, "org.example.Other", "", testIntruder), "", false},
		{"sent by another connection", ownerChanged(testIntruder, busPath, login1Name, testLogind, testIntruder), "", false},
		{"other path", ownerChanged(busName, "/", login1Name, testLogind, testIntruder), "", false},
		{"short body", ownerChanged(busName, busPath, login1Name, testLogind), "", false},
		{"wrong types", ownerChanged(busName, busPath, login1Name, testLogind, uint32(7)), "", false},
		{"sleep signal", sleepSignal(busName, busPath, false), "", false},
		{"no signal", nil, "", false},
	}
	for _, c := range cases {
		owner, changed := login1OwnerChange(c.signal)
		if owner != c.owner || changed != c.changed {
			t.Errorf("%s: login1OwnerChange = %q, %v, want %q, %v", c.name, owner, changed, c.owner, c.changed)
		}
	}
}

// runFollowSleep feeds signals to followSleep, closes the channel and
// returns what followSleep published and returned.
func runFollowSleep(t *testing.T, owner string, signals ...*dbus.Signal) ([]string, error) {
	t.Helper()
	ch := make(chan *dbus.Signal, len(signals))
	for _, signal := range signals {
		ch <- signal
	}
	close(ch)
	var published []string
	done := make(chan error, 1)
	go func() {
		done <- followSleep(context.Background(), ch, owner, func(event string) { published = append(published, event) })
	}()
	select {
	case err := <-done:
		return published, err
	case <-time.After(5 * time.Second):
		t.Fatal("followSleep did not return after its channel was closed")
		return nil, nil
	}
}

func TestFollowSleepReturnsWhenTheConnectionCloses(t *testing.T) {
	published, err := runFollowSleep(t, testLogind)
	if !errors.Is(err, errSleepWatchClosed) {
		t.Fatalf("followSleep = %v, want %v", err, errSleepWatchClosed)
	}
	if len(published) != 0 {
		t.Fatalf("published %v", published)
	}
}

func TestFollowSleepStopsWithItsContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- followSleep(ctx, make(chan *dbus.Signal), testLogind, func(string) {})
	}()
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("followSleep = %v, want %v", err, context.Canceled)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("followSleep did not return after its context ended")
	}
}

func TestFollowSleepFollowsLogindAcrossRestarts(t *testing.T) {
	const restarted = ":1.43"
	published, err := runFollowSleep(t, testLogind,
		sleepSignal(testLogind, login1Path, true),
		sleepSignal(testLogind, login1Path, false), // published
		sleepSignal(testIntruder, login1Path, false),
		// Only the bus may move the name.
		ownerChanged(testIntruder, busPath, login1Name, testLogind, testIntruder),
		sleepSignal(testIntruder, login1Path, false),
		// logind stops: nothing is trusted until it is back.
		ownerChanged(busName, busPath, login1Name, testLogind, ""),
		sleepSignal(testLogind, login1Path, false),
		sleepSignal("", login1Path, false),
		// logind starts again under a new unique name.
		ownerChanged(busName, busPath, login1Name, "", restarted),
		sleepSignal(testLogind, login1Path, false),
		sleepSignal(restarted, "/", false),
		sleepSignal(restarted, login1Path, false), // published
	)
	if !errors.Is(err, errSleepWatchClosed) {
		t.Fatalf("followSleep = %v, want %v", err, errSleepWatchClosed)
	}
	if len(published) != 2 || published[0] != "systemResumed" || published[1] != "systemResumed" {
		t.Fatalf("published %v, want two systemResumed", published)
	}
}

func TestFollowSleepWaitsForLogindToStart(t *testing.T) {
	published, _ := runFollowSleep(t, "",
		sleepSignal(testLogind, login1Path, false),
		ownerChanged(busName, busPath, login1Name, "", testLogind),
		sleepSignal(testLogind, login1Path, false), // published
	)
	if len(published) != 1 {
		t.Fatalf("published %v, want one systemResumed", published)
	}
}

// roundTrip returns once the bus has routed every message conn sent before.
func roundTrip(t *testing.T, conn *dbus.Conn) {
	t.Helper()
	var id string
	if err := conn.BusObject().Call(busName+".GetId", 0).Store(&id); err != nil {
		t.Fatal(err)
	}
}

// sendLogindSignal sends member(false) of the logind manager on the logind
// path from conn, to destination alone or, when destination is "", to every
// connection whose match rules accept it; any program on a bus may do
// either. It returns once the bus has routed the signal.
func sendLogindSignal(t *testing.T, conn *dbus.Conn, destination, member string) {
	t.Helper()
	msg := &dbus.Message{
		Type: dbus.TypeSignal,
		Headers: map[dbus.HeaderField]dbus.Variant{
			dbus.FieldPath:      dbus.MakeVariant(login1Path),
			dbus.FieldInterface: dbus.MakeVariant(login1Manager),
			dbus.FieldMember:    dbus.MakeVariant(member),
			dbus.FieldSignature: dbus.MakeVariant(dbus.SignatureOf(false)),
		},
		Body: []any{false},
	}
	if destination != "" {
		msg.Headers[dbus.FieldDestination] = dbus.MakeVariant(destination)
	}
	if call := conn.Send(msg, nil); call.Err != nil {
		t.Fatal(call.Err)
	}
	roundTrip(t, conn)
}

// sendUndecodable sends destination a signal that nests variants one level
// deeper than godbus decodes; godbus then closes the connection that gets
// it. The bus forwards it, and any program on the bus may send it.
func sendUndecodable(t *testing.T, conn *dbus.Conn, destination string) {
	t.Helper()
	nested := dbus.MakeVariant([]byte{})
	for range 63 {
		nested = dbus.MakeVariant(nested)
	}
	msg := &dbus.Message{
		Type: dbus.TypeSignal,
		Headers: map[dbus.HeaderField]dbus.Variant{
			dbus.FieldPath:        dbus.MakeVariant(dbus.ObjectPath("/")),
			dbus.FieldInterface:   dbus.MakeVariant("org.example.Probe"),
			dbus.FieldMember:      dbus.MakeVariant("Probe"),
			dbus.FieldDestination: dbus.MakeVariant(destination),
			dbus.FieldSignature:   dbus.MakeVariant(dbus.SignatureOf(nested)),
		},
		Body: []any{nested},
	}
	if call := conn.Send(msg, nil); call.Err != nil {
		t.Fatal(call.Err)
	}
	roundTrip(t, conn)
}

// waitNameGone waits until the bus forgets name, the connection having
// closed.
func waitNameGone(t *testing.T, conn *dbus.Conn, name string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		var has bool
		if err := conn.BusObject().Call(busName+".NameHasOwner", 0, name).Store(&has); err != nil {
			t.Fatal(err)
		}
		if !has {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s is still connected", name)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// testBusConfig makes a bus that routes like the system bus but lets the
// test own org.freedesktop.login1.
const testBusConfig = `<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>session</type>
  <listen>unix:path=%s</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <allow send_destination="*" eavesdrop="true"/>
    <allow eavesdrop="true"/>
    <allow own="*"/>
  </policy>
</busconfig>
`

// testBus is a dbus-daemon of the test's own, standing in for the system
// bus. It listens on dir/bus, so a new one started in the same dir has the
// same address.
type testBus struct {
	address  string
	cmd      *exec.Cmd
	stderr   bytes.Buffer
	stopOnce sync.Once
}

func startTestBus(t *testing.T, dir string) *testBus {
	t.Helper()
	config := filepath.Join(dir, "bus.conf")
	socket := filepath.Join(dir, "bus")
	_ = os.Remove(socket)
	if err := os.WriteFile(config, fmt.Appendf(nil, testBusConfig, socket), 0o600); err != nil {
		t.Fatal(err)
	}
	bus := &testBus{cmd: exec.Command("dbus-daemon", "--nofork", "--print-address", "--config-file="+config)}
	bus.cmd.Stderr = &bus.stderr
	stdout, err := bus.cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := bus.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(bus.stop)
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil {
		bus.stop()
		t.Fatalf("dbus-daemon did not start: %v: %s", err, bus.stderr.String())
	}
	bus.address = strings.TrimSpace(line)
	return bus
}

func (b *testBus) stop() {
	b.stopOnce.Do(func() {
		_ = b.cmd.Process.Kill()
		_ = b.cmd.Wait()
	})
}

func connectTestBus(t *testing.T, bus *testBus) *dbus.Conn {
	t.Helper()
	conn, err := dbus.Connect(bus.address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

func takeLogindName(t *testing.T, conn *dbus.Conn) {
	t.Helper()
	reply, err := conn.RequestName(login1Name, dbus.NameFlagDoNotQueue)
	if err != nil || reply != dbus.RequestNameReplyPrimaryOwner {
		t.Fatalf("RequestName(%s) = %v, %v", login1Name, reply, err)
	}
}

// otherConnections returns the unique names on the bus of the connections
// that are not among conns: the sleep watch.
func otherConnections(t *testing.T, conns ...*dbus.Conn) []string {
	t.Helper()
	var names []string
	if err := conns[0].BusObject().Call(busName+".ListNames", 0).Store(&names); err != nil {
		t.Fatal(err)
	}
	ours := map[string]bool{}
	for _, conn := range conns {
		ours[conn.Names()[0]] = true
	}
	var others []string
	for _, name := range names {
		if strings.HasPrefix(name, ":") && !ours[name] {
			others = append(others, name)
		}
	}
	if len(others) == 0 {
		t.Fatal("the sleep watch is not on the bus")
	}
	return others
}

// drainEvents discards events until none has come for a while.
func drainEvents(events <-chan string) {
	for {
		select {
		case <-events:
		case <-time.After(500 * time.Millisecond):
			return
		}
	}
}

// resumeUntilSeen has logind announce resumes until the watch, which
// subscribes in its own time, publishes one; then it lets the
// announcements still on their way arrive.
func resumeUntilSeen(t *testing.T, logind *dbus.Conn, events <-chan string) {
	t.Helper()
	deadline := time.After(15 * time.Second)
	for {
		sendLogindSignal(t, logind, "", "PrepareForSleep")
		select {
		case <-events:
			drainEvents(events)
			return
		case <-deadline:
			t.Fatal("the sleep watch never published systemResumed")
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// expectEvents waits for want events, then checks that no other comes.
func expectEvents(t *testing.T, events <-chan string, want int) {
	t.Helper()
	for i := range want {
		select {
		case event := <-events:
			if event != "systemResumed" {
				t.Fatalf("event %q", event)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%d of %d systemResumed events", i, want)
		}
	}
	select {
	case event := <-events:
		t.Fatalf("one event too many: %q", event)
	case <-time.After(500 * time.Millisecond):
	}
}

// signalsUntilMarker reads the signals of watch until a PrepareForShutdown
// from marker arrives, and returns them, but for those the bus sends about
// the names of the watch itself. The bus keeps the order in which it routes
// messages, so the marker comes after everything routed before it.
func signalsUntilMarker(t *testing.T, watch *sleepWatch, marker string) []*dbus.Signal {
	t.Helper()
	var received []*dbus.Signal
	for {
		select {
		case signal, ok := <-watch.signals:
			if !ok {
				t.Fatal("the connection closed")
			}
			if signal.Sender == busName && (signal.Name == busName+".NameAcquired" || signal.Name == busName+".NameLost") {
				continue
			}
			received = append(received, signal)
			if signal.Sender == marker && signal.Name == login1Manager+".PrepareForShutdown" {
				return received
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("the marker sent to the watch did not arrive; received:%s", describe(received))
		}
	}
}

func describe(signals []*dbus.Signal) string {
	var b strings.Builder
	for _, signal := range signals {
		fmt.Fprintf(&b, "\n  %s from %s on %s: %v", signal.Name, signal.Sender, signal.Path, signal.Body)
	}
	return b.String()
}

func cpuTime(t *testing.T) time.Duration {
	t.Helper()
	var usage unix.Rusage
	if err := unix.Getrusage(unix.RUSAGE_SELF, &usage); err != nil {
		t.Fatal(err)
	}
	return time.Duration(usage.Utime.Nano() + usage.Stime.Nano())
}

// TestSleepWatchOnATestBus runs the sleep watch against a dbus-daemon of
// its own: only logind is believed, across a restart of logind, and the
// watch comes back after an undecodable message closes its connection and,
// without spinning meanwhile, after the bus restarts.
func TestSleepWatchOnATestBus(t *testing.T) {
	if _, err := exec.LookPath("dbus-daemon"); err != nil {
		t.Skip("dbus-daemon is not installed")
	}
	dir := t.TempDir()
	bus := startTestBus(t, dir)
	t.Setenv("DBUS_SYSTEM_BUS_ADDRESS", bus.address)

	events := make(chan string, 1024)
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		runSleepWatch(ctx, func(event string) { events <- event })
	}()
	// Stop the watch before the environment is restored, even on failure.
	t.Cleanup(func() {
		cancel()
		select {
		case <-stopped:
		case <-time.After(5 * time.Second):
		}
	})

	// The watch may subscribe before or after logind takes its name.
	logind := connectTestBus(t, bus)
	takeLogindName(t, logind)
	resumeUntilSeen(t, logind, events)

	// Another connection broadcasts a resume, and sends one straight to the
	// watch: neither counts.
	intruder := connectTestBus(t, bus)
	sendLogindSignal(t, intruder, "", "PrepareForSleep")
	for _, watch := range otherConnections(t, logind, intruder) {
		sendLogindSignal(t, intruder, watch, "PrepareForSleep")
	}
	expectEvents(t, events, 0)
	sendLogindSignal(t, logind, "", "PrepareForSleep")
	expectEvents(t, events, 1)

	// logind restarts: the old connection gives up the name, a new one
	// takes it. The old one is no longer believed, the new one is.
	if _, err := logind.ReleaseName(login1Name); err != nil {
		t.Fatal(err)
	}
	restarted := connectTestBus(t, bus)
	takeLogindName(t, restarted)
	sendLogindSignal(t, logind, "", "PrepareForSleep")
	for _, watch := range otherConnections(t, logind, intruder, restarted) {
		sendLogindSignal(t, logind, watch, "PrepareForSleep")
	}
	expectEvents(t, events, 0)
	sendLogindSignal(t, restarted, "", "PrepareForSleep")
	expectEvents(t, events, 1)

	// A message that godbus cannot decode closes the connection of the
	// watch, and of the watch alone: it connects again.
	for _, watch := range otherConnections(t, logind, intruder, restarted) {
		sendUndecodable(t, intruder, watch)
		waitNameGone(t, intruder, watch)
	}
	resumeUntilSeen(t, restarted, events)

	// The bus goes away: the watch's channel closes, and the watch must
	// wait to reconnect instead of spinning.
	before := cpuTime(t)
	bus.stop()
	time.Sleep(1500 * time.Millisecond)
	if spent := cpuTime(t) - before; spent > 500*time.Millisecond {
		t.Errorf("%v of CPU used in 1.5 s while the bus was down", spent)
	}
	bus = startTestBus(t, dir)
	logind = connectTestBus(t, bus)
	takeLogindName(t, logind)
	resumeUntilSeen(t, logind, events)

	cancel()
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("the sleep watch still runs 5 s after its context ended")
	}
}

// TestSleepWatchSubscriptionOnATestBus checks what reaches the connection
// of the watch: its match rules keep away the broadcasts of other programs
// and the changes of owner of other names, but not a signal sent straight
// to it, which followSleep then turns down.
func TestSleepWatchSubscriptionOnATestBus(t *testing.T) {
	if _, err := exec.LookPath("dbus-daemon"); err != nil {
		t.Skip("dbus-daemon is not installed")
	}
	bus := startTestBus(t, t.TempDir())
	t.Setenv("DBUS_SYSTEM_BUS_ADDRESS", bus.address)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	watch, err := openSleepWatch(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer watch.conn.Close()
	if watch.owner != "" {
		t.Fatalf("logind owner %q before it started", watch.owner)
	}
	target := watch.conn.Names()[0]
	intruder := connectTestBus(t, bus)
	logind := connectTestBus(t, bus)

	sendLogindSignal(t, intruder, "", "PrepareForSleep")
	if reply, err := intruder.RequestName("org.example.Other", dbus.NameFlagDoNotQueue); err != nil || reply != dbus.RequestNameReplyPrimaryOwner {
		t.Fatalf("RequestName(org.example.Other) = %v, %v", reply, err)
	}
	sendLogindSignal(t, intruder, target, "PrepareForSleep")
	takeLogindName(t, logind)
	sendLogindSignal(t, logind, "", "PrepareForSleep")
	sendLogindSignal(t, intruder, target, "PrepareForShutdown")

	received := signalsUntilMarker(t, watch, intruder.Names()[0])
	want := []struct{ sender, name string }{
		{intruder.Names()[0], login1Manager + ".PrepareForSleep"},
		{busName, busName + ".NameOwnerChanged"},
		{logind.Names()[0], login1Manager + ".PrepareForSleep"},
		{intruder.Names()[0], login1Manager + ".PrepareForShutdown"},
	}
	if len(received) != len(want) {
		t.Fatalf("received:%s", describe(received))
	}
	for i, w := range want {
		if received[i].Sender != w.sender || received[i].Name != w.name {
			t.Fatalf("received:%s", describe(received))
		}
	}
	published, err := runFollowSleep(t, watch.owner, received...)
	if !errors.Is(err, errSleepWatchClosed) || len(published) != 1 {
		t.Fatalf("followSleep published %v and returned %v, want the resume of logind alone", published, err)
	}
}

// TestSleepWatchIgnoresSignalsForgedOnTheSystemBus subscribes on the real
// system bus and has another connection send a resume straight to the
// watch, past its match rules. Set FUZEVPN_TEST_BROADCAST_SLEEP=1 to also
// broadcast a forged resume, which every program on the bus then sees.
func TestSleepWatchIgnoresSignalsForgedOnTheSystemBus(t *testing.T) {
	intruder, err := dbus.ConnectSystemBus()
	if err != nil {
		t.Skipf("no system bus: %v", err)
	}
	defer intruder.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	watch, err := openSleepWatch(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer watch.conn.Close()
	t.Logf("org.freedesktop.login1 is owned by %q", watch.owner)

	if os.Getenv("FUZEVPN_TEST_BROADCAST_SLEEP") == "1" {
		sendLogindSignal(t, intruder, "", "PrepareForSleep")
	}
	target := watch.conn.Names()[0]
	sendLogindSignal(t, intruder, target, "PrepareForSleep")
	sendLogindSignal(t, intruder, target, "PrepareForShutdown")

	var forged []*dbus.Signal
	for _, signal := range signalsUntilMarker(t, watch, intruder.Names()[0]) {
		if signal.Sender == intruder.Names()[0] {
			forged = append(forged, signal)
		}
	}
	// The broadcast must not have passed the match rules; the signal sent
	// to the watch did, and the sender check must turn it down.
	if len(forged) != 2 || forged[0].Name != login1Manager+".PrepareForSleep" {
		t.Fatalf("received from the intruder, instead of the direct resume and the marker:%s", describe(forged))
	}
	if resumeSignal(forged[0], watch.owner) {
		t.Fatalf("resume forged by %s accepted", forged[0].Sender)
	}

	// Once the connection closes, the loop returns instead of spinning on
	// the closed channel.
	watch.conn.Close()
	published := make(chan string, 64)
	done := make(chan error, 1)
	go func() {
		done <- followSleep(ctx, watch.signals, watch.owner, func(event string) { published <- event })
	}()
	select {
	case err := <-done:
		if !errors.Is(err, errSleepWatchClosed) {
			t.Fatalf("followSleep = %v, want %v", err, errSleepWatchClosed)
		}
		if len(published) != 0 {
			t.Fatalf("published %q", <-published)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("followSleep did not return after the connection closed")
	}
}
