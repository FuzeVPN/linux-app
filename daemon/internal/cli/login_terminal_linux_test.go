// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"fmt"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// On a terminal the password is asked for, and read from it.
func TestPasswordPromptOnATerminal(t *testing.T) {
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("no pseudo-terminal here: %v", err)
	}
	defer master.Close()
	number, err := unix.IoctlGetInt(int(master.Fd()), unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.IoctlSetPointerInt(int(master.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	terminal, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", number), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer terminal.Close()
	previous := os.Stdin
	os.Stdin = terminal
	defer func() { os.Stdin = previous }()

	service, daemon := startService(t, nil)
	signInAPI(t)
	app, _, _ := testApp(daemon)
	said := &syncBuffer{}
	app.Out, app.Err = said, said
	done := make(chan int, 1)
	go func() { done <- app.Run([]string{"login", "--email", "me@example.com"}) }()
	said.waitFor(t, "Password: ")
	if _, err := master.WriteString("correct horse\n"); err != nil {
		t.Fatal(err)
	}
	select {
	case code := <-done:
		if token, _ := service.get("access_token"); code != 0 || token != accessNew {
			t.Fatalf("exit %d, stored %q, %q", code, token, said.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the command still reads the terminal")
	}
}
