// Package flowrootlib is a library with no main: golem must compute the
// per-slice reachability verdict from its exported API.
package flowrootlib

import (
	"fmt"
	"os/exec"
)

// Exec is the library's public API.
func Exec(cmd string) {
	out, _ := exec.Command("sh", "-c", cmd).Output()
	fmt.Println(string(out))
}
