// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestInstallRejectsOperands(t *testing.T) {
	if os.Getenv("FWPREP_INSTALL_HELPER") == "1" {
		if err := install(flag.Args()); err != nil {
			t.Fatal(err)
		}
		return
	}

	for _, extra := range [][]string{{"unexpected", "-keep"}, {"--", "unexpected"}} {
		t.Run(strings.Join(extra, " "), func(t *testing.T) {
			root := t.TempDir()
			sentinel := filepath.Join(root, "sentinel")
			if err := os.WriteFile(sentinel, []byte("intact"), 0600); err != nil {
				t.Fatal(err)
			}
			args := []string{"-test.run=^TestInstallRejectsOperands$", "--",
				"-firmware", t.TempDir(), "-root", root, "-ikernel", filepath.Join(root, "ikernel")}
			cmd := exec.Command(os.Args[0], append(args, extra...)...)
			cmd.Env = append(os.Environ(), "FWPREP_INSTALL_HELPER=1")
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			stdout, err := cmd.Output()
			if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() != 2 || !strings.Contains(stderr.String(), "usage: fwprep install") {
				t.Errorf("want usage and exit 2, got %v, stderr %q", err, stderr.String())
			}
			if len(stdout) != 0 {
				t.Errorf("unexpected install output: %q", stdout)
			}
			if got, err := os.ReadFile(sentinel); err != nil || string(got) != "intact" {
				t.Errorf("install changed root: sentinel = %q, err = %v", got, err)
			}
		})
	}
}
