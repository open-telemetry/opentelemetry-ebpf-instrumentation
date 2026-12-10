// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package scripts

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestJavaAgentPlaceholderGuard(t *testing.T) {
	const agentPath = "pkg/internal/java/embedded/obi-java-agent.jar"
	const placeholder = "OBI_JAVA_AGENT_PLACEHOLDER"
	const jar = "PK\x03\x04generated agent"
	root, err := filepath.Abs("..")
	require.NoError(t, err)
	makefile, err := os.ReadFile(filepath.Join(root, "Makefile"))
	require.NoError(t, err)

	for _, tc := range []struct {
		name    string
		staged  string
		working string
		missing bool
		wantErr bool
	}{
		{name: "placeholder", staged: placeholder, working: placeholder},
		{name: "local build", staged: placeholder, working: jar},
		{name: "staged JAR", staged: jar, working: jar, wantErr: true},
		{name: "staged JAR hidden by local placeholder", staged: jar, working: placeholder, wantErr: true},
		{name: "extra content", staged: placeholder + "\n" + jar, working: placeholder, wantErr: true},
		{name: "empty staged file", working: placeholder, wantErr: true},
		{name: "missing staged file", working: placeholder, missing: true, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			run := func(command string, args ...string) ([]byte, error) {
				cmd := exec.Command(command, args...)
				cmd.Dir = dir
				return cmd.CombinedOutput()
			}
			out, err := run("git", "init", "-q")
			require.NoError(t, err, "%s", out)
			require.NoError(t, os.MkdirAll(filepath.Join(dir, filepath.Dir(agentPath)), 0o755))
			require.NoError(t, os.MkdirAll(filepath.Join(dir, "bpf/bpfcore"), 0o755))
			require.NoError(t, os.WriteFile(filepath.Join(dir, "Makefile"), makefile, 0o644))
			require.NoError(t, os.WriteFile(filepath.Join(dir, "pkg/internal/java/.java-version"), []byte("17\n"), 0o644))
			if !tc.missing {
				require.NoError(t, os.WriteFile(filepath.Join(dir, agentPath), []byte(tc.staged), 0o644))
				out, err = run("git", "add", "--", agentPath)
				require.NoError(t, err, "%s", out)
			}
			require.NoError(t, os.WriteFile(filepath.Join(dir, agentPath), []byte(tc.working), 0o644))

			out, err = run("make", "--no-print-directory", "check-java-agent-placeholder")
			if tc.wantErr {
				require.Error(t, err, "%s", out)
				require.Contains(t, string(out), "Commit only the text placeholder")
				out, err = run("make", "--no-print-directory", "verify")
				require.Error(t, err, "%s", out)
				require.Contains(t, string(out), "Commit only the text placeholder")
				out, err = run("bash", filepath.Join(root, "hooks/pre-commit"))
				require.Error(t, err, "%s", out)
				require.Contains(t, string(out), "Commit only the text placeholder")
			} else {
				require.NoError(t, err, "%s", out)
			}
		})
	}
}
