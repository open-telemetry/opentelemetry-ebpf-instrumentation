// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package javaagent

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/internal/config/dynamicspan"
	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	"go.opentelemetry.io/obi/pkg/appolly/discover/exec"
	"go.opentelemetry.io/obi/pkg/config"
	"go.opentelemetry.io/obi/pkg/ebpf"
	ebpfcommon "go.opentelemetry.io/obi/pkg/ebpf/common"
	"go.opentelemetry.io/obi/pkg/export"
	"go.opentelemetry.io/obi/pkg/internal/jvmtools/jvm"
	"go.opentelemetry.io/obi/pkg/internal/procs"
	"go.opentelemetry.io/obi/pkg/obi"
)

func TestRunIfCurrentAttachHoldsLockWhileRunningAction(t *testing.T) {
	injector := &JavaInjector{}
	attachID := injector.nextAttachID()

	actionStarted := make(chan struct{})
	finishAction := make(chan struct{})
	actionDone := make(chan error, 1)
	go func() {
		actionDone <- injector.runIfCurrentAttach(attachID, func() error {
			close(actionStarted)
			<-finishAction
			return nil
		})
	}()

	<-actionStarted
	lockWasAvailable := injector.mu.TryLock()
	if lockWasAvailable {
		injector.mu.Unlock()
	}

	nextAttachID := make(chan int64, 1)
	go func() {
		nextAttachID <- injector.nextAttachID()
	}()

	close(finishAction)
	require.NoError(t, <-actionDone)
	require.Equal(t, int64(2), <-nextAttachID)
	require.False(t, lockWasAvailable)

	actionRan := false
	require.NoError(t, injector.runIfCurrentAttach(attachID, func() error {
		actionRan = true
		return nil
	}))
	require.False(t, actionRan)
}

func TestJavaInjector_CopyAgent(t *testing.T) {
	oldJavaAgentBytes := embeddedJavaAgentBytes
	embeddedJavaAgentBytes = []byte("test agent content")
	t.Cleanup(func() {
		embeddedJavaAgentBytes = oldJavaAgentBytes
	})

	tests := []struct {
		name          string
		setupTempDir  func(t *testing.T, pid app.PID) string
		envVars       map[string]string
		pid           app.PID
		expectError   bool
		errorContains string
		verifyFile    bool
	}{
		{
			name: "successful copy to /tmp",
			setupTempDir: func(t *testing.T, _ app.PID) string {
				tmpDir := t.TempDir()
				procRoot := filepath.Join(tmpDir, "proc", "root")
				require.NoError(t, os.MkdirAll(filepath.Join(procRoot, "tmp"), 0o755))
				return tmpDir
			},
			envVars:     map[string]string{},
			pid:         1000,
			expectError: false,
			verifyFile:  true,
		},
		{
			name: "successful copy to TMPDIR from env",
			setupTempDir: func(t *testing.T, _ app.PID) string {
				tmpDir := t.TempDir()
				procRoot := filepath.Join(tmpDir, "proc", "root")
				customTmpDir := filepath.Join(procRoot, "custom", "tmp")
				require.NoError(t, os.MkdirAll(customTmpDir, 0o755))
				return tmpDir
			},
			envVars: map[string]string{
				"TMPDIR": "/custom/tmp",
			},
			pid:         1000,
			expectError: false,
			verifyFile:  true,
		},
		{
			name: "TMPDIR absolute path outside process root is ignored",
			setupTempDir: func(t *testing.T, _ app.PID) string {
				tmpDir := t.TempDir()
				procRoot := filepath.Join(tmpDir, "proc", "root")
				require.NoError(t, os.MkdirAll(filepath.Join(procRoot, "tmp"), 0o755))
				return tmpDir
			},
			envVars: map[string]string{
				"TMPDIR": "/proc/1/root/etc",
			},
			pid:         1000,
			expectError: false,
			verifyFile:  true,
		},
		{
			name: "TMPDIR relative path escape is ignored",
			setupTempDir: func(t *testing.T, _ app.PID) string {
				tmpDir := t.TempDir()
				procRoot := filepath.Join(tmpDir, "proc", "root")
				require.NoError(t, os.MkdirAll(filepath.Join(procRoot, "tmp"), 0o755))
				return tmpDir
			},
			envVars: map[string]string{
				"TMPDIR": "../../../etc",
			},
			pid:         1000,
			expectError: false,
			verifyFile:  true,
		},
		{
			name: "fallback to /var/tmp when /tmp not available",
			setupTempDir: func(t *testing.T, _ app.PID) string {
				tmpDir := t.TempDir()
				procRoot := filepath.Join(tmpDir, "proc", "root")
				require.NoError(t, os.MkdirAll(filepath.Join(procRoot, "var", "tmp"), 0o755))
				return tmpDir
			},
			envVars:     map[string]string{},
			pid:         1000,
			expectError: false,
			verifyFile:  true,
		},
		{
			name: "error when no temp directory available",
			setupTempDir: func(t *testing.T, _ app.PID) string {
				tmpDir := t.TempDir()
				procRoot := filepath.Join(tmpDir, "proc", "root")
				require.NoError(t, os.MkdirAll(procRoot, 0o755))
				return tmpDir
			},
			envVars:       map[string]string{},
			pid:           1000,
			expectError:   true,
			errorContains: "error accessing temp directory",
			verifyFile:    false,
		},
		{
			name: "error when target directory not writable",
			setupTempDir: func(t *testing.T, _ app.PID) string {
				if os.Geteuid() == 0 {
					t.Skip("permission checks are not meaningful when running as root")
				}
				tmpDir := t.TempDir()
				procRoot := filepath.Join(tmpDir, "proc", "root")
				tmpPath := filepath.Join(procRoot, "tmp")
				require.NoError(t, os.MkdirAll(tmpPath, 0o755))
				require.NoError(t, os.Chmod(tmpPath, 0o555))
				return tmpDir
			},
			envVars:     map[string]string{},
			pid:         1000,
			expectError: true,
			// dirOK rejects non-writable directories, so the failure surfaces
			// from findTempDir before copyAgent attempts to create the file
			errorContains: "couldn't find suitable temp directory",
			verifyFile:    false,
		},
		{
			name: "agent content correctly copied",
			setupTempDir: func(t *testing.T, _ app.PID) string {
				tmpDir := t.TempDir()
				procRoot := filepath.Join(tmpDir, "proc", "root")
				require.NoError(t, os.MkdirAll(filepath.Join(procRoot, "tmp"), 0o755))
				return tmpDir
			},
			envVars:     map[string]string{},
			pid:         1000,
			expectError: false,
			verifyFile:  true,
		},
		{
			name: "copy does not follow existing symlink target",
			setupTempDir: func(t *testing.T, _ app.PID) string {
				tmpDir := t.TempDir()
				procRoot := filepath.Join(tmpDir, "proc", "root")
				targetDir := filepath.Join(procRoot, "tmp")
				require.NoError(t, os.MkdirAll(targetDir, 0o755))

				victim := filepath.Join(tmpDir, "victim")
				require.NoError(t, os.WriteFile(victim, []byte("do not overwrite"), 0o644))
				require.NoError(t, os.Symlink(victim, filepath.Join(targetDir, ObiJavaAgentFileName)))
				return tmpDir
			},
			envVars:     map[string]string{},
			pid:         1000,
			expectError: false,
			verifyFile:  true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tmpDir := tt.setupTempDir(t, tt.pid)

			injector := &JavaInjector{
				cfg: &obi.DefaultConfig,
				log: slog.With("component", "javaagent.Injector"),
			}

			root := filepath.Join(tmpDir, "proc", "root")
			resultPath, err := injector.copyAgent(root, tt.pid, tt.envVars["TMPDIR"])

			if tt.expectError {
				require.Error(t, err)
				if tt.errorContains != "" {
					assert.Contains(t, err.Error(), tt.errorContains)
				}
			} else {
				require.NoError(t, err)
				assert.NotEmpty(t, resultPath)

				if tt.verifyFile {
					// Verify the file was created in the host filesystem
					procRoot := filepath.Join(tmpDir, "proc", "root")
					expectedHostPath := filepath.Join(procRoot, strings.TrimPrefix(resultPath, "/"))

					info, err := os.Stat(expectedHostPath)
					require.NoError(t, err)
					assert.False(t, info.IsDir())
					assert.Equal(t, os.FileMode(0o644), info.Mode().Perm())

					// Verify content matches
					originalContent := embeddedJavaAgentBytes
					copiedContent, err := os.ReadFile(expectedHostPath)
					require.NoError(t, err)
					assert.Equal(t, originalContent, copiedContent)

					victimPath := filepath.Join(tmpDir, "victim")
					if _, err := os.Stat(victimPath); err == nil {
						victimContent, readErr := os.ReadFile(victimPath)
						require.NoError(t, readErr)
						assert.Equal(t, []byte("do not overwrite"), victimContent)
					}
				}
			}
		})
	}
}

func TestJavaInjector_FindTempDir(t *testing.T) {
	tests := []struct {
		name        string
		setupDirs   func(t *testing.T, root string)
		envVars     map[string]string
		expectError bool
		expectedDir string
	}{
		{
			name: "prefer TMPDIR from env",
			setupDirs: func(t *testing.T, root string) {
				require.NoError(t, os.MkdirAll(filepath.Join(root, "custom", "tmp"), 0o755))
				require.NoError(t, os.MkdirAll(filepath.Join(root, "tmp"), 0o755))
			},
			envVars: map[string]string{
				"TMPDIR": "/custom/tmp",
			},
			expectError: false,
			expectedDir: "/custom/tmp",
		},
		{
			name: "fallback to /tmp",
			setupDirs: func(t *testing.T, root string) {
				require.NoError(t, os.MkdirAll(filepath.Join(root, "tmp"), 0o755))
			},
			envVars:     map[string]string{},
			expectError: false,
			expectedDir: "/tmp",
		},
		{
			name: "fallback to /var/tmp when /tmp missing",
			setupDirs: func(t *testing.T, root string) {
				require.NoError(t, os.MkdirAll(filepath.Join(root, "var", "tmp"), 0o755))
			},
			envVars:     map[string]string{},
			expectError: false,
			expectedDir: "/var/tmp",
		},
		{
			name: "error when no temp dir available",
			setupDirs: func(t *testing.T, root string) {
				require.NoError(t, os.MkdirAll(root, 0o755))
			},
			envVars:     map[string]string{},
			expectError: true,
		},
		{
			name: "ignore invalid TMPDIR from env",
			setupDirs: func(t *testing.T, root string) {
				require.NoError(t, os.MkdirAll(filepath.Join(root, "tmp"), 0o755))
			},
			envVars: map[string]string{
				"TMPDIR": "/nonexistent",
			},
			expectError: false,
			expectedDir: "/tmp",
		},
		{
			name: "ignore escaping TMPDIR from env",
			setupDirs: func(t *testing.T, root string) {
				require.NoError(t, os.MkdirAll(filepath.Join(root, "tmp"), 0o755))
			},
			envVars: map[string]string{
				"TMPDIR": "/proc/1/root/etc",
			},
			expectError: false,
			expectedDir: "/tmp",
		},
		{
			name: "ignore relative TMPDIR from env",
			setupDirs: func(t *testing.T, root string) {
				require.NoError(t, os.MkdirAll(filepath.Join(root, "tmp"), 0o755))
			},
			envVars: map[string]string{
				"TMPDIR": "../../../etc",
			},
			expectError: false,
			expectedDir: "/tmp",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			tt.setupDirs(t, root)

			injector := &JavaInjector{
				cfg: &obi.Config{},
			}

			tmpDir, err := injector.findTempDir(root, tt.envVars["TMPDIR"])

			if tt.expectError {
				require.Error(t, err)
				assert.Contains(t, err.Error(), "couldn't find suitable temp directory")
			} else {
				require.NoError(t, err)
				assert.Equal(t, tt.expectedDir, tmpDir)
			}
		})
	}
}

func TestDirOK(t *testing.T) {
	tests := []struct {
		name      string
		setupDirs func(t *testing.T) (root string, dir string)
		expected  bool
		// skipAsRoot marks cases whose outcome depends on permission bits,
		// which the kernel ignores for root
		skipAsRoot bool
	}{
		{
			name: "valid directory exists",
			setupDirs: func(t *testing.T) (string, string) {
				root := t.TempDir()
				dir := "/testdir"
				require.NoError(t, os.MkdirAll(filepath.Join(root, strings.TrimPrefix(dir, "/")), 0o755))
				return root, dir
			},
			expected:   true,
			skipAsRoot: false,
		},
		{
			name: "directory does not exist",
			setupDirs: func(t *testing.T) (string, string) {
				root := t.TempDir()
				return root, "/nonexistent"
			},
			expected:   false,
			skipAsRoot: false,
		},
		{
			name: "path is a file not a directory",
			setupDirs: func(t *testing.T) (string, string) {
				root := t.TempDir()
				file := "/testfile"
				require.NoError(t, os.WriteFile(filepath.Join(root, strings.TrimPrefix(file, "/")), []byte("content"), 0o644))
				return root, file
			},
			expected:   false,
			skipAsRoot: false,
		},
		{
			name: "nested directory exists",
			setupDirs: func(t *testing.T) (string, string) {
				root := t.TempDir()
				dir := "/nested/path/dir"
				require.NoError(t, os.MkdirAll(filepath.Join(root, strings.TrimPrefix(dir, "/")), 0o755))
				return root, dir
			},
			expected:   true,
			skipAsRoot: false,
		},
		{
			name: "empty root path",
			setupDirs: func(_ *testing.T) (string, string) {
				return "", "/tmp"
			},
			expected:   false,
			skipAsRoot: false,
		},
		{
			name: "empty dir path",
			setupDirs: func(t *testing.T) (string, string) {
				root := t.TempDir()
				return root, ""
			},
			expected:   false,
			skipAsRoot: false,
		},
		{
			name: "absolute path directory",
			setupDirs: func(t *testing.T) (string, string) {
				root := t.TempDir()
				dir := "/abs/path"
				require.NoError(t, os.MkdirAll(filepath.Join(root, strings.TrimPrefix(dir, "/")), 0o755))
				return root, dir
			},
			expected:   true,
			skipAsRoot: false,
		},
		{
			name: "relative traversal escapes root",
			setupDirs: func(t *testing.T) (string, string) {
				root := t.TempDir()
				return root, "../../../etc"
			},
			expected:   false,
			skipAsRoot: false,
		},
		{
			name: "directory with no permissions",
			setupDirs: func(t *testing.T) (string, string) {
				root := t.TempDir()
				dir := "/noperm"
				dirPath := filepath.Join(root, strings.TrimPrefix(dir, "/"))
				require.NoError(t, os.MkdirAll(dirPath, 0o755))
				require.NoError(t, os.Chmod(dirPath, 0o000))
				t.Cleanup(func() {
					err := os.Chmod(dirPath, 0o755)
					assert.NoError(t, err)
				})
				return root, dir
			},
			expected:   false,
			skipAsRoot: true,
		},
		{
			name: "directory that is not writable",
			setupDirs: func(t *testing.T) (string, string) {
				root := t.TempDir()
				dir := "/readonly"
				dirPath := filepath.Join(root, strings.TrimPrefix(dir, "/"))
				require.NoError(t, os.MkdirAll(dirPath, 0o555))
				t.Cleanup(func() {
					err := os.Chmod(dirPath, 0o755)
					assert.NoError(t, err)
				})
				return root, dir
			},
			expected:   false,
			skipAsRoot: true,
		},
		{
			name: "directory that is not traversable",
			setupDirs: func(t *testing.T) (string, string) {
				root := t.TempDir()
				dir := "/noexec"
				dirPath := filepath.Join(root, strings.TrimPrefix(dir, "/"))
				require.NoError(t, os.MkdirAll(dirPath, 0o644))
				t.Cleanup(func() {
					err := os.Chmod(dirPath, 0o755)
					assert.NoError(t, err)
				})
				return root, dir
			},
			expected:   false,
			skipAsRoot: true,
		},
		{
			name: "writable directory passes the full access check",
			setupDirs: func(t *testing.T) (string, string) {
				root := t.TempDir()
				dir := "/writable"
				require.NoError(t, os.MkdirAll(filepath.Join(root, strings.TrimPrefix(dir, "/")), 0o755))
				return root, dir
			},
			expected:   true,
			skipAsRoot: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.skipAsRoot && os.Geteuid() == 0 {
				t.Skip("permission checks are not meaningful when running as root")
			}
			root, dir := tt.setupDirs(t)
			result := dirOK(root, dir)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestJavaInjector_AttachOpts(t *testing.T) {
	tests := []struct {
		name           string
		debug          bool
		debugBB        bool
		runtimeMetrics bool
		dynamicSpans   []dynamicspan.Span
		expected       string
	}{
		{
			name:     "no options enabled",
			debug:    false,
			debugBB:  false,
			expected: "",
		},
		{
			name:           "runtime metrics only",
			runtimeMetrics: true,
			expected:       "=runtimeMetrics=true,runtimeMetricsIntervalNanos=2000000000",
		},
		{
			name:     "debug only",
			debug:    true,
			debugBB:  false,
			expected: "=debug=true",
		},
		{
			name:     "debugBB only",
			debug:    false,
			debugBB:  true,
			expected: "=debugBB=true",
		},
		{
			name:           "all options enabled",
			debug:          true,
			debugBB:        true,
			runtimeMetrics: true,
			expected:       "=debug=true,debugBB=true,runtimeMetrics=true,runtimeMetricsIntervalNanos=2000000000",
		},
		{
			name:         "dynamic spans only",
			dynamicSpans: []dynamicspan.Span{{Name: "checkout.place_order", FunctionReference: "com.example.Checkout#placeOrder()"}},
			expected: "=dynamicSpans=" + base64.RawURLEncoding.EncodeToString([]byte("checkout.place_order")) + "." +
				base64.RawURLEncoding.EncodeToString([]byte("com.example.Checkout#placeOrder()")),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &obi.Config{
				Java: obi.JavaConfig{
					Debug:                tt.debug,
					DebugInstrumentation: tt.debugBB,
				},
				JVMRuntimeMetrics: obi.JVMRuntimeMetricsConfig{
					SamplingInterval: 2 * time.Second,
				},
			}

			injector := &JavaInjector{
				cfg: cfg,
				log: slog.With("component", "javaagent.Injector"),
			}
			features := export.FeatureApplicationRED
			if tt.runtimeMetrics {
				features |= export.FeatureApplicationRuntime
			}
			ie := &ebpf.Instrumentable{
				FileInfo: exec.New(exec.Init{
					Service: svc.Attrs{Features: features},
				}),
			}

			runtimeMetricsEnabled := ie.FileInfo.ServiceAttrs().Features.AppRuntime()
			result := injector.attachOpts(runtimeMetricsEnabled, tt.dynamicSpans)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestJavaInjector_AttachOptsKeepsDynamicSpansProcessScoped(t *testing.T) {
	injector := &JavaInjector{cfg: &obi.Config{}, log: slog.Default()}
	selected := injector.attachOpts(false, []dynamicspan.Span{{Name: "selected", FunctionReference: "com.example.Selected#run()"}})
	unselected := injector.attachOpts(false, nil)
	require.Contains(t, selected, "dynamicSpans=")
	require.Empty(t, unselected)
}

func TestJavaInjector_DynamicSpanUpdateOptsAlwaysMarksReplacement(t *testing.T) {
	injector := &JavaInjector{cfg: &obi.Config{}, log: slog.Default()}
	assert.Equal(t, "=updateDynamicSpans=true", injector.dynamicSpanUpdateOpts(nil))
	assert.Contains(t, injector.dynamicSpanUpdateOpts([]dynamicspan.Span{{Name: "selected", FunctionReference: "com.example.Selected#run()"}}),
		"updateDynamicSpans=true")
}

func TestJavaInjector_HeaderPropagationAttachOpts(t *testing.T) {
	previous := supportsHeaderPropagation
	t.Cleanup(func() { supportsHeaderPropagation = previous })
	for _, tc := range []struct {
		mode      config.ContextPropagationMode
		supported bool
		want      string
	}{
		{config.ContextPropagationDisabled, true, ""},
		{config.ContextPropagationTCP, true, ""},
		{config.ContextPropagationHeaders, true, "=httpHeaders=true"},
		{config.ContextPropagationAll, true, "=httpHeaders=true"},
		{config.ContextPropagationHeaders, false, ""},
		{config.ContextPropagationAll, false, ""},
	} {
		t.Run(fmt.Sprintf("%d/%t", tc.mode, tc.supported), func(t *testing.T) {
			supportsHeaderPropagation = func(*slog.Logger) bool { return tc.supported }
			cfg := &obi.Config{}
			cfg.EBPF.ContextPropagation = tc.mode
			var logs bytes.Buffer
			injector := &JavaInjector{cfg: cfg, log: slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))}
			assert.Equal(t, tc.want, injector.attachOpts(false, nil))
			if !tc.mode.HasHeaders() {
				assert.Contains(t, logs.String(), "effective=disabled")
			} else if !tc.supported {
				assert.Contains(t, logs.String(), "effective=unavailable")
				assert.Contains(t, logs.String(), "kernel write-user or atomic reservation support")
			}
		})
	}
}

// The attach deadline must be derived from the caller's context, so a shutdown
// abandons the attach instead of signaling a JVM and waiting out the timeout.
func TestJavaInjector_NewExecutable_CanceledContextStartsNoAttach(t *testing.T) {
	injector := &JavaInjector{
		log: slog.Default(),
		cfg: &obi.Config{Java: obi.JavaConfig{Enabled: true, Timeout: time.Hour}},
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	start := time.Now()
	err := injector.NewExecutable(ctx, InjectionTarget{
		Type: svc.InstrumentableJava,
		Pid:  app.PID(os.Getpid()),
	})

	require.ErrorIs(t, err, context.Canceled)
	assert.Less(t, time.Since(start), time.Second)
	assert.Equal(t, int64(0), injector.currentAttachID, "no attach should have been started")
}

type blockingAttachResponse struct {
	readStarted sync.Once
	closeOnce   sync.Once
	started     chan struct{}
	closed      chan struct{}
	release     chan struct{}
	readDone    chan struct{}
}

func newBlockingAttachResponse() *blockingAttachResponse {
	return &blockingAttachResponse{
		started:  make(chan struct{}),
		closed:   make(chan struct{}),
		release:  make(chan struct{}),
		readDone: make(chan struct{}),
	}
}

func (r *blockingAttachResponse) Read([]byte) (int, error) {
	r.readStarted.Do(func() { close(r.started) })
	<-r.closed
	<-r.release
	close(r.readDone)
	return 0, io.ErrClosedPipe
}

func (r *blockingAttachResponse) Close() error {
	r.closeOnce.Do(func() { close(r.closed) })
	return nil
}

type blockingResponseAttacher struct {
	response *blockingAttachResponse
}

func (*blockingResponseAttacher) Init()                         {}
func (*blockingResponseAttacher) Cleanup(context.Context) error { return nil }
func (*blockingResponseAttacher) Terminate() error              { return nil }
func (a *blockingResponseAttacher) Attach(
	ctx context.Context,
	_ *procs.ProcessHandle,
	_ []string,
	_ bool,
) (io.ReadCloser, error) {
	context.AfterFunc(ctx, func() { _ = a.response.Close() })
	return a.response, nil
}

type withheldSignalAttacher struct {
	attempts int
}

func (*withheldSignalAttacher) Init()                         {}
func (*withheldSignalAttacher) Cleanup(context.Context) error { return nil }
func (*withheldSignalAttacher) Terminate() error              { return nil }
func (a *withheldSignalAttacher) Attach(
	context.Context,
	*procs.ProcessHandle,
	[]string,
	bool,
) (io.ReadCloser, error) {
	a.attempts++
	return nil, fmt.Errorf("%w: process 1: withheld", jvm.ErrSignalWithheld)
}

// A withheld signal is a decision about the JVM, not a failure to reach it, so
// it must survive to the caller as itself rather than being reported as an
// unsupported Java version. The attach is not retried afterwards.
func TestJavaInjector_NewExecutableReportsWithheldSignal(t *testing.T) {
	pid := app.PID(os.Getpid())
	startTime, err := procs.StartTime(pid)
	require.NoError(t, err)
	process, err := procs.OpenProcessHandle(pid, startTime)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, process.Close()) })

	attacher := &withheldSignalAttacher{}
	injector := &JavaInjector{
		log: slog.Default(),
		cfg: &obi.Config{Java: obi.JavaConfig{Enabled: true, Timeout: time.Hour}},
		newAttacher: func(*slog.Logger, int64, func(int64, func() error) error) jvmAttacher {
			return attacher
		},
	}

	err = injector.NewExecutable(context.Background(), InjectionTarget{
		Type:      svc.InstrumentableJava,
		Pid:       pid,
		StartTime: startTime,
		Process:   process,
	})

	require.Error(t, err)
	require.ErrorIs(t, err, jvm.ErrSignalWithheld)
	assert.NotContains(t, err.Error(), "unsupported Java version")
	assert.Equal(t, 1, attacher.attempts)
}

type loadedAgentAttacher struct {
	properties string
	loads      []string
	commands   [][]string
}

func (*loadedAgentAttacher) Init()                         {}
func (*loadedAgentAttacher) Cleanup(context.Context) error { return nil }
func (*loadedAgentAttacher) Terminate() error              { return nil }
func (a *loadedAgentAttacher) Attach(
	_ context.Context,
	_ *procs.ProcessHandle,
	command []string,
	_ bool,
) (io.ReadCloser, error) {
	a.commands = append(a.commands, append([]string(nil), command...))
	switch strings.Join(command, " ") {
	case "jcmd VM.version":
		return io.NopCloser(strings.NewReader("JDK 17\n")), nil
	case "jcmd VM.class_hierarchy":
		return io.NopCloser(strings.NewReader("io.opentelemetry.obi.java.Agent/0x1234\n")), nil
	case "jcmd VM.system_properties":
		return io.NopCloser(strings.NewReader(a.properties)), nil
	default:
		if len(command) == 4 && command[0] == "load" && command[1] == "instrument" {
			a.loads = append(a.loads, command[3])
			return io.NopCloser(strings.NewReader("return code: 0\n")), nil
		}
		return nil, fmt.Errorf("unexpected JVM attach command: %v", command)
	}
}

func TestJavaInjector_NewExecutableReconcilesLoadedAgentDynamicSpans(t *testing.T) {
	pid := app.PID(os.Getpid())
	startTime, err := procs.StartTime(pid)
	require.NoError(t, err)
	process, err := procs.OpenProcessHandle(pid, startTime)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, process.Close()) })

	selected := []dynamicspan.Span{{Name: "selected", FunctionReference: "com.example.Selected#run()"}}
	tests := []struct {
		name              string
		spans             []dynamicspan.Span
		update            bool
		capability        bool
		wantError         string
		wantLoad          bool
		wantUpdateOptions string
	}{
		{
			name:      "nonempty spans require update capability",
			spans:     selected,
			wantError: "does not support live dynamic-span updates",
		},
		{
			name:              "nonempty spans reselect",
			spans:             selected,
			capability:        true,
			wantLoad:          true,
			wantUpdateOptions: "dynamicSpans=" + encodeDynamicSpans(selected) + ",updateDynamicSpans=true",
		},
		{
			name: "ordinary empty target is a no-op",
		},
		{
			name:              "ordinary empty target clears capable resident agent",
			capability:        true,
			wantLoad:          true,
			wantUpdateOptions: "updateDynamicSpans=true",
		},
		{
			name:              "explicit clear reconciles",
			update:            true,
			capability:        true,
			wantLoad:          true,
			wantUpdateOptions: "updateDynamicSpans=true",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			properties := agentVersionProperty + "=3\n"
			if tc.capability {
				properties += dynamicSpanUpdateProperty + "=true\n"
			}
			attacher := &loadedAgentAttacher{properties: properties}
			injector := &JavaInjector{
				log:          slog.Default(),
				cfg:          &obi.Config{Java: obi.JavaConfig{Enabled: true, Timeout: time.Hour}},
				agentVersion: "3",
				newAttacher: func(*slog.Logger, int64, func(int64, func() error) error) jvmAttacher {
					return attacher
				},
			}
			target := InjectionTarget{
				Type:              svc.InstrumentableJava,
				Pid:               pid,
				StartTime:         startTime,
				Process:           process,
				DynamicSpans:      tc.spans,
				DynamicSpanUpdate: tc.update,
				TempDirEnv:        t.TempDir(),
			}

			err := injector.NewExecutable(context.Background(), target)
			if tc.wantError != "" {
				require.ErrorContains(t, err, tc.wantError)
			} else {
				require.NoError(t, err)
			}
			if tc.wantLoad {
				require.Len(t, attacher.loads, 1)
				assert.Contains(t, attacher.loads[0], tc.wantUpdateOptions)
			} else {
				assert.Empty(t, attacher.loads)
			}
			if len(tc.spans) > 0 || tc.update {
				assert.Contains(t, attacher.commands, []string{"jcmd", "VM.system_properties"})
			}
		})
	}
}

// The queue is only serialized if cancellation joins the response reader. A
// returned outer call with this read still alive could overlap the next JVM's
// credentials and outlive pipeline shutdown.
func TestJavaInjector_NewExecutableCancellationJoinsResponseRead(t *testing.T) {
	pid := app.PID(os.Getpid())
	startTime, err := procs.StartTime(pid)
	require.NoError(t, err)
	process, err := procs.OpenProcessHandle(pid, startTime)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, process.Close()) })

	response := newBlockingAttachResponse()
	injector := &JavaInjector{
		log: slog.Default(),
		cfg: &obi.Config{Java: obi.JavaConfig{Enabled: true, Timeout: time.Hour}},
		newAttacher: func(*slog.Logger, int64, func(int64, func() error) error) jvmAttacher {
			return &blockingResponseAttacher{response: response}
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- injector.NewExecutable(ctx, InjectionTarget{
			Type:      svc.InstrumentableJava,
			Pid:       pid,
			StartTime: startTime,
			Process:   process,
		})
	}()

	<-response.started
	cancel()
	<-response.closed

	select {
	case err := <-done:
		t.Fatalf("NewExecutable returned before its response reader stopped: %v", err)
	default:
	}

	close(response.release)
	select {
	case err := <-done:
		require.Error(t, err)
		assert.Contains(t, err.Error(), "canceled")
	case <-time.After(time.Second):
		t.Fatal("NewExecutable did not join the canceled response reader")
	}
	select {
	case <-response.readDone:
	default:
		t.Fatal("response read was still alive after NewExecutable returned")
	}
}

// When an attach error and cancellation are both ready, the select in
// NewExecutable may deliver the error. It must still be reported as the abort
// rather than as the attach failure the handshake surfaces.
func TestJavaInjector_AttachResultErrorReportsAbortOverAttachError(t *testing.T) {
	injector := &JavaInjector{
		log: slog.Default(),
		cfg: &obi.Config{Java: obi.JavaConfig{Enabled: true, Timeout: time.Hour}},
	}
	pid := app.PID(os.Getpid())
	attachErr := &JavaInjectError{Message: "unsupported Java version for OpenTelemetry eBPF instrumentation"}

	canceled, cancel := context.WithCancel(context.Background())
	cancel()

	expired, cancelExpired := context.WithTimeout(context.Background(), 0)
	t.Cleanup(cancelExpired)
	<-expired.Done()

	tests := []struct {
		name string
		ctx  context.Context
		err  error
		want error
	}{
		{name: "canceled context reports cancellation", ctx: canceled, err: attachErr, want: &JavaInjectError{Message: "java attach canceled"}},
		{name: "expired context reports timeout", ctx: expired, err: attachErr, want: &JavaInjectError{Message: "java attach timed out"}},
		{name: "live context keeps attach error", ctx: context.Background(), err: attachErr, want: attachErr},
		{name: "canceled context keeps success", ctx: canceled, err: nil, want: nil},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, injector.attachResultError(tt.ctx, pid, tt.err))
		})
	}
}

func TestJavaInjector_NewExecutable_IgnoresNonJavaTarget(t *testing.T) {
	injector := &JavaInjector{
		log: slog.Default(),
		cfg: &obi.Config{Java: obi.JavaConfig{Enabled: true, Timeout: time.Hour}},
	}

	require.NoError(t, injector.NewExecutable(context.Background(), InjectionTarget{
		Type: svc.InstrumentableGolang,
		Pid:  app.PID(os.Getpid()),
	}))
	assert.Equal(t, int64(0), injector.currentAttachID)
}

func TestNewJavaInjector_Disabled(t *testing.T) {
	var logs bytes.Buffer
	previousLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previousLogger) })

	cfg := obi.DefaultConfig
	cfg.Java.Enabled = false
	cfg.Metrics.Features = export.FeatureApplicationRuntime
	injector, err := NewJavaInjector(&cfg)

	require.NoError(t, err)
	assert.Nil(t, injector)
	assert.Contains(t, logs.String(), "JVM GC duration, class loading, thread, and CPU metrics will not be collected")
}

func TestNewJavaInjector_MissingEmbeddedAgent(t *testing.T) {
	originalEmbeddedBytes := embeddedJavaAgentBytes
	t.Cleanup(func() {
		embeddedJavaAgentBytes = originalEmbeddedBytes
	})

	embeddedJavaAgentBytes = nil

	injector, err := NewJavaInjector(&obi.Config{
		Java: obi.JavaConfig{
			Enabled: true,
		},
	})

	require.Error(t, err)
	assert.Nil(t, injector)
	assert.Contains(t, err.Error(), "embedded OBI java agent artifact is missing from this build")
}

func TestNewJavaInjector_PlaceholderEmbeddedAgent(t *testing.T) {
	originalEmbeddedBytes := embeddedJavaAgentBytes
	t.Cleanup(func() {
		embeddedJavaAgentBytes = originalEmbeddedBytes
	})

	embeddedJavaAgentBytes = []byte(javaAgentEmbedPlaceholder + "\n")

	injector, err := NewJavaInjector(&obi.Config{
		Java: obi.JavaConfig{
			Enabled: true,
		},
	})

	require.Error(t, err)
	assert.Nil(t, injector)
	assert.Contains(t, err.Error(), "embedded OBI java agent artifact is missing from this build")
}

func TestEnsureEmbeddedAgent_ForgotToEmbed(t *testing.T) {
	originalEmbeddedBytes := embeddedJavaAgentBytes
	t.Cleanup(func() {
		embeddedJavaAgentBytes = originalEmbeddedBytes
	})

	embeddedJavaAgentBytes = nil
	err := ensureEmbeddedAgent()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "embedded OBI java agent artifact is missing from this build")
}

func TestEnsureEmbeddedAgent_PlaceholderBytesError(t *testing.T) {
	originalEmbeddedBytes := embeddedJavaAgentBytes
	t.Cleanup(func() {
		embeddedJavaAgentBytes = originalEmbeddedBytes
	})

	embeddedJavaAgentBytes = []byte(javaAgentEmbedPlaceholder + "\n")
	err := ensureEmbeddedAgent()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "embedded OBI java agent artifact is missing from this build")
}

type propertiesAttacher struct {
	response string
	reader   io.ReadCloser
	err      error
	calls    int
	cleanups int
}

func (*propertiesAttacher) Init() {}
func (a *propertiesAttacher) Cleanup(context.Context) error {
	a.cleanups++
	return nil
}
func (*propertiesAttacher) Terminate() error { return nil }
func (a *propertiesAttacher) Attach(_ context.Context, _ *procs.ProcessHandle, args []string, _ bool) (io.ReadCloser, error) {
	if strings.Join(args, " ") != "jcmd VM.system_properties" {
		return nil, fmt.Errorf("unexpected attach command: %v", args)
	}
	a.calls++
	if a.err != nil {
		return nil, a.err
	}
	if a.reader != nil {
		return a.reader, nil
	}
	return io.NopCloser(strings.NewReader(a.response)), nil
}

func verifyLoadedAgentError(
	ctx context.Context,
	injector *JavaInjector,
	attacher jvmAttacher,
	checkPropagation bool,
	checkDynamicSpanUpdate bool,
) error {
	_, err := injector.verifyLoadedAgentCapabilities(ctx, attacher, nil, 42, checkPropagation, checkDynamicSpanUpdate)
	return err
}

func TestJavaInjector_VerifyLoadedAgentHandlesPropertiesFailure(t *testing.T) {
	for _, version := range []string{"3", ""} {
		for _, failure := range []string{"attach", "read"} {
			t.Run(version+"/"+failure, func(t *testing.T) {
				var logs bytes.Buffer
				injector := &JavaInjector{
					log:          slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
					agentVersion: version,
				}
				attacher := &propertiesAttacher{}
				if failure == "attach" {
					attacher.err = io.ErrUnexpectedEOF
				} else {
					attacher.reader = io.NopCloser(iotest.ErrReader(io.ErrUnexpectedEOF))
				}
				err := verifyLoadedAgentError(context.Background(), injector, attacher, true, false)
				if version != "" {
					require.ErrorIs(t, err, io.ErrUnexpectedEOF)
				} else {
					require.NoError(t, err)
					assert.Contains(t, logs.String(), "HttpClient.sendAsync header propagation unavailable")
					assert.Contains(t, logs.String(), "effective=unavailable")
				}
				assert.NotContains(t, logs.String(), "injection path available")
				require.Equal(t, 1, attacher.calls)
				require.Equal(t, 1, attacher.cleanups)
			})
		}
	}
}

func TestJavaInjector_VerifyLoadedAgentUsesOnePropertiesRequest(t *testing.T) {
	for _, capability := range []string{"true", "false", ""} {
		t.Run(capability, func(t *testing.T) {
			var logs bytes.Buffer
			injector := &JavaInjector{
				log:          slog.New(slog.NewTextHandler(&logs, nil)),
				agentVersion: "3",
			}
			attacher := &propertiesAttacher{
				response: httpClientPropagationProperty + "=" + capability + "\n" + httpClientAsyncPropagationProperty + "=" + capability + "\n" + agentVersionProperty + "=3\n",
			}
			require.NoError(t, verifyLoadedAgentError(context.Background(), injector, attacher, true, false))
			require.Equal(t, 1, attacher.calls)
			require.Equal(t, 1, attacher.cleanups)
			assert.Equal(t, capability != "true", strings.Contains(logs.String(), "propagation unavailable"))
		})
	}
}

func TestJavaInjector_VerifyLoadedAgentRejectsVersionMismatch(t *testing.T) {
	injector := &JavaInjector{log: slog.Default(), agentVersion: "3"}
	attacher := &propertiesAttacher{response: agentVersionProperty + "=2\n" + httpClientPropagationProperty + "=true\n"}
	err := verifyLoadedAgentError(context.Background(), injector, attacher, true, false)
	require.ErrorContains(t, err, "version 2, expected 3")
	require.Equal(t, 1, attacher.calls)
	require.Equal(t, 1, attacher.cleanups)
}

func TestJavaInjector_VerifyLoadedAgentRequiresDynamicSpanUpdateCapability(t *testing.T) {
	injector := &JavaInjector{log: slog.Default(), agentVersion: "3"}
	oldAgent := &propertiesAttacher{response: agentVersionProperty + "=3\n"}
	require.ErrorContains(t, verifyLoadedAgentError(context.Background(), injector, oldAgent, false, true), "does not support live dynamic-span updates")
	currentAgent := &propertiesAttacher{response: agentVersionProperty + "=3\n" + dynamicSpanUpdateProperty + "=true\n"}
	supported, err := injector.verifyLoadedAgentCapabilities(context.Background(), currentAgent, nil, 42, false, true)
	require.NoError(t, err)
	assert.True(t, supported)
}

func TestJavaInjector_VersionlessAgentCapabilityProbeFailureRemainsNoop(t *testing.T) {
	injector := &JavaInjector{log: slog.Default()}
	attacher := &propertiesAttacher{err: io.ErrUnexpectedEOF}

	supported, err := injector.verifyLoadedAgentCapabilities(context.Background(), attacher, nil, 42, false, false)
	require.NoError(t, err)
	assert.False(t, supported)
	assert.Equal(t, 1, attacher.calls)
}

func TestJavaInjector_ReportsMissingAsyncCapabilityOnOlderAgent(t *testing.T) {
	var logs bytes.Buffer
	injector := &JavaInjector{
		log:          slog.New(slog.NewTextHandler(&logs, nil)),
		agentVersion: "3",
	}
	attacher := &propertiesAttacher{response: agentVersionProperty + "=3\n" + httpClientPropagationProperty + "=true\n"}
	require.NoError(t, verifyLoadedAgentError(context.Background(), injector, attacher, true, false))
	assert.Contains(t, logs.String(), "HttpClient.sendAsync header propagation unavailable")
	assert.Contains(t, logs.String(), "effective=unavailable")
	assert.Contains(t, logs.String(), "restart the JVM")
	require.Equal(t, 1, attacher.calls)
	require.Equal(t, 1, attacher.cleanups)
}

func TestJavaInjector_HeaderPropagationRequiresAtomicOwnership(t *testing.T) {
	previous := ebpfcommon.SupportsJavaHTTP1ReservationCleanup
	t.Cleanup(func() { ebpfcommon.SupportsJavaHTTP1ReservationCleanup = previous })
	ebpfcommon.SupportsJavaHTTP1ReservationCleanup = func() bool { return false }
	injector := &JavaInjector{cfg: &obi.Config{}, log: slog.Default()}
	injector.cfg.EBPF.ContextPropagation = config.ContextPropagationHeaders
	require.Empty(t, injector.attachOpts(false, nil), "Java must use the same atomic capability gate as eBPF")
}

func TestEnsureEmbeddedAgent_TrimmedPlaceholderAndValidBytes(t *testing.T) {
	oldBytes := embeddedJavaAgentBytes
	t.Cleanup(func() { embeddedJavaAgentBytes = oldBytes })

	for _, placeholder := range [][]byte{
		[]byte(javaAgentEmbedPlaceholder),
		[]byte("  \t" + javaAgentEmbedPlaceholder + "\r\n"),
	} {
		embeddedJavaAgentBytes = placeholder
		err := ensureEmbeddedAgent()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "embedded OBI java agent artifact is missing from this build")
	}

	embeddedJavaAgentBytes = []byte("PK\x03\x04valid-jar-bytes")
	require.NoError(t, ensureEmbeddedAgent())
}

func TestJavaInjector_LazyAgentVersionParsing(t *testing.T) {
	t.Run("parses once on first verifyLoadedAgent and caches result", func(t *testing.T) {
		oldBytes := embeddedJavaAgentBytes
		t.Cleanup(func() { embeddedJavaAgentBytes = oldBytes })

		embeddedJavaAgentBytes = agentJar(t, agentVersionResource, agentVersionProperty+"=7\n")
		cfg := &obi.Config{}
		cfg.Java.Enabled = true

		injector, err := NewJavaInjector(cfg)
		require.NoError(t, err)
		require.NotNil(t, injector)
		assert.Empty(t, injector.agentVersion, "JAR version should not be parsed during NewJavaInjector")

		matching := &propertiesAttacher{response: agentVersionProperty + "=7\n"}
		require.NoError(t, verifyLoadedAgentError(t.Context(), injector, matching, false, false))
		assert.Equal(t, 1, matching.calls)
		assert.Equal(t, "7", injector.agentVersion)

		// Mutating embeddedJavaAgentBytes after the first lookup proves sync.Once caching.
		embeddedJavaAgentBytes = agentJar(t, agentVersionResource, agentVersionProperty+"=99\n")
		mismatched := &propertiesAttacher{response: agentVersionProperty + "=6\n"}
		require.ErrorContains(t, verifyLoadedAgentError(t.Context(), injector, mismatched, false, false), "expected 7")
		assert.Equal(t, 1, mismatched.calls)
	})

	t.Run("caches empty version when embedded JAR has no readable version", func(t *testing.T) {
		oldBytes := embeddedJavaAgentBytes
		t.Cleanup(func() { embeddedJavaAgentBytes = oldBytes })

		embeddedJavaAgentBytes = agentJar(t, "unrelated.properties", "some.key=3\n")
		cfg := &obi.Config{}
		cfg.Java.Enabled = true

		injector, err := NewJavaInjector(cfg)
		require.NoError(t, err)
		require.NotNil(t, injector)

		attacher := &propertiesAttacher{response: agentVersionProperty + "=3\n"}
		require.NoError(t, verifyLoadedAgentError(t.Context(), injector, attacher, false, false))
		assert.Equal(t, 1, attacher.calls)

		// Subsequent lookups remain cached as "" even if embedded bytes change.
		embeddedJavaAgentBytes = agentJar(t, agentVersionResource, agentVersionProperty+"=7\n")
		require.NoError(t, verifyLoadedAgentError(t.Context(), injector, attacher, false, false))
		assert.Equal(t, 2, attacher.calls)
	})
}

func BenchmarkNewJavaInjector(b *testing.B) {
	cfg := &obi.Config{}
	cfg.Java.Enabled = true

	b.ReportAllocs()
	for b.Loop() {
		injector, err := NewJavaInjector(cfg)
		if err != nil {
			b.Fatal(err)
		}
		if injector == nil {
			b.Fatal("expected non-nil injector")
		}
	}
}
