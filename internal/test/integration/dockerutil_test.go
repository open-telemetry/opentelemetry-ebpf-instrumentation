// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package integration

import (
	"archive/tar"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/moby/moby/api/pkg/stdcopy"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/jsonstream"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/api/types/network"
	"github.com/moby/moby/client"
	"github.com/ory/dockertest/v4"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/internal/test/integration/components/docker"
	"go.opentelemetry.io/obi/internal/test/tools/img"
)

const (
	imgPrometheus  = img.Docker("quay.io/prometheus/prometheus:v3.16.0@sha256:9332054523223e2ddc18d8101799d54a4a8d823b030c53216f063a6c117773cd")
	imgJaeger      = img.Docker("jaegertracing/jaeger:2.23.0@sha256:3823829974ccfc2485d2e48b165579091f32295022ae80ca49704e2f4834116e")
	imgCollector   = img.Docker("otel/opentelemetry-collector-contrib:0.166.0@sha256:3e18fe04181de50bdd72e23ad4a4d6214b54351e63d496f1c58127cc4541ad7f")
	imgAWSMetaMock = img.Docker("amazon/amazon-ec2-metadata-mock:v1.9.2@sha256:55cc3b9fb46d7e30aec202fc8ccab5391f7f9fc7169ae7dc726aae82562d61c4")
	imgECSMetaMock = img.Docker("amazon/amazon-ecs-local-container-endpoints:1.4.2-amd64@sha256:2f1be750a040f71540a1bca3c9fe3295030a022595a2fc8d3966623bd3f75bd2")
	imgNginx       = img.Docker("library/nginx:1.31.10@sha256:a786635fd3c7b9a57ea089ab1c0713e510f3b548b65fe699ce3d59e4a926b37e")
	// imgWeaver MUST match the digest pinned in
	// `internal/test/integration/components/weaver/service.yml` so the
	// programmatic-setup tests run weaver with the same image as the
	// compose-driven ones.
	imgWeaver = img.Docker("otel/weaver:v0.28.0@sha256:5857bb81d8cc7ed608cdcae37c4b459eb020f21dd4acade35f7933cd6762fbcc")

	weaverOTLPReadyProbe = "wget --timeout=1 -q -O /dev/null http://127.0.0.1:4320/health"
	weaverReadyTimeout   = 3 * time.Minute
)

// setupDockerNetwork initializes a custom network for the test.
func setupDockerNetwork(t *testing.T) dockertest.Network {
	t.Helper()

	networkName := fmt.Sprintf("test-network-%d", time.Now().UnixNano())
	net, err := dockerPool.CreateNetwork(t.Context(), networkName, nil)
	require.NoError(t, err, "could not create Docker network")
	t.Cleanup(func() {
		require.NoError(t, net.Close(context.Background()), "could not remove Docker network")
	})

	return net
}

func endpointAliases(aliases ...string) *network.EndpointSettings {
	return &network.EndpointSettings{Aliases: aliases}
}

func endpointIPv4(address string) *network.EndpointSettings {
	return &network.EndpointSettings{
		IPAMConfig: &network.EndpointIPAMConfig{
			IPv4Address: netip.MustParseAddr(address),
		},
	}
}

func exposedPorts(ports ...string) network.PortSet {
	portSet := network.PortSet{}
	for _, port := range ports {
		portSet[network.MustParsePort(port)] = struct{}{}
	}
	return portSet
}

func portBindings(containerPort, hostPort string) network.PortMap {
	return network.PortMap{
		network.MustParsePort(containerPort): {
			{HostIP: netip.MustParseAddr("127.0.0.1"), HostPort: hostPort},
		},
	}
}

func bindMount(source, target string) mount.Mount {
	return mount.Mount{
		Type:   mount.TypeBind,
		Source: source,
		Target: target,
	}
}

// setupContainerPrometheus starts a Prometheus container for metrics scraping.
func setupContainerPrometheus(t *testing.T, net dockertest.Network, configFile string) {
	t.Helper()

	t.Log("Starting Prometheus container...")
	prometheus, err := dockerPool.Run(t.Context(), imgPrometheus.Repository(),
		dockertest.WithTag(imgPrometheus.Tag()),
		dockertest.WithName(fmt.Sprintf("prometheus-otel-test-%d", time.Now().UnixNano())),
		dockertest.WithMounts([]string{
			filepath.Join(pathRoot, "internal/test/integration/configs") + ":/etc/prometheus",
		}),
		dockertest.WithCmd([]string{
			"--config.file=/etc/prometheus/" + configFile,
			"--web.enable-lifecycle",
			"--web.route-prefix=/",
		}),
		dockertest.WithPortBindings(portBindings("9090/tcp", "9090")),
		dockertest.WithContainerConfig(func(config *container.Config) {
			config.ExposedPorts = exposedPorts("9090/tcp")
		}),
		dockertest.WithoutReuse(),
	)
	require.NoError(t, err, "could not start Prometheus container")
	t.Cleanup(func() {
		require.NoError(t, prometheus.Close(context.Background()), "could not remove Prometheus container")
	})
	_, err = dockerPool.Client().NetworkConnect(t.Context(), net.ID(), client.NetworkConnectOptions{
		Container: prometheus.ID(),
	})
	require.NoError(t, err, "could not connect Prometheus container to network")
	t.Log("Prometheus container started")
}

// setupContainerJaeger starts a Jaeger container for trace collection.
func setupContainerJaeger(t *testing.T, net dockertest.Network) {
	t.Helper()

	t.Log("Starting Jaeger container...")
	jaeger, err := dockerPool.Run(t.Context(), imgJaeger.Repository(),
		dockertest.WithTag(imgJaeger.Tag()),
		dockertest.WithName(fmt.Sprintf("jaeger-otel-test-%d", time.Now().UnixNano())),
		dockertest.WithEnv([]string{
			"COLLECTOR_OTLP_ENABLED=true",
			"LOG_LEVEL=debug",
		}),
		dockertest.WithPortBindings(portBindings("16686/tcp", "16686")),
		dockertest.WithContainerConfig(func(config *container.Config) {
			config.ExposedPorts = exposedPorts("16686/tcp", "4317/tcp", "4318/tcp")
		}),
		dockertest.WithoutReuse(),
	)
	require.NoError(t, err, "could not start Jaeger container")
	t.Cleanup(func() {
		require.NoError(t, jaeger.Close(context.Background()), "could not remove Jaeger container")
	})

	_, err = dockerPool.Client().NetworkConnect(t.Context(), net.ID(), client.NetworkConnectOptions{
		Container:      jaeger.ID(),
		EndpointConfig: endpointAliases("jaeger"),
	})
	require.NoError(t, err, "could not connect Jaeger container to network")
	t.Log("Jaeger container started")
}

// setupContainerCollector starts an OpenTelemetry Collector container.
func setupContainerCollector(t *testing.T, net dockertest.Network, configFile string) {
	t.Helper()

	t.Log("Starting OpenTelemetry Collector container...")
	otelcol, err := dockerPool.Run(t.Context(), imgCollector.Repository(),
		dockertest.WithTag(imgCollector.Tag()),
		dockertest.WithName(fmt.Sprintf("otelcol-otel-test-%d", time.Now().UnixNano())),
		dockertest.WithCmd([]string{"--config=/etc/otelcol-config/" + configFile}),
		dockertest.WithMounts([]string{
			filepath.Join(pathRoot, "internal/test/integration/configs") + ":/etc/otelcol-config",
		}),
		dockertest.WithContainerConfig(func(config *container.Config) {
			config.ExposedPorts = exposedPorts("4317/tcp", "4318/tcp", "9464/tcp", "8888/tcp")
		}),
		dockertest.WithoutReuse(),
	)
	require.NoError(t, err, "could not start OpenTelemetry Collector container")
	t.Cleanup(func() {
		require.NoError(t, otelcol.Close(context.Background()), "could not remove OpenTelemetry Collector container")
	})

	_, err = dockerPool.Client().NetworkConnect(t.Context(), net.ID(), client.NetworkConnectOptions{
		Container:      otelcol.ID(),
		EndpointConfig: endpointAliases("otelcol"),
	})
	require.NoError(t, err, "could not connect OpenTelemetry Collector container to network")
	t.Log("OpenTelemetry Collector container started")
}

// setupContainerWeaver starts the weaver semantic-convention validator
// alongside the otelcol container. Mirrors the shared compose snippet at
// `components/weaver/service.yml`: same image digest.
// The container is named exactly "weaver" — matching `weaverContainer` in
// `weaver.go` — because the cleanup path force-removes it by name.
func setupContainerWeaver(t *testing.T, net dockertest.Network) {
	t.Helper()

	t.Log("Starting weaver container...")
	w, err := dockerPool.Run(t.Context(), imgWeaver.Repository(),
		dockertest.WithTag(imgWeaver.Tag()),
		dockertest.WithName(weaverContainer),
		dockertest.WithCmd([]string{
			"registry", "live-check",
			"--registry", "/obi-registry",
			"--otlp-grpc-address", "0.0.0.0",
			"--admin-port", "4320",
			"--format", "compact",
			"--templates", "/obi-registry/.live_check_templates",
			"--diagnostic-format", "json",
			"--output", "http",
		}),
		dockertest.WithMounts([]string{
			filepath.Join(pathRoot, "schemas/obi") + ":/obi-registry:ro",
		}),
		dockertest.WithPortBindings(portBindings("4320/tcp", "4320")),
		dockertest.WithContainerConfig(func(config *container.Config) {
			config.WorkingDir = "/obi-registry"
			config.ExposedPorts = exposedPorts("4317/tcp", "4320/tcp")
			config.User = "0:0"
		}),
		dockertest.WithoutReuse(),
	)
	require.NoError(t, err, "could not start weaver container")
	t.Cleanup(func() {
		// Best-effort: `runWeaverValidation` may have already removed it via
		// `docker rm -f`; ignore the error in that case.
		_ = w.Close(context.Background())
	})

	_, err = dockerPool.Client().NetworkConnect(t.Context(), net.ID(), client.NetworkConnectOptions{
		Container:      w.ID(),
		EndpointConfig: endpointAliases("weaver"),
	})
	require.NoError(t, err, "could not connect weaver container to network")

	require.Eventually(t, func() bool {
		return exec.CommandContext(t.Context(), "docker", "exec", weaverContainer, "sh", "-c", weaverOTLPReadyProbe).Run() == nil
	}, weaverReadyTimeout, time.Second, "weaver's OTLP receiver never became ready")
	t.Log("Weaver container started")
}

// buildOBIImage builds the OBI image. When SKIP_DOCKER_BUILD is set (VM
// workflow) or PREBUILT_IMAGES lists it (CI shards), the image was loaded
// into the Docker daemon before the run.
func buildOBIImage(ctx context.Context) error {
	prebuilt := slices.Contains(strings.Split(os.Getenv("PREBUILT_IMAGES"), ","), "hatest-obi")

	if os.Getenv("SKIP_DOCKER_BUILD") != "" || prebuilt {
		_, err := dockerPool.Client().ImageInspect(ctx, "hatest-obi")
		if err == nil {
			fmt.Println("Skipping OBI image build (pre-built image found)")
			return nil
		}
		if prebuilt {
			// the workflow loads the image before the run: reaching this
			// means broken wiring, not a slow path to fall back onto
			return fmt.Errorf("PREBUILT_IMAGES lists hatest-obi but the image is not loaded: %w", err)
		}
		fmt.Println("SKIP_DOCKER_BUILD set but hatest-obi image not found, building...")
	}
	return buildDockerImage(ctx, os.Stdout, "hatest-obi", "internal/test/integration/components/obi/Dockerfile")
}

func buildDockerImage(ctx context.Context, output io.Writer, tag, dockerfile string, buildArgs ...map[string]*string) error {
	var args map[string]*string
	if len(buildArgs) > 0 {
		args = buildArgs[0]
	}
	if os.Getenv("SKIP_DOCKER_BUILD") != "" && isPrebuiltImage(ctx, tag, dockerfile, args) {
		fmt.Fprintf(output, "Skipping %s image build (pre-built image found)\n", tag)
		return nil
	}

	buildContext, err := createBuildContext(pathRoot)
	if err != nil {
		return err
	}
	defer func() {
		_ = buildContext.Close()
	}()

	result, err := dockerPool.Client().ImageBuild(ctx, buildContext, client.ImageBuildOptions{
		Tags:       []string{tag},
		Dockerfile: dockerfile,
		BuildArgs:  args,
		Remove:     true,
	})
	if err != nil {
		return fmt.Errorf("building Docker image %q: %w", tag, err)
	}

	buildErr := drainDockerBuildStream(result.Body, output)
	closeErr := result.Body.Close()
	if buildErr != nil {
		return fmt.Errorf("building Docker image %q: %w", tag, buildErr)
	}
	if closeErr != nil {
		return fmt.Errorf("closing Docker build response for %q: %w", tag, closeErr)
	}
	return nil
}

const prebuiltBuildSpecLabel = "obi.test.build-spec"

func isPrebuiltImage(ctx context.Context, tag, dockerfile string, buildArgs map[string]*string) bool {
	inspect, err := dockerPool.Client().ImageInspect(ctx, tag)
	if err != nil || inspect.Config == nil {
		return false
	}
	return inspect.Config.Labels[prebuiltBuildSpecLabel] == prebuiltBuildSpec(dockerfile, buildArgs)
}

func prebuiltBuildSpec(dockerfile string, buildArgs map[string]*string) string {
	pairs := make([]string, 0, len(buildArgs))
	for name, value := range buildArgs {
		if value != nil {
			pairs = append(pairs, name+"="+*value)
		}
	}
	slices.Sort(pairs)
	return strings.Join(append([]string{dockerfile}, pairs...), ";")
}

// createBuildContext creates a tar archive of the given directory for Docker build context.
//
// createBuildContext code is mostly copied from
// https://github.com/ory/dockertest/blob/927ba364b58256b83edaaf7545fce83e59fc46a4/build.go#L194.
func createBuildContext(contextDir string) (io.ReadCloser, error) {
	info, err := os.Stat(contextDir)
	if err != nil {
		return nil, fmt.Errorf("build context directory: %w", err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("build context path %q is not a directory", contextDir)
	}

	// Create a pipe for streaming the tar archive
	pr, pw := io.Pipe()

	go func() {
		tw := tar.NewWriter(pw)

		// Paths excluded from the build context to keep the streamed tar small
		// and avoid files being concurrently written during the test run.
		// .dockerignore is not consulted by this Go helper, so the list lives here.
		excludePrefixes := []string{
			"testoutput",
			"compiled-tests",
			"rootfs.qcow2",
			"rootfs.raw",
			"docker-disk.img",
			"internal/test/vm/lvh/out",
		}

		// Walk the context directory and add files to tar
		err := filepath.WalkDir(contextDir, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}

			// Get relative path from context directory
			relPath, err := filepath.Rel(contextDir, path)
			if err != nil {
				return err
			}

			// Skip the context directory itself
			if relPath == "." {
				return nil
			}

			for _, p := range excludePrefixes {
				if relPath == p || strings.HasPrefix(relPath, p+string(filepath.Separator)) {
					if d.IsDir() {
						return filepath.SkipDir
					}
					return nil
				}
			}

			info, err := d.Info()
			if err != nil {
				return err
			}

			// Resolve symlink target for tar header
			var link string
			if info.Mode()&os.ModeSymlink != 0 {
				link, err = os.Readlink(path)
				if err != nil {
					return err
				}
			}

			// Skip non-regular files (devices, sockets, named pipes)
			if !info.Mode().IsRegular() && !info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
				return nil
			}

			// Create tar header
			header, err := tar.FileInfoHeader(info, link)
			if err != nil {
				return err
			}

			// Use forward slashes in tar (Docker expects this)
			header.Name = filepath.ToSlash(relPath)

			// Write header
			if err := tw.WriteHeader(header); err != nil {
				return err
			}

			// Write file content for regular files only.
			// Use CopyN with the header's declared size so a file growing under
			// us (overlayfs+9p concurrency in the test VM, log files, etc.) does
			// not produce "archive/tar: write too long". If the file shrunk,
			// CopyN's short read is padded with zeros to header.Size by tar.
			if info.Mode().IsRegular() {
				// #nosec G304 -- path is from filepath.WalkDir of a known build context directory
				file, err := os.Open(path)
				if err != nil {
					return err
				}

				written, err := io.CopyN(tw, file, header.Size)
				if err != nil && !errors.Is(err, io.EOF) {
					_ = file.Close()
					return err
				}
				if written < header.Size {
					if _, err := tw.Write(make([]byte, header.Size-written)); err != nil {
						_ = file.Close()
						return err
					}
				}
				if err := file.Close(); err != nil {
					return err
				}
			}

			return nil
		})

		// Close tar writer to flush end-of-archive marker
		if closeErr := tw.Close(); closeErr != nil && err == nil {
			err = closeErr
		}

		// Always signal the pipe reader: nil for EOF, non-nil for error
		pw.CloseWithError(err)
	}()

	return pr, nil
}

// drainBuildStream consumes the Docker build JSON stream and returns the first
// error found. Docker embeds build errors (failed RUN commands, syntax errors)
// as {"errorDetail":...} messages in the stream rather than returning them from
// ImageBuild directly.
//
// drainBuildStream code is mostly copied from
// https://github.com/ory/dockertest/blob/927ba364b58256b83edaaf7545fce83e59fc46a4/build.go#L295.
func drainDockerBuildStream(r io.Reader, output io.Writer) error {
	decoder := json.NewDecoder(r)
	for {
		var msg jsonstream.Message
		if err := decoder.Decode(&msg); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return fmt.Errorf("decoding Docker build stream: %w", err)
		}
		if err := writeDockerBuildMessage(output, msg); err != nil {
			return err
		}
		if msg.Error != nil {
			return msg.Error
		}
	}
}

func writeDockerBuildMessage(output io.Writer, msg jsonstream.Message) error {
	if output == nil {
		return nil
	}
	if msg.Stream != "" {
		_, err := io.WriteString(output, msg.Stream)
		return err
	}
	if msg.Error != nil {
		_, err := fmt.Fprintln(output, msg.Error.Message)
		return err
	}
	if msg.Status != "" {
		if msg.ID != "" {
			_, err := fmt.Fprintf(output, "%s: %s\n", msg.ID, msg.Status)
			return err
		}
		_, err := fmt.Fprintln(output, msg.Status)
		return err
	}
	return nil
}

// obi holds configuration for OBI instrumentation.
type obi struct {
	// Env holds additional environment variables to set in the OBI container.
	Env []string
	// SecurityConfigSuffix is the suffix for the security config file to use.
	SecurityConfigSuffix string
	Logs                 io.Writer
}

// instrument starts the OBI container and returns its ID.
func (o obi) instrument(t *testing.T, net dockertest.Network, configFile string) string {
	t.Helper()

	t.Log("Starting OBI container with PID namespace sharing...")
	runOtelDir := filepath.Join(pathOutput, "run-otel")
	require.NoError(t, os.MkdirAll(pathOutput, 0o755), "could not create coverage directory")
	require.NoError(t, os.MkdirAll(runOtelDir, 0o755), "could not create run-otel directory")

	cntName := "obi"

	hostConfig := &container.HostConfig{
		PublishAllPorts: true,
		PortBindings:    portBindings("8999/tcp", "8999"),
		Privileged:      true,
		PidMode:         "host",
		Mounts: []mount.Mount{
			bindMount(filepath.Join(pathRoot, "internal/test/integration/configs"), "/configs"),
			bindMount(filepath.Join(pathRoot, "internal/test/integration/system/sys/kernel/security"+o.SecurityConfigSuffix), "/sys/kernel/security"),
			bindMount(pathOutput, "/coverage"),
			bindMount(runOtelDir, "/var/run/obi"),
		},
	}
	created, err := dockerPool.Client().ContainerCreate(t.Context(), client.ContainerCreateOptions{
		Name: cntName,
		Config: &container.Config{
			Cmd:   []string{"--config=/configs/" + configFile},
			Image: "hatest-obi",
			Env: append([]string{
				"GOCOVERDIR=/coverage",
				`OTEL_EBPF_SHUTDOWN_TIMEOUT=2s`,
				"OTEL_EBPF_TRACE_PRINTER=text",
				"OTEL_EBPF_METRICS_FEATURES=application,application_span_otel",
				"OTEL_EBPF_PROMETHEUS_FEATURES=application,application_span_otel",
				"OTEL_EBPF_DISCOVERY_POLL_INTERVAL=500ms",
				"OTEL_EBPF_OTLP_TRACES_BATCH_TIMEOUT=1ms",
				"OTEL_EBPF_SERVICE_NAMESPACE=integration-test",
				"OTEL_EBPF_METRICS_INTERVAL=10ms",
				"OTEL_EBPF_BPF_BATCH_TIMEOUT=10ms",
				// read every event as it arrives instead of on the ring buffer's 3 s flush; compose suites
				// do the same except the propagation ones, and v2 configs keep the batched default
				"OTEL_EBPF_BPF_WAKEUP_LEN=1",
				"OTEL_EBPF_LOG_LEVEL=DEBUG",
				"OTEL_EBPF_BPF_DEBUG=TRUE",
				"OTEL_EBPF_INTERNAL_METRICS_PROMETHEUS_PORT=8999",
				"OTEL_EBPF_PROCESSES_INTERVAL=100ms",
				"OTEL_EBPF_HOSTNAME=obi",
			}, o.Env...),
			ExposedPorts: exposedPorts("8999/tcp"),
		},
		HostConfig: hostConfig,
		NetworkingConfig: &network.NetworkingConfig{
			EndpointsConfig: map[string]*network.EndpointSettings{
				net.ID(): endpointAliases("obi"),
			},
		},
	})
	require.NoError(t, err, "could not create OBI container")

	_, err = dockerPool.Client().ContainerStart(t.Context(), created.ID, client.ContainerStartOptions{})
	require.NoError(t, err, "could not start OBI container")

	t.Cleanup(func() {
		ctx := context.Background()
		if o.Logs != nil {
			logs, err := dockerPool.Client().ContainerLogs(ctx, created.ID, client.ContainerLogsOptions{
				ShowStderr: true,
				ShowStdout: true,
			})
			if err != nil {
				t.Logf("could not stream logs: %v", err)
			} else {
				if _, err := stdcopy.StdCopy(o.Logs, o.Logs, logs); err != nil {
					t.Logf("could not copy logs: %v", err)
				}
				if err := logs.Close(); err != nil {
					t.Logf("could not close logs stream: %v", err)
				}
			}
		}
		timeout := 4
		if _, err := dockerPool.Client().ContainerStop(ctx, created.ID, client.ContainerStopOptions{Timeout: &timeout}); err != nil {
			t.Logf("could not stop test server container after timeout: %v. Will force removal (you will loose coverage data)", err)
		}
		if _, err := dockerPool.Client().ContainerRemove(ctx, created.ID, client.ContainerRemoveOptions{Force: true, RemoveVolumes: true}); err != nil {
			t.Logf("could not remove OBI container: %v", err)
		}
	})
	t.Log("OBI container started")
	return created.ID
}

func createLogOutput(t *testing.T, testCase string) io.Writer {
	t.Helper()
	require.NoError(t, os.MkdirAll(pathOutput, 0o755), "could not create coverage directory")
	out, err := os.Create(filepath.Join(pathOutput, testCase+"-obi.log"))
	require.NoError(t, err, "could not create logs file")
	t.Cleanup(func() {
		if err := out.Close(); err != nil {
			t.Logf("could not close logs file: %v", err)
		}
	})
	return out
}

// runs the OBI image's test tool, which prints one number per line
func obiTestToolValues(ct require.TestingT, compose *docker.Compose, args ...string) map[uint64]bool {
	out, err := compose.ExecOutput("obi", append([]string{"/obitesttool"}, args...)...)
	require.NoError(ct, err, out)
	values := map[uint64]bool{}
	for line := range strings.SplitSeq(out, "\n") {
		if line == "" {
			continue
		}
		value, err := strconv.ParseUint(line, 10, 64)
		require.NoError(ct, err, line)
		values[value] = true
	}
	return values
}
