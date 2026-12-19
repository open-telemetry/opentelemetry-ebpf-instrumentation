# Contributing to opentelemetry-ebpf-instrumentation (OBI)

The eBPF Instrumentation special interest group (SIG) meets regularly. See the
OpenTelemetry
[community](https://github.com/open-telemetry/community)
repo for information on this and other language SIGs.

See the [public meeting
notes](https://docs.google.com/document/d/1ZkmUT2EHKfgtLqrgx3WI8aBy2QNyZeTwSKXxe3DI6Pw/edit)
for a summary description of past meetings. To request edit access,
join the meeting or get in touch on
[Slack](https://cloud-native.slack.com/archives/C08P9L4FPKJ).

⚠️ Generative/Agentic code users, please read carefully our [OpenTelemetry eBPF Instrumentation Generative AI Policy](AI-POLICY.md) ⚠️

## Scope

It is important to note what this project is and is not intended to achieve.
This helps focus development to these intended areas and defines clear
functional boundaries for the project.

### What this project is

This project aims to provide auto-instrumentation functionality for applications using eBPF and other process-external technologies. It conforms to
OpenTelemetry standards and strives to be compatible with that ecosystem.

### What this project is not

* **A replacement for manual instrumentation**: Manual or SDK-based instrumentation can achieve a level of granularity that is beyond the scope of this project. For example, SDK instrumentation enables you to instrument the _inner machinery_ of a service, capturing highly detailed span information. In contrast, this project focuses on instrumenting incoming (server) and outgoing (client) service requests, without necessarily reporting internal spans.

## Development

For a Go development environment with Docker access (especially useful for non-Linux users),
see the [development container instructions](.devcontainer/README.md), including VS Code,
IntelliJ IDEA, and terminal workflows.

### Compiling the project

#### Requirements

- OBI requires Linux with Kernel 5.8 or higher with BPF Type Format [(BTF)](https://www.kernel.org/doc/html/latest/bpf/btf.html) enabled. BTF became enabled by default on most Linux distributions with kernel 5.14 or higher. You can check if your kernel has BTF enabled by verifying if `/sys/kernel/btf/vmlinux` exists on your system. If you need to recompile your kernel to enable BTF, the configuration option `CONFIG_DEBUG_INFO_BTF=y` must be set.
- It also supports RedHat-based distributions: RHEL8, CentOS 8, Rocky8, AlmaLinux8, and others, which ship a Kernel 4.18 that backports eBPF-related patches.
- eBPF enabled in the host.
- For instrumenting Go programs, compile with at least Go 1.17. OBI support Go applications built with a major **Go version no earlier than 3 versions** behind the current stable major release.

In addition, use the latest versions of the following components:

- `go`
- `clang`
- `docker`
- `make`

#### Compilation steps

Compiling OBI is a two-tier process: first, we need to build the eBPF code (written in C) and generate the Go bindings. There are two `Makefile` targets for that, `generate` and `docker-generate`. The difference between them is that `generate` will attempt to use the local clang/LLVM toolchain, whereas `docker-generate` pulls a Docker image containing all of the tooling required - this is also the target used by OBI's GitHub CI.
Once the eBPF files have been generated, we can use the `compile` `Makefile` target to build the main binary.

The embedded Java agent is committed as a text placeholder. `make compile` (also
used by `make build`), `make dev`, and `make debug` build it from source with Docker when it
is missing or still a placeholder. To use local Gradle instead, run
`make java-build` first. After changing Java or JNI sources, rerun
`make java-build` or `make java-docker-build` before compiling OBI.

```sh
make docker-generate # or make generate
make compile
```

Both generate targets build the eBPF code for amd64 and arm64. To iterate faster locally, `BPF_TARGETS` selects a single architecture, for example `make generate BPF_TARGETS=arm64`. A full generation compiles the packages in parallel, one process per CPU; `BPF_GENERATE_JOBS` sets a different number.

A convenience `Makefile` target called `dev` which invokes both the generation and compilation step is also provided:

```sh
make dev
```

#### Consuming OBI as a Go module

OBI needs generated eBPF bindings and an embedded Java agent in addition to its
Go sources. Go module downloads do not run the generation steps. The eBPF
bindings are not committed to Git, so a module download alone is insufficient
for a Linux build of OBI's instrumentation.

Use the `obi-v<version>-source-generated.tar.gz` archive from the matching
release, which includes both the eBPF artifacts and the source-built Java agent.
Extract it and point the consuming module at that directory:

```sh
go mod edit -replace=go.opentelemetry.io/obi=/absolute/path/to/obi-source
```

When consuming a Git checkout instead, check out the desired revision and run
`make docker-generate java-docker-build` in it before adding the replacement.
With local eBPF and Java build tools installed, use `make generate java-build`.
Rebuild the artifacts after their sources change. Do not build a distribution
with the Java placeholder: Go compilation succeeds once BPF is generated, but
agent-backed Java instrumentation will be unavailable.

The [Collector Builder example](examples/otel-collector/README.md) uses local
replacements for both OBI modules and follows the same preparation steps.

#### Installing `clang-format` hooks

OBI relies on `clang-format` for linting the C code, and as such, ships a convenience _pre-commit_ git hook that formats the code during the commit process. To enable/install this hook, simply do:

```sh
make install-hooks
```

#### Manually formatting the C code

```sh
make docker-clang-format # or make clang-format
```

#### Linting the C code

```sh
make docker-clang-tidy # or make clang-tidy
```

CI formats and lints the C code with the `clang-format` and `clang-tidy` from the generator image, the same LLVM build as the clang that `make docker-generate` uses. The `docker-` targets run that same version. `make clang-format`, `make clang-tidy` and the pre-commit hook use the local tools instead: install the same major version as the generator image, and point `CLANG_FORMAT` and `CLANG_TIDY` at them if they are not the default `clang-format` and `clang-tidy` in your `PATH`.

#### Checking the eBPF code with Coccinelle

```sh
make docker-coccicheck # or make coccicheck, with a local spatch
```

CI runs the [Coccinelle](https://coccinelle.gitlabpages.inria.fr/website/) rules in `scripts/coccinelle/` on the eBPF code. Each rule describes a bug pattern, such as a map value read after its entry is deleted, and the check fails on every match. Fix the code as the header comment of the rule says, for example by using or copying the data before the delete. A rule finds only the shape it describes. The check also fails when spatch can't parse a function that deletes a map entry; `scripts/coccinelle/macros.h` gives spatch simple definitions of OBI's macros.

A new rule `NAME.cocci` needs a test file `scripts/coccinelle/tests/NAME.c`: each line that must be reported ends with `// REPORT`, and no other line may be reported.

#### Formatting the Go code

```sh
make fmt
```

#### Linting the Go code

```sh
make lint
```

#### Running unit tests

```sh
make test
```

This runs the Go unit tests in short mode with the race detector, then tests the
collector. To run one package or test while iterating, use `go test -short` with
the package path and (optionally) a test-name pattern:

```sh
go test -short -count=1 ./pkg/obi
go test -short -count=1 -run '^TestConfig_Overrides$' ./pkg/obi
```

`-count=1` disables Go's test-result cache. The unit-test target also prepares
Kubernetes test assets and writes coverage data under `testoutput/`. If a narrow
`-run` pattern reports no tests to run, check the test name; short mode also
skips tests that explicitly opt out of it.

#### Running integration tests

```sh
make integration-test
```

Integration tests run OBI against test services in containers. They need a
Linux host with eBPF support and a reachable Docker daemon; test containers may
need elevated privileges. Generate the eBPF bindings first if they are absent
or stale (`make docker-generate`). The target runs the full suite and removes
its test resources before and after the run. Its preparation step also deletes
existing files under `testoutput/`, so save logs there elsewhere before running
it. On a fresh checkout, run `make prereqs` first; it creates the test output
directory and fetches the local Weaver schema registry required by these tests.
Build the embedded Java agent before running tests directly; the shared test
image consumes the JAR exported by the canonical `javaagent.Dockerfile`.
The `make integration-test` and `make integration-test-k8s` targets do this
automatically. Then run one test directly while iterating, for example:

```sh
make java-ensure-built
go test -v -count=1 -run '^TestMultiProcess$' -timeout 60m ./internal/test/integration
go test -v -count=1 -run '^TestSuite_ConfigV2Standalone$' -timeout 60m ./internal/test/integration
```

The integration package builds its OBI test image and requires Docker access.
Test output and service logs are written under `testoutput/`. If an interrupted
run leaves test resources behind, `make cleanup-integration-test` removes the
test Kind cluster and containers/images with the integration-test naming
prefixes; use it only when no other integration run is using them.

#### Running k8s integration tests

```sh
make integration-test-k8s
```

This separate suite creates a local Kind cluster and also requires Docker.
Protocol-specific OATS suites use the pinned OATS v0.11.0 CLI and are available
through `make oats-test-<suite>` targets; see the
[OATS test directories](internal/test/oats/) for the available suites. On a
local Linux host, the target generates BPF bindings and builds the `hatest-obi`
image from the current checkout. It installs OATS and gcx into the
ignored `.tools/oats/` directory and stores OATS output, Compose logs, and
Weaver reports under the suite's `build/` directory. CI supplies the
prebuilt `hatest-obi` image to each shard to avoid rebuilding it; the Java TLS
fixtures retain their dedicated Java-agent image builds.
Kernel/VM integration runs use dedicated CI VM setup and are not part of the
usual local test loop; see the [VM integration workflow](.github/workflows/workflow_integration_tests_vm.yml).

### Issues

Questions, bug reports, and feature requests can all be submitted as [issues](https://github.com/open-telemetry/opentelemetry-ebpf-instrumentation/issues/new) to this repository.

For nontrivial changes, especially architectural or core instrumentation
changes, we recommend discussing the approach with maintainers in an issue or
on [Slack](https://cloud-native.slack.com/archives/C08P9L4FPKJ) before
implementing it. This is a recommendation, not an approval process. Trivial
fixes do not need an issue.

Bug reports should focus on the problem: the observed and expected behavior, a
minimal reproducer, and the root cause if known. Do not include detailed
implementation proposals, patch walkthroughs, or speculative fixes, and avoid
framing the issue in a way that presupposes a particular solution. Discuss
implementation details in a PR, in the context of actual code. High-level design
discussions for nontrivial or architectural changes remain appropriate, as
described above.

## Finding Your First Contribution

For people that are trying to find a good first issue to work on, here is a good starting point:

* **Good first issues**: Browse issues labeled [`good first issue`](https://github.com/open-telemetry/opentelemetry-ebpf-instrumentation/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22) on GitHub. These are specifically curated for newcomers.
* **Help wanted**: Check issues labeled [`help wanted`](https://github.com/open-telemetry/opentelemetry-ebpf-instrumentation/issues?q=is%3Aissue+is%3Aopen+label%3A%22help+wanted%22) for tasks where maintainers are actively looking for contributors.
* **Fix TODOs and FIXMEs**: Search the codebase for `TODO` and `FIXME` comments. These mark known improvements and issues that the authors left for later — and are often small, self-contained tasks.

  ```sh
  grep -rn 'TODO\|FIXME' --include='*.go' --include='*.c' --include='*.h' .
  ```

* **Improve documentation**: Look for outdated, incomplete, or missing documentation. Clear docs are a valuable contribution and a great way to learn the codebase.

## Contribution Guidelines

Contributors must review, test, and understand all changes before submitting a PR. This applies equally to manually written and tool-generated code. Use of AI or other tools does not transfer responsibility — the contributor is fully accountable for the final patch.

Changes must be small and focused. Avoid unrelated edits, cleanup, or formatting changes. Maintainers may ask for large or mixed changes to be split before review.

Refactors are allowed but must be directly relevant to the change. Do not include opportunistic or drive-by refactoring.

All relevant build, lint, and test steps must pass locally before opening a PR.

PRs must be ready for review when submitted, not ready for validation. The contributor is responsible for verifying correctness before asking for a reviewer's time. If the implementation approach is still being discussed, open the PR as a [draft](https://github.blog/2019-02-14-introducing-draft-pull-requests/) instead.

GitHub communication must be written for human readers. Keep issue and PR
descriptions, reviews, and comments concise, specific, and easy to scan. Lead
with the relevant point, use short paragraphs or lists when helpful, and include
only the context needed to understand or act on the message. Avoid wall-of-text
reports, exhaustive restatements of the code, and a play-by-play of the work.

For detailed code and eBPF/C guidelines, see [AGENTS.md](AGENTS.md).

### Code Ownership

AI tools are permitted, but they do not change what is expected of contributors. Every line in a PR is your responsibility, regardless of how it was produced. If you cannot explain a change, do not submit it.

Reviewers will ask you to walk through your changes. Inability to explain the rationale, the approach, or the details of any part of a PR is grounds for rejection. This includes changes generated or suggested by AI tools.

**Avoid reimplementing existing code.** AI tools frequently generate new implementations of functionality that already exists in the codebase. Before introducing any new utility, helper, abstraction, or pattern, search the codebase first. Reviewers will reject code that duplicates existing functionality.

**Vet AI-generated plans and issue reports before filing.** If you use an AI tool to draft an issue, design proposal, or implementation plan, read it critically before submitting. Check that it accurately reflects the codebase, does not contradict existing architecture, and does not propose work that is already done. Unvetted AI output creates noise and wastes reviewer time.

## Pull Requests

### How to Send Pull Requests

Everyone is welcome to contribute code to `opentelemetry-ebpf-instrumentation` via
GitHub pull requests (PRs).

To create a new PR, fork the project in GitHub and clone the upstream
repo:

```sh
git clone https://github.com/open-telemetry/opentelemetry-ebpf-instrumentation
```

This would put the project in the `opentelemetry-ebpf-instrumentation` directory in
current working directory.

Enter the newly created directory and add your fork as a new remote:

```sh
git remote add <YOUR_FORK> git@github.com:<YOUR_GITHUB_USERNAME>/opentelemetry-ebpf-instrumentation
```

Check out a new branch, make modifications, run linters and tests, and push the branch to your fork:

```sh
git checkout -b <YOUR_BRANCH_NAME>
# edit files
make fmt
make lint
git add -p
git commit
git push <YOUR_FORK> <YOUR_BRANCH_NAME>
```

Open a pull request against the main `opentelemetry-ebpf-instrumentation` repo.

### How to Receive Comments

* If the PR is not ready for review, or its approach is still being discussed,
  please mark it as a
  [`draft`](https://github.blog/2019-02-14-introducing-draft-pull-requests/)
  (or put `[WIP]` in the title). Maintainers may also convert an existing PR to
  a draft.
* Make sure CLA is signed and CI is clear.

### How to Get PRs Merged

> [!IMPORTANT]
> In order to facilitate PR reviews, PRs should be made of atomic commits that can be individually reviewed, even if they end up being squashed at the time of merge.

A PR is considered **ready to merge** when:

* It has received at least one qualified approval[^2].

  For complex or sensitive PRs maintainers may require more than one qualified
  approval.

* All feedback has been addressed.
  * All PR comments and suggestions are resolved.
  * All GitHub Pull Request reviews with a status of "Request changes" have
    been addressed. Another review by the objecting reviewer with a different
    status can be submitted to clear the original review, or the review can be
    dismissed by a [Maintainer] when the issues from the original review have
    been addressed.
  * Any comments or reviews that cannot be resolved between the PR author and
    reviewers can be submitted to the community [Approver]s and [Maintainer]s
    during the weekly SIG meeting. If consensus is reached among the
    [Approver]s and [Maintainer]s during the SIG meeting the objections to the
    PR may be dismissed or resolved or the PR closed by a [Maintainer].
  * Any substantive changes to the PR require existing Approval reviews be
    cleared unless the approver explicitly states that their approval persists
    across changes. This includes changes resulting from other feedback.
    [Approver]s and [Maintainer]s can help in clearing reviews and they should
    be consulted if there are any questions.

>[!NOTE]
It’s often helpful to let the reporter resolve a comment or issue themselves, rather than resolving it on their behalf. This reduces back-and-forth and makes it easier to track which feedback is still pending.

* The PR branch is up to date with the base branch it is merging into.
  * To ensure this does not block the PR, it should be configured to allow
    maintainers to update it.

* All required GitHub workflows have succeeded.
* Urgent fix can take exception as long as it has been actively communicated
  among [Maintainer]s.

Any [Maintainer] can merge the PR once the above criteria have been met.

[^2]: A qualified approval is a GitHub Pull Request review with "Approve"
  status from an OpenTelemetry eBPF Instrumentation [Approver] or [Maintainer].

## Approvers and Maintainers

### Maintainers

* [Mario Macias](https://github.com/mariomac), Grafana
* [Mattia Meleleo](https://github.com/mmat11), Coralogix
* [Mike Dame](https://github.com/damemi), Odigos
* [Nikola Grcevski](https://github.com/grcevski), Grafana
* [Nimrod Avni](https://github.com/NimrodAvni78), Coralogix
* [Rafael Roquetto](https://github.com/rafaelroquetto), Grafana
* [Tyler Yahn](https://github.com/MrAlias), Splunk

For more information about the maintainer role, see the [community repository](https://github.com/open-telemetry/community/blob/main/guides/contributor/membership.md#maintainer).

### Approvers

* [Giuseppe Ognibene](https://github.com/pinoOgni), Coralogix
* [Haibin Zhang](https://github.com/NameHaibinZhang), Alibaba Cloud
* [Marc Tudurí](https://github.com/marctc), Grafana
* [Stephen Lang](https://github.com/skl), Grafana

For more information about the approver role, see the [community repository](https://github.com/open-telemetry/community/blob/main/guides/contributor/membership.md#approver).

### Become an Approver or a Maintainer

See the [community membership document in OpenTelemetry community
repo](https://github.com/open-telemetry/community/blob/main/guides/contributor/membership.md).

[Approver]: #approvers
[Maintainer]: #maintainers
