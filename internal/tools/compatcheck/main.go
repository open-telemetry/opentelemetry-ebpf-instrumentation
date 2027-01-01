// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/mod/modfile"
	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"
	"gopkg.in/yaml.v3"
)

const (
	coreModule = "go.opentelemetry.io/obi"
	repository = "open-telemetry/opentelemetry-ebpf-instrumentation"
	exitBreak  = 1
	exitError  = 2
)

type releaseClass string

const (
	releasePatch      releaseClass = "patch"
	releaseMinor      releaseClass = "minor"
	releaseMajor      releaseClass = "major"
	releaseIncomplete releaseClass = "incomplete"
)

type options struct {
	commandInputs   bool
	repoRoot        string
	targetRef       string
	targetBPF       string
	architectures   string
	releaseVersion  string
	releaseMetadata string
	reportPath      string
	apiReportDir    string
	cacheDir        string
}

type apiChange struct {
	TypeContext *apiSnapshot `json:"-"`
	Module      string       `json:"-"`
	Baseline    string       `json:"baseline"`
	Platform    string       `json:"platform"`
	Package     string       `json:"package,omitempty"`
	Command     string       `json:"command,omitempty"`
	FlagSet     string       `json:"flag_set,omitempty"`
	Identifier  string       `json:"identifier"`
	Before      string       `json:"before,omitempty"`
	After       string       `json:"after,omitempty"`
	Message     string       `json:"message"`
	Compatible  bool         `json:"-"`
	Unsupported bool         `json:"-"`
	Location    string       `json:"location,omitempty"`
	Reason      string       `json:"reason,omitempty"`

	constraintKey string
}

type baseline struct {
	Version       string `json:"version"`
	Commit        string `json:"commit"`
	ArchiveSHA256 string `json:"archive_sha256"`
	Platform      string `json:"platform"`
	Packages      int    `json:"packages,omitempty"`
	Inputs        int    `json:"inputs,omitempty"`
}

type report struct {
	FormatVersion        int            `json:"format_version"`
	APIReportsGenerated  bool           `json:"api_reports_generated"`
	Surface              string         `json:"surface"`
	Policy               string         `json:"policy"`
	BaseCommit           string         `json:"base_commit"`
	HeadCommit           string         `json:"head_commit"`
	WorkingTree          bool           `json:"working_tree_modified"`
	Platforms            []string       `json:"platforms"`
	Baselines            []baseline     `json:"baselines"`
	Findings             []apiChange    `json:"findings"`
	ExistingFindings     []apiChange    `json:"existing_findings"`
	Unclassified         []apiChange    `json:"unclassified_changes"`
	ExistingUnclassified []apiChange    `json:"existing_unclassified_changes"`
	ReleaseRequired      releaseClass   `json:"release_required"`
	RequiredRelease      releaseClass   `json:"required_release"`
	ReleaseBase          string         `json:"release_base,omitempty"`
	ProposedRelease      string         `json:"proposed_release,omitempty"`
	Error                string         `json:"error,omitempty"`
	InputCaptures        []inputCapture `json:"input_captures,omitempty"`
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	ctx, cancel := context.WithTimeout(ctx, 40*time.Minute)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	cancel()
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	var opts options
	flags := flag.NewFlagSet("compatcheck", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.BoolVar(&opts.commandInputs, "command-inputs", false, "compare flag declarations and direct OTEL_* environment reads in shipped commands instead of Go APIs")
	flags.StringVar(&opts.repoRoot, "repo", ".", "repository working tree to check")
	flags.StringVar(&opts.targetBPF, "target-bpf", "", "directory of generated target BPF bindings and bytecode (default: generate automatically)")
	flags.StringVar(&opts.targetRef, "target", "HEAD", "Git revision to compare the working tree against")
	flags.StringVar(&opts.architectures, "arch", "amd64,arm64", "Linux architectures to compare")
	flags.StringVar(&opts.releaseVersion, "release-version", "", "optional proposed core release version")
	flags.StringVar(&opts.reportPath, "report", "", "JSON report destination")
	flags.StringVar(&opts.apiReportDir, "api-report-dir", "", "directory for checked-in API change reports, including compatible additions")
	flags.StringVar(&opts.releaseMetadata, "release-metadata", "", "prefetched GitHub API responses; disables live metadata requests")
	flags.StringVar(&opts.cacheDir, "cache-dir", "", "verified release asset cache (default: testoutput/compatibility-cache)")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return exitError
	}
	if flags.NArg() != 0 {
		fmt.Fprintln(stderr, "compatcheck: unexpected positional arguments")
		return exitError
	}

	r := report{
		FormatVersion: 2, Surface: "go-api", Policy: "VERSIONING.md#go-module-api", RequiredRelease: releaseIncomplete, ReleaseRequired: releaseIncomplete, ProposedRelease: opts.releaseVersion,
		Baselines: []baseline{}, Findings: []apiChange{}, ExistingFindings: []apiChange{}, Unclassified: []apiChange{}, ExistingUnclassified: []apiChange{},
	}
	if opts.commandInputs {
		r.Surface = "command-inputs"
		r.Policy = "VERSIONING.md#cli-and-environment-variables"
	}
	err := check(ctx, opts, &r, stderr)
	if err != nil {
		r.Error = err.Error()
	}
	if opts.reportPath != "" {
		if writeErr := writeReport(opts.reportPath, &r); writeErr != nil {
			fmt.Fprintln(stderr, "compatcheck:", writeErr)
			return exitError
		}
	}
	printReport(stdout, &r)
	if err != nil {
		return exitError
	}
	if r.RequiredRelease == releaseMajor || (opts.releaseVersion != "" && r.ReleaseRequired == releaseMajor) {
		return exitBreak
	}
	if opts.releaseVersion != "" && r.ReleaseRequired == releaseMinor {
		for _, b := range r.Baselines {
			if semver.MajorMinor(b.Version) == semver.MajorMinor(opts.releaseVersion) {
				fmt.Fprintln(stdout, "Proposed patch release contains additions requiring a minor release.")
				return exitBreak
			}
		}
	}
	return 0
}

func check(ctx context.Context, opts options, r *report, progress io.Writer) (err error) {
	if opts.commandInputs && opts.apiReportDir != "" {
		return errors.New("-api-report-dir is only supported for Go API comparisons")
	}
	root, err := git(ctx, opts.repoRoot, "rev-parse", "--show-toplevel")
	if err != nil {
		return err
	}
	targetCommit, err := git(ctx, root, "rev-parse", "--verify", "--end-of-options", opts.targetRef+"^{commit}")
	if err != nil {
		return err
	}
	r.BaseCommit = targetCommit
	r.HeadCommit, err = git(ctx, root, "rev-parse", "--verify", "--end-of-options", "HEAD")
	if err != nil {
		return err
	}
	status, err := git(ctx, root, "status", "--porcelain")
	if err != nil {
		return err
	}
	r.WorkingTree = status != ""

	version, err := targetVersion(ctx, root, targetCommit)
	if err != nil {
		return err
	}
	if err := validateProposed(opts.releaseVersion, version); err != nil {
		return err
	}
	archs, err := parseArchitectures(opts.architectures)
	if err != nil {
		return err
	}
	if opts.cacheDir == "" {
		opts.cacheDir = filepath.Join(root, "testoutput", "compatibility-cache")
	}
	temp, err := os.MkdirTemp("", "obi-compatcheck-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(temp)
	targetRoot := filepath.Join(temp, "target")
	if _, err := git(ctx, root, "worktree", "add", "--detach", "--quiet", targetRoot, targetCommit); err != nil {
		return err
	}
	defer func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_, cleanupErr := git(cleanupCtx, root, "worktree", "remove", "--force", targetRoot)
		err = errors.Join(err, cleanupErr)
	}()
	for _, tree := range []struct{ name, root string }{{"target", targetRoot}, {"candidate", root}} {
		path, err := modulePath(tree.root)
		if err != nil {
			return fmt.Errorf("%s module: %w", tree.name, err)
		}
		if expected := coreModulePath(version); path != expected {
			return fmt.Errorf("%s module must be %s for target version %s; got %s", tree.name, expected, version, path)
		}
	}
	if err := prepareTargetBPF(ctx, targetRoot, opts.targetBPF, strings.Join(archs, ","), progress); err != nil {
		return err
	}

	client := newReleaseClient()
	client.metadataPath = opts.releaseMetadata
	releases, err := client.releases(ctx, version)
	if err != nil {
		return err
	}
	r.ReleaseBase = releases[len(releases)-1].Tag

	var introducedChanges, existingChanges []apiChange
	apiReports := map[string][]byte{}
	var targetReportDir string
	if opts.apiReportDir != "" {
		dir, err := filepath.Abs(opts.apiReportDir)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, dir)
		if err != nil {
			return err
		}
		if filepath.IsLocal(rel) {
			targetReportDir = filepath.Join(targetRoot, rel)
		}
	}
	for _, arch := range archs {
		platform := "linux/" + arch
		r.Platforms = append(r.Platforms, platform)
		if opts.commandInputs {
			introduced, existing, err := checkCommandInputs(ctx, client, releases, root, targetRoot, arch, opts.cacheDir, temp, r, progress)
			if err != nil {
				return err
			}
			introducedChanges = append(introducedChanges, introduced...)
			existingChanges = append(existingChanges, existing...)
			continue
		}
		fmt.Fprintln(progress, "Loading candidate Go API for", platform)
		candidate, err := loadAPI(ctx, root, arch)
		if err != nil {
			return fmt.Errorf("candidate %s: %w", platform, err)
		}
		fmt.Fprintln(progress, "Loading target Go API for", platform)
		target, err := loadAPI(ctx, targetRoot, arch)
		if err != nil {
			return fmt.Errorf("target %s: %w", platform, err)
		}
		for _, release := range releases {
			fmt.Fprintln(progress, "Comparing", release.Tag, "against candidate for", platform)
			source, info, err := client.source(ctx, release, opts.cacheDir, temp)
			if err != nil {
				return fmt.Errorf("baseline %s: %w", release.Tag, err)
			}
			old, err := loadAPI(ctx, source, arch)
			if err != nil {
				return fmt.Errorf("baseline %s %s: %w", release.Tag, platform, err)
			}
			info.Packages = len(old.Packages)
			info.Platform = platform
			r.Baselines = append(r.Baselines, info)
			headChanges, err := compareAPI(old, candidate, release.Tag, platform)
			if err != nil {
				return err
			}
			if opts.apiReportDir != "" && release.Tag == r.ReleaseBase {
				files, err := client.apiReportFiles(ctx, opts.apiReportDir, targetReportDir, release.Tag, arch, old, headChanges)
				if err != nil {
					return err
				}
				maps.Copy(apiReports, files)
			}
			baseChanges, err := compareAPI(old, target, release.Tag, platform)
			if err != nil {
				return err
			}
			introduced, existing := attributeChanges(headChanges, baseChanges)
			introducedChanges = append(introducedChanges, introduced...)
			existingChanges = append(existingChanges, existing...)
		}
	}
	for path, data := range apiReports {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(path, data, 0o644); err != nil {
			return err
		}
	}
	r.APIReportsGenerated = len(apiReports) > 0
	r.RequiredRelease = minimumRelease(introducedChanges, r.ReleaseBase)
	all := append(slices.Clone(introducedChanges), existingChanges...)
	r.Findings, r.Unclassified = actionableChanges(introducedChanges)
	r.ExistingFindings, r.ExistingUnclassified = actionableChanges(existingChanges)
	for _, changes := range [][]apiChange{r.Findings, r.ExistingFindings, r.Unclassified, r.ExistingUnclassified} {
		sortAPIChanges(changes)
	}
	r.ReleaseRequired = minimumRelease(all, r.ReleaseBase)
	for _, f := range all {
		if f.Unsupported {
			r.ReleaseRequired = releaseIncomplete
			break
		}
	}
	if len(r.Unclassified) > 0 {
		r.RequiredRelease = releaseIncomplete
		if opts.commandInputs {
			return errors.New("invocation compatibility could not be determined for a PR change")
		}
		return errors.New("source compatibility could not be determined for a PR change")
	}
	if opts.releaseVersion != "" && r.ReleaseRequired == releaseIncomplete {
		return errors.New("release assessment includes unresolved compatibility changes")
	}

	if opts.releaseVersion != "" {
		for _, b := range r.Baselines {
			if semver.Compare(opts.releaseVersion, b.Version) <= 0 {
				return fmt.Errorf("proposed release %s must be newer than baseline %s", opts.releaseVersion, b.Version)
			}
		}
	}
	return nil
}

func targetVersion(ctx context.Context, root, ref string) (string, error) {
	data, err := git(ctx, root, "show", ref+":versions.yaml")
	if err != nil {
		return "", err
	}
	var versions struct {
		Sets map[string]struct {
			Version string `yaml:"version"`
		} `yaml:"module-sets"`
	}
	if err := yaml.Unmarshal([]byte(data), &versions); err != nil {
		return "", err
	}
	version := versions.Sets["obi"].Version
	if !semver.IsValid(version) || semver.Compare(version, "v1.0.0") < 0 {
		return "", fmt.Errorf("target revision must identify a stable core release line from v1.0.0; got %q", version)
	}
	return version, nil
}

func validateProposed(proposed, target string) error {
	if proposed == "" {
		return nil
	}
	if !semver.IsValid(proposed) || strings.Split(proposed, "+")[0] != semver.Canonical(proposed) || semver.Major(proposed) != semver.Major(target) {
		return fmt.Errorf("proposed release %q must be valid semver on the target's %s module line", proposed, semver.Major(target))
	}
	return nil
}

// minimumRelease applies the release rules to classified changes.
// Only additions owned by the root module and absent from the latest release
// require a minor; compatible dependency updates remain patch-eligible.
func minimumRelease(changes []apiChange, latest string) releaseClass {
	minimum := releasePatch
	for _, f := range changes {
		if f.Unsupported {
			continue
		}
		if !f.Compatible {
			return releaseMajor
		}
		if f.Baseline == latest && f.Module == coreModulePath(latest) {
			minimum = releaseMinor
		}
	}
	return minimum
}

func coreModulePath(version string) string {
	if major := semver.Major(version); major != "v1" {
		return coreModule + "/" + major
	}
	return coreModule
}

func modulePath(root string) (string, error) {
	data, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		return "", err
	}
	path := modfile.ModulePath(data)
	if prefix, _, ok := module.SplitPathVersion(path); !ok || prefix != coreModule {
		return "", fmt.Errorf("expected core module %s with an optional /vN suffix for v2+, got %q", coreModule, path)
	}
	return path, nil
}

func parseArchitectures(value string) ([]string, error) {
	archs := strings.Split(value, ",")
	slices.Sort(archs)
	archs = slices.Compact(archs)
	for _, arch := range archs {
		if arch != "amd64" && arch != "arm64" {
			return nil, fmt.Errorf("unsupported architecture %q; use amd64 or arm64", arch)
		}
	}
	return archs, nil
}

func git(ctx context.Context, dir string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = dir
	output, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("git %s: %w: %s", args[0], err, strings.TrimSpace(string(output)))
	}
	return strings.TrimSpace(string(output)), nil
}

func writeReport(path string, r *report) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

func printReport(w io.Writer, r *report) {
	surface, inputs := "Go API", "public Go API"
	if r.Surface == "command-inputs" {
		surface, inputs = "Command input", "command input"
	}
	fmt.Fprintln(w, surface+" compatibility")
	fmt.Fprintf(w, "Candidate: %s; target: %s\n", r.HeadCommit, r.BaseCommit)
	if r.Error != "" {
		fmt.Fprintln(w, "INCOMPLETE:", r.Error)
	} else {
		fmt.Fprintf(w, "Minimum %s release class: %s\n", surface, r.RequiredRelease)
	}
	if r.Error == "" && len(r.Findings) == 0 {
		fmt.Fprintf(w, "No incompatible %s changes introduced by this PR.\n", inputs)
	}
	for _, f := range r.Findings {
		printDiagnostic(w, f)
	}
	for _, c := range r.Unclassified {
		printDiagnostic(w, c)
	}
	if r.ProposedRelease != "" {
		fmt.Fprintf(w, "\nFull candidate release assessment: %s\n", r.ReleaseRequired)
		for _, f := range r.ExistingFindings {
			printDiagnostic(w, f)
		}
		for _, c := range r.ExistingUnclassified {
			printDiagnostic(w, c)
		}
	}
	diagnostics := len(r.Findings) + len(r.Unclassified)
	if r.ProposedRelease != "" {
		diagnostics += len(r.ExistingFindings) + len(r.ExistingUnclassified)
	}
	if diagnostics > 0 {
		fmt.Fprintf(w, "\nPolicy: %s\n", r.Policy)
	}
}

func printDiagnostic(w io.Writer, c apiChange) {
	contract, kind := "source", "API"
	if strings.HasPrefix(c.Identifier, "flag ") || strings.HasPrefix(c.Identifier, "env ") {
		contract, kind = "invocation", "input"
	}
	if c.Unsupported {
		fmt.Fprintf(w, "\nerror: %s compatibility is unresolved for %s\n", contract, c.Identifier)
	} else {
		fmt.Fprintf(w, "\nerror: %s\n", c.Message)
	}
	if c.Location != "" {
		fmt.Fprintf(w, "  --> %s\n", c.Location)
	}
	api := c.Package
	if c.Command != "" {
		api = c.Command
		if c.FlagSet != "" {
			api += " (" + c.FlagSet + ")"
		}
	}
	if c.Identifier != "" && c.Identifier != c.Package {
		separator := "."
		if kind == "input" {
			separator = " "
		}
		api += separator + c.Identifier
	}
	fmt.Fprintf(w, "   = %s: %s\n   = baseline: %s (%s)\n", kind, api, c.Baseline, c.Platform)
	if c.Before != "" {
		fmt.Fprintf(w, "   = released:  %s\n", c.Before)
	}
	if c.After != "" {
		fmt.Fprintf(w, "   = candidate: %s\n", c.After)
	}
	if c.Reason != "" {
		fmt.Fprintf(w, "   = note: %s\n", c.Reason)
	}
	fmt.Fprintf(w, "   = help: %s\n", diagnosticHelp(c))
}

func diagnosticHelp(c apiChange) string {
	switch {
	case strings.HasPrefix(c.Identifier, "flag "), strings.HasPrefix(c.Identifier, "env "):
		return "Preserve the released input and its behavior; add a new optional input for incompatible behavior."
	case c.Unsupported && strings.Contains(c.Reason, "constant value"):
		return "Verify that existing uses retain their documented meaning; a value change alone is inconclusive."
	case c.Unsupported && strings.Contains(c.Reason, "type argument inference"):
		return "Preserve existing type argument inference, or add a new API for the relaxed constraints."
	case c.Unsupported:
		return "Keep the released type until source compatibility can be established for this replacement."
	case strings.Contains(c.Message, "added method to an existing interface"):
		return "Keep this interface unchanged so existing implementations still satisfy it; add a new interface."
	case strings.Contains(c.Message, ": removed"), c.Message == "package removed", strings.HasPrefix(c.Message, "package name changed from "):
		return "Restore this API under its released name so existing consumers continue to compile."
	case strings.Contains(c.Message, "old is comparable, new is not"):
		return "Existing equality checks and map keys no longer compile. Keep this type comparable."
	case strings.Contains(c.Message, "constraints changed"):
		return "Keep exported constraint type sets unchanged and keep generic APIs accepting the released type arguments."
	default:
		return "Keep the released declaration so existing callers compile; add a new API for the new behavior."
	}
}

func actionableChanges(changes []apiChange) ([]apiChange, []apiChange) {
	incompatible, unclassified := []apiChange{}, []apiChange{}
	for _, c := range changes {
		if c.Unsupported {
			unclassified = append(unclassified, c)
		} else if !c.Compatible {
			incompatible = append(incompatible, c)
		}
	}
	return incompatible, unclassified
}

// attributeChanges compares candidate and target deltas from the same releases.
// An unchanged diagnostic can omit a new signature or exposed-type change;
// compare those type contexts before treating a change as inherited.
func attributeChanges(head, base []apiChange) ([]apiChange, []apiChange) {
	keys := map[string]apiChange{}
	for _, f := range base {
		keys[changeKey(f)] = f
	}
	var introduced, existing []apiChange
	for _, f := range head {
		previous, inherited := keys[changeKey(f)]
		if inherited && f.TypeContext != nil {
			if detail := changedTypeContext(previous.TypeContext, f.TypeContext, f.Unsupported); detail != "" {
				inherited = false
				f.Reason = strings.TrimSpace(f.Reason + " Type context relative to the target: " + detail)
			}
		}
		f.TypeContext = nil
		if inherited {
			existing = append(existing, f)
		} else {
			introduced = append(introduced, f)
		}
	}
	return introduced, existing
}

func changeKey(f apiChange) string {
	owner := f.Package
	if f.Command != "" {
		owner = f.Command + "\x00" + f.FlagSet
	}
	message := f.Message
	if f.constraintKey != "" {
		message = f.constraintKey
	}
	return fmt.Sprintf("%s\x00%s\x00%s\x00%s\x00%t\x00%t\x00%s", f.Baseline, f.Platform, owner, f.Identifier, f.Compatible, f.Unsupported, message)
}

func sortAPIChanges(changes []apiChange) {
	slices.SortFunc(changes, func(a, b apiChange) int { return strings.Compare(changeKey(a), changeKey(b)) })
}
