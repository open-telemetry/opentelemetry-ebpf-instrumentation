// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package procs // import "go.opentelemetry.io/obi/pkg/internal/procs"

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/sys/unix"

	"go.opentelemetry.io/obi/pkg/appolly/app"
)

// openat2 is overridden in tests to verify graceful fallback when the syscall
// is unavailable (for example on older RHEL 8 kernels without backports).
var openat2 = unix.Openat2

const (
	// Matches OVL_MAX_STACK in Linux fs/overlayfs/ovl_entry.h.
	maxOverlayLayers     = 500
	maxCandidateAttempts = 512
	maxMountInfoLineSize = 1 << 20
	hostRootPath         = "/proc/1/root"
	deletedPathSuffix    = " (deleted)"
)

var (
	errNotOverlayFile        = errors.New("file is not on overlayfs")
	errBackingFileUnverified = errors.New("overlayfs backing file could not be verified")
)

// FileIdentity identifies a file on its underlying filesystem using stat(2)
// device encoding (unix.Mkdev(major, minor)) and inode number.
type FileIdentity struct {
	Dev uint64
	Ino uint64
}

// FileIdentityFromKernel converts a Linux kernel s_dev (20-bit minor encoding)
// and inode number into stat(2) FileIdentity encoding.
func FileIdentityFromKernel(kernelDev, ino uint64) FileIdentity {
	const linuxMinorDeviceBits = 20
	const linuxMinorDeviceMask = (1 << linuxMinorDeviceBits) - 1

	major := uint32(kernelDev >> linuxMinorDeviceBits)
	minor := uint32(kernelDev & linuxMinorDeviceMask)
	return FileIdentity{
		Dev: unix.Mkdev(major, minor),
		Ino: ino,
	}
}

// IsOverlayFile reports whether file resides on an OverlayFS mount.
func IsOverlayFile(file *os.File) bool {
	if file == nil {
		return false
	}

	var stfs unix.Statfs_t
	if err := unix.Fstatfs(int(file.Fd()), &stfs); err != nil {
		return false
	}

	return stfs.Type == unix.OVERLAYFS_SUPER_MAGIC
}

// OpenBackingFile resolves an OverlayFS file handle to a newly opened,
// identity-verified host backing file so long-lived kernel references
// (uprobes, cached symbol readers) do not pin the container's OverlayFS mount.
//
// expected must come from a trustworthy kernel backing-inode source for original
// (such as uprobe_register capture). Returns (nil, err) when resolution is
// unavailable or cannot be verified; the caller always retains ownership of original.
func OpenBackingFile(pid app.PID, original *os.File, expected FileIdentity) (*os.File, error) {
	if original == nil || expected.Ino == 0 {
		return nil, errBackingFileUnverified
	}
	if !IsOverlayFile(original) {
		return nil, errNotOverlayFile
	}

	return openBackingFile(pid, original, expected, hostRootPath)
}

func openBackingFile(
	pid app.PID,
	original *os.File,
	expected FileIdentity,
	rootPath string,
) (*os.File, error) {
	fdPath, err := os.Readlink(selfFDPath(int(original.Fd())))
	if err != nil {
		return nil, fmt.Errorf("reading overlay fd path: %w", err)
	}

	mntID, err := mountIDForFile(original)
	if err != nil {
		return nil, fmt.Errorf("reading overlay mount id: %w", err)
	}

	mountInfo, err := readOverlayMountInfo(procPath(pid, "mountinfo"), mntID)
	if err != nil {
		return nil, err
	}

	relPath, ok := overlayRelativePath(fdPath, mountInfo.mountRoot, mountInfo.mountPoint)
	if !ok {
		return nil, errBackingFileUnverified
	}

	layers := parseOverlaySuperOptions(mountInfo.rawSuperOpts)
	candidates := layers.candidateLayers()
	if len(candidates) == 0 {
		return nil, errBackingFileUnverified
	}

	return openVerifiedBackingFile(rootPath, candidates, relPath, expected)
}

func mountIDForFile(file *os.File) (uint64, error) {
	var stx unix.Statx_t
	if err := unix.Statx(int(file.Fd()), "", unix.AT_EMPTY_PATH, unix.STATX_MNT_ID, &stx); err == nil &&
		stx.Mask&unix.STATX_MNT_ID != 0 {
		return stx.Mnt_id, nil
	}

	return mountIDFromFDInfo(int(file.Fd()))
}

func mountIDFromFDInfo(fd int) (uint64, error) {
	data, err := os.ReadFile("/proc/self/fdinfo/" + strconv.Itoa(fd))
	if err != nil {
		return 0, err
	}

	for line := range strings.SplitSeq(string(data), "\n") {
		value, ok := strings.CutPrefix(line, "mnt_id:")
		if !ok {
			continue
		}
		return strconv.ParseUint(strings.TrimSpace(value), 10, 64)
	}

	return 0, errors.New("mnt_id not found in fdinfo")
}

type overlayMountInfo struct {
	mountRoot    string
	mountPoint   string
	rawSuperOpts string
}

func readOverlayMountInfo(mountInfoPath string, mntID uint64) (overlayMountInfo, error) {
	f, err := os.Open(mountInfoPath)
	if err != nil {
		return overlayMountInfo{}, err
	}
	defer f.Close()

	wantPrefix := strconv.FormatUint(mntID, 10) + " "
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), maxMountInfoLineSize)

	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, wantPrefix) {
			continue
		}
		return parseOverlayMountInfoLine(line)
	}
	if err := scanner.Err(); err != nil {
		return overlayMountInfo{}, err
	}

	return overlayMountInfo{}, errBackingFileUnverified
}

func parseOverlayMountInfoLine(line string) (overlayMountInfo, error) {
	left, right, ok := strings.Cut(line, " - ")
	if !ok {
		return overlayMountInfo{}, errBackingFileUnverified
	}

	leftFields := strings.Fields(left)
	rightFields := strings.Fields(right)
	if len(leftFields) < 6 || len(rightFields) < 3 {
		return overlayMountInfo{}, errBackingFileUnverified
	}

	if rightFields[0] != "overlay" {
		return overlayMountInfo{}, errNotOverlayFile
	}

	return overlayMountInfo{
		mountRoot:    unescapeMountInfoOctal(leftFields[3]),
		mountPoint:   unescapeMountInfoOctal(leftFields[4]),
		rawSuperOpts: rightFields[2],
	}, nil
}

// overlayRelativePath maps a container fd path into the relative path inside
// an OverlayFS layer, enforcing component-boundary matching and rejecting "..".
func overlayRelativePath(fdPath, mountRoot, mountPoint string) (string, bool) {
	if fdPath == "" || !strings.HasPrefix(fdPath, "/") || strings.HasSuffix(fdPath, deletedPathSuffix) {
		return "", false
	}
	if mountPoint == "" || !strings.HasPrefix(mountPoint, "/") {
		return "", false
	}

	var withinMount string
	if mountPoint == "/" {
		withinMount = strings.TrimPrefix(fdPath, "/")
	} else {
		prefix := strings.TrimSuffix(mountPoint, "/") + "/"
		if !strings.HasPrefix(fdPath, prefix) {
			return "", false
		}
		withinMount = fdPath[len(prefix):]
	}

	relPath := withinMount
	if mountRoot != "" && mountRoot != "/" {
		if !strings.HasPrefix(mountRoot, "/") {
			return "", false
		}
		rootSub := strings.Trim(mountRoot, "/")
		if !isSafeRelativePath(rootSub) {
			return "", false
		}
		relPath = rootSub + "/" + withinMount
	}

	if !isSafeRelativePath(relPath) {
		return "", false
	}

	return relPath, true
}

func isSafeRelativePath(p string) bool {
	if p == "" || strings.HasPrefix(p, "/") || strings.HasSuffix(p, "/") {
		return false
	}

	for seg := range strings.SplitSeq(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}

	return true
}

type overlayLayers struct {
	upperDir  string
	workDir   string
	lowerDirs []string
	lowerPlus []string
	dataPlus  []string
}

func parseOverlaySuperOptions(rawSuperOpts string) overlayLayers {
	var layers overlayLayers

	for _, rawOpt := range splitUnescaped(rawSuperOpts, ',') {
		key, rawVal, ok := strings.Cut(rawOpt, "=")
		if !ok || rawVal == "" {
			continue
		}

		// Decode mountinfo seq_escape octal escapes once before parsing
		// overlay-level backslash escapes so backslashes are never double-decoded.
		switch key {
		case "upperdir":
			layers.upperDir = unescapeOverlayPath(unescapeMountInfoOctal(rawVal))
		case "workdir":
			layers.workDir = unescapeOverlayPath(unescapeMountInfoOctal(rawVal))
		case "lowerdir":
			// Split on unescaped literal ':' before decoding mountinfo octal
			// escapes so octal-escaped colons (\072) stay inside their segment
			// while seq_escape backslashes (\134:) still escape the delimiter.
			for _, rawSeg := range splitMountInfoLowerDirs(rawVal) {
				if rawSeg == "" {
					// Legacy data-only separator (lowerdir=a:b::c) produces an
					// empty segment; data layers after "::" are still valid candidates.
					continue
				}
				if len(layers.lowerDirs) >= maxOverlayLayers {
					break
				}
				layers.lowerDirs = append(layers.lowerDirs, unescapeOverlayPath(unescapeMountInfoOctal(rawSeg)))
			}
		case "lowerdir+":
			if len(layers.lowerPlus) < maxOverlayLayers {
				layers.lowerPlus = append(layers.lowerPlus, unescapeMountInfoOctal(rawVal))
			}
		case "datadir+":
			if len(layers.dataPlus) < maxOverlayLayers {
				layers.dataPlus = append(layers.dataPlus, unescapeMountInfoOctal(rawVal))
			}
		}
	}

	return layers
}

func (l overlayLayers) candidateLayers() []string {
	ordered := make([]string, 0, 1+len(l.lowerDirs)+len(l.lowerPlus)+len(l.dataPlus))
	if l.upperDir != "" {
		ordered = append(ordered, l.upperDir)
	}
	ordered = append(ordered, l.lowerDirs...)
	ordered = append(ordered, l.lowerPlus...)
	ordered = append(ordered, l.dataPlus...)

	baseRef := l.upperDir
	if !strings.HasPrefix(baseRef, "/") {
		baseRef = l.workDir
	}

	candidates := make([]string, 0, len(ordered))
	seen := make(map[string]struct{}, len(ordered))

	for _, layer := range ordered {
		if len(candidates) >= maxCandidateAttempts {
			break
		}
		for _, resolved := range resolveLayerCandidates(layer, baseRef) {
			if len(candidates) >= maxCandidateAttempts {
				break
			}
			if _, dup := seen[resolved]; dup {
				continue
			}
			seen[resolved] = struct{}{}
			candidates = append(candidates, resolved)
		}
	}

	return candidates
}

// resolveLayerCandidates resolves an absolute layer directly or derives at most
// two bounded host-absolute paths for relative containerd/runtime lowerdirs
// anchored to an absolute upperdir/workdir.
func resolveLayerCandidates(layer, absAnchor string) []string {
	if layer == "" {
		return nil
	}
	if strings.HasPrefix(layer, "/") {
		cleaned := path.Clean(layer)
		if !strings.HasPrefix(cleaned, "/") || cleaned == "/" {
			return nil
		}
		return []string{cleaned}
	}

	if !strings.HasPrefix(absAnchor, "/") || !isSafeRelativePath(layer) {
		return nil
	}

	cleanAnchor := path.Clean(absAnchor)
	depth := strings.Count(layer, "/") + 1

	var out []string
	if base, ok := stripPathSegments(cleanAnchor, depth); ok {
		out = append(out, path.Join(base, layer))
	}

	if parent := path.Dir(cleanAnchor); parent != "/" && parent != "." {
		alt := path.Join(parent, layer)
		if len(out) == 0 || alt != out[0] {
			out = append(out, alt)
		}
	}

	return out
}

func stripPathSegments(absPath string, count int) (string, bool) {
	cur := absPath
	for range count {
		next := path.Dir(cur)
		if next == cur {
			return "", false
		}
		cur = next
	}
	if cur == "" || cur == "." || cur == "/" {
		return "", false
	}
	return cur, true
}

func openVerifiedBackingFile(
	rootPath string,
	candidateLayers []string,
	relPath string,
	expected FileIdentity,
) (*os.File, error) {
	hostRootFD, err := unix.Open(rootPath, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("opening host root %s: %w", rootPath, err)
	}
	defer unix.Close(hostRootFD)

	layerHow := &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_IN_ROOT | unix.RESOLVE_NO_MAGICLINKS,
	}
	fileHow := &unix.OpenHow{
		Flags: unix.O_PATH | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH |
			unix.RESOLVE_NO_MAGICLINKS |
			unix.RESOLVE_NO_SYMLINKS |
			unix.RESOLVE_NO_XDEV,
	}

	attempts := 0
	for _, layer := range candidateLayers {
		if attempts >= maxCandidateAttempts {
			break
		}
		attempts++

		layerRel := strings.TrimPrefix(layer, "/")
		if layerRel == "" {
			continue
		}

		layerFD, err := openat2(hostRootFD, layerRel, layerHow)
		if err != nil {
			if errors.Is(err, unix.ENOSYS) {
				return nil, fmt.Errorf("openat2 unsupported: %w", err)
			}
			continue
		}

		candFD, err := openat2(layerFD, relPath, fileHow)
		_ = unix.Close(layerFD)
		if err != nil {
			if errors.Is(err, unix.ENOSYS) {
				return nil, fmt.Errorf("openat2 unsupported: %w", err)
			}
			continue
		}

		if !verifyBackingCandidateFD(candFD, expected) {
			_ = unix.Close(candFD)
			continue
		}

		readFD, err := unix.Openat(unix.AT_FDCWD, selfFDPath(candFD), unix.O_RDONLY|unix.O_CLOEXEC, 0)
		_ = unix.Close(candFD)
		if err != nil {
			return nil, fmt.Errorf("reopening verified backing file: %w", err)
		}

		return os.NewFile(uintptr(readFD), selfFDPath(readFD)), nil
	}

	return nil, errBackingFileUnverified
}

func verifyBackingCandidateFD(fd int, expected FileIdentity) bool {
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return false
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFREG {
		return false
	}
	if stat.Dev != expected.Dev || stat.Ino != expected.Ino {
		return false
	}

	var stfs unix.Statfs_t
	if err := unix.Fstatfs(fd, &stfs); err != nil {
		return false
	}

	return stfs.Type != unix.OVERLAYFS_SUPER_MAGIC
}

// splitUnescaped splits s on sep characters that are not preceded by an odd
// number of backslashes, preserving escape sequences for downstream decoders.
func splitUnescaped(s string, sep byte) []string {
	var parts []string
	start := 0
	escaped := false

	for i := range len(s) {
		if escaped {
			escaped = false
			continue
		}
		if s[i] == '\\' {
			escaped = true
			continue
		}
		if s[i] == sep {
			parts = append(parts, s[start:i])
			start = i + 1
		}
	}

	return append(parts, s[start:])
}

// splitMountInfoLowerDirs splits a raw mountinfo lowerdir= value on unescaped
// literal ':' delimiters before octal decoding. Any three-digit octal escape
// other than \134 (such as \072) is kept intact within its segment, while
// runs of \134 or literal '\' still determine whether a following ':' is escaped.
func splitMountInfoLowerDirs(rawVal string) []string {
	var parts []string
	start := 0
	trailingBackslashes := 0

	for i := 0; i < len(rawVal); {
		if rawVal[i] == '\\' {
			if i+3 < len(rawVal) &&
				isOctalDigit(rawVal[i+1]) &&
				isOctalDigit(rawVal[i+2]) &&
				isOctalDigit(rawVal[i+3]) {
				if rawVal[i+1] == '1' && rawVal[i+2] == '3' && rawVal[i+3] == '4' {
					trailingBackslashes++
				} else {
					trailingBackslashes = 0
				}
				i += 4
				continue
			}
			trailingBackslashes++
			i++
			continue
		}

		if rawVal[i] == ':' && trailingBackslashes%2 == 0 {
			parts = append(parts, rawVal[start:i])
			start = i + 1
		}
		trailingBackslashes = 0
		i++
	}

	return append(parts, rawVal[start:])
}

// unescapeMountInfoOctal decodes Linux seq_escape / mangle_path three-digit
// octal escape sequences (such as \040, \011, \012, \054, \072, \134) in a
// single pass without re-interpreting decoded backslashes.
func unescapeMountInfoOctal(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}

	var b strings.Builder
	b.Grow(len(s))

	for i := 0; i < len(s); {
		if s[i] == '\\' && i+3 < len(s) && isOctalDigit(s[i+1]) && isOctalDigit(s[i+2]) && isOctalDigit(s[i+3]) {
			val := (s[i+1]-'0')*64 + (s[i+2]-'0')*8 + (s[i+3] - '0')
			b.WriteByte(val)
			i += 4
			continue
		}
		b.WriteByte(s[i])
		i++
	}

	return b.String()
}

func isOctalDigit(c byte) bool {
	return c >= '0' && c <= '7'
}

// unescapeOverlayPath decodes single-pass overlayfs backslash escapes (\:, \,, \\).
func unescapeOverlayPath(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}

	var b strings.Builder
	b.Grow(len(s))

	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
		}
		b.WriteByte(s[i])
	}

	return b.String()
}

func selfFDPath(fd int) string {
	return "/proc/self/fd/" + strconv.Itoa(fd)
}

func procPath(pid app.PID, name string) string {
	return "/proc/" + strconv.Itoa(int(pid)) + "/" + name
}

type providedBackingKey struct {
	pid app.PID
	dev uint64
	ino uint64
}

type providedBackingEntry struct {
	token    uint64
	identity FileIdentity
}

var (
	providedBackingMu    sync.Mutex
	providedBackingSeq   uint64
	providedBackingTable = map[providedBackingKey][]providedBackingEntry{}
)

// ProvideBackingIdentity attaches a scoped backing FileIdentity for a
// synchronous executable registration call (such as GoSymbolRegistry.AddExecutable)
// without changing public v1 signatures. Always defer the returned release func.
// If concurrent callers provide conflicting identities for the same key,
// LookupProvidedBackingIdentity declines to return either until the conflict clears.
func ProvideBackingIdentity(pid app.PID, dev, ino uint64, backing FileIdentity) func() {
	if backing.Ino == 0 {
		return func() {}
	}

	key := providedBackingKey{pid: pid, dev: dev, ino: ino}
	providedBackingMu.Lock()
	providedBackingSeq++
	token := providedBackingSeq
	providedBackingTable[key] = append(providedBackingTable[key], providedBackingEntry{
		token:    token,
		identity: backing,
	})
	providedBackingMu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			providedBackingMu.Lock()
			defer providedBackingMu.Unlock()

			entries := providedBackingTable[key]
			entries = slices.DeleteFunc(entries, func(e providedBackingEntry) bool {
				return e.token == token
			})
			if len(entries) == 0 {
				delete(providedBackingTable, key)
			} else {
				providedBackingTable[key] = entries
			}
		})
	}
}

// LookupProvidedBackingIdentity returns the scoped backing FileIdentity
// supplied for (pid, dev, ino) when all active entries agree on one identity.
func LookupProvidedBackingIdentity(pid app.PID, dev, ino uint64) (FileIdentity, bool) {
	providedBackingMu.Lock()
	defer providedBackingMu.Unlock()

	entries := providedBackingTable[providedBackingKey{pid: pid, dev: dev, ino: ino}]
	if len(entries) == 0 {
		return FileIdentity{}, false
	}

	first := entries[0].identity
	for _, entry := range entries[1:] {
		if entry.identity != first {
			return FileIdentity{}, false
		}
	}

	return first, true
}
