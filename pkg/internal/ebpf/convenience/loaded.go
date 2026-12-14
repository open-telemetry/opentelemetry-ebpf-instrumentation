// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpfconvenience // import "go.opentelemetry.io/obi/pkg/internal/ebpf/convenience"

import (
	"errors"
	"log/slog"
	"maps"
	"os"
	"reflect"
	"slices"
	"sync"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

type objectID interface {
	ebpf.ProgramID | ebpf.MapID
}

type idSet[ID objectID] struct {
	kind      string
	ids       map[ID]struct{}
	getNextID func(ID) (ID, error)
	// Set when listing the IDs fails with EPERM, without CAP_SYS_ADMIN or under an LSM or
	// seccomp policy, so the set can't be pruned.
	disabled bool
}

// The IDs of the programs and maps that LoadSpec loads, so that OBI can tell its own objects
// from those of other tools, even when they run in the same process. The sets are shared
// by every OBI instance in the process, such as two Collector receivers.
var (
	loadedMu       sync.Mutex
	loadedPrograms = newIDSet("programs", ebpf.ProgramGetNextID)
	loadedMaps     = newIDSet("maps", ebpf.MapGetNextID)
)

func newIDSet[ID objectID](kind string, getNextID func(ID) (ID, error)) *idSet[ID] {
	return &idSet[ID]{kind: kind, ids: map[ID]struct{}{}, getNextID: getNextID}
}

func LoadedProgramIDs() []ebpf.ProgramID {
	loadedMu.Lock()
	defer loadedMu.Unlock()

	return loadedPrograms.sorted()
}

func LoadedMapIDs() []ebpf.MapID {
	loadedMu.Lock()
	defer loadedMu.Unlock()

	return loadedMaps.sorted()
}

// ForgetLoadedProgram removes a program the kernel no longer has. The kernel allocates
// program IDs cyclically, so a removed ID is not reused until the counter wraps.
func ForgetLoadedProgram(id ebpf.ProgramID) {
	loadedMu.Lock()
	defer loadedMu.Unlock()

	delete(loadedPrograms.ids, id)
}

// ForgetLoadedMap removes a map the kernel no longer has. Map IDs are allocated
// cyclically too.
func ForgetLoadedMap(id ebpf.MapID) {
	loadedMu.Lock()
	defer loadedMu.Unlock()

	delete(loadedMaps.ids, id)
}

// recordLoadedObjects records the programs and maps that LoadAndAssign assigned to objects.
// It also forgets the recorded objects the kernel no longer has, so the sets stay bounded
// when the internal BPF metrics, the only other callers of ForgetLoadedProgram and
// ForgetLoadedMap, are off.
func recordLoadedObjects(objects any) {
	programIDs := objectIDs(assignedObjects[*ebpf.Program](objects), programID)
	mapIDs := objectIDs(assignedObjects[*ebpf.Map](objects), mapID)

	loadedMu.Lock()
	defer loadedMu.Unlock()

	loadedPrograms.record(programIDs)
	loadedMaps.record(mapIDs)
}

func (s *idSet[ID]) record(ids []ID) {
	if s.disabled {
		return
	}

	if err := s.forgetRemoved(); err != nil {
		slog.Debug("not recording loaded BPF objects: the kernel refused to list their IDs", "kind", s.kind, "error", err)
		clear(s.ids)
		s.disabled = true
		return
	}

	s.add(ids)
}

func (s *idSet[ID]) sorted() []ID {
	return slices.Sorted(maps.Keys(s.ids))
}

func (s *idSet[ID]) add(ids []ID) {
	for _, id := range ids {
		s.ids[id] = struct{}{}
	}
}

func (s *idSet[ID]) forgetRemoved() error {
	for id := range s.ids {
		exists, err := s.exists(id)
		if errors.Is(err, unix.EPERM) {
			return err
		}

		if err == nil && !exists {
			delete(s.ids, id)
		}
	}

	return nil
}

func (s *idSet[ID]) exists(id ID) (bool, error) {
	nextID, err := s.getNextID(id - 1)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}

	if err != nil {
		return false, err
	}

	return nextID == id, nil
}

func objectIDs[T any, ID objectID](objects map[string]T, objectID func(T) (ID, error)) []ID {
	ids := make([]ID, 0, len(objects))
	for name, object := range objects {
		id, err := objectID(object)
		if err != nil {
			slog.Warn("can't record a loaded BPF object", "name", name, "error", err)
			continue
		}
		ids = append(ids, id)
	}

	return ids
}

func programID(program *ebpf.Program) (ebpf.ProgramID, error) {
	info, err := program.Info()
	if err != nil {
		return 0, err
	}

	id, ok := info.ID()
	if !ok {
		return 0, errors.New("the kernel does not report program IDs")
	}

	return id, nil
}

func mapID(bpfMap *ebpf.Map) (ebpf.MapID, error) {
	info, err := bpfMap.Info()
	if err != nil {
		return 0, err
	}

	id, ok := info.ID()
	if !ok {
		return 0, errors.New("the kernel does not report map IDs")
	}

	return id, nil
}

func assignedObjects[T any](objects any) map[string]T {
	assigned := map[string]T{}

	value := reflect.Indirect(reflect.ValueOf(objects))
	if value.Kind() == reflect.Struct {
		collectObjects(value, assigned)
	}

	return assigned
}

func collectObjects[T any](value reflect.Value, assigned map[string]T) {
	objectType := reflect.TypeFor[T]()
	for i := range value.NumField() {
		field := value.Type().Field(i)
		fieldValue := value.Field(i)

		// bpf2go groups the tagged fields into embedded structs that carry no tag.
		name := field.Tag.Get("ebpf")
		switch {
		case name == "" && field.Type.Kind() == reflect.Struct:
			collectObjects(fieldValue, assigned)
		case name != "" && field.Type == objectType && !fieldValue.IsNil():
			assigned[name] = fieldValue.Interface().(T)
		}
	}
}
