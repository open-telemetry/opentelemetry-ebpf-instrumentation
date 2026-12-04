// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package k8s // import "go.opentelemetry.io/obi/pkg/internal/pipe/transform/k8s"

import (
	"errors"
	"log/slog"
	"time"

	"github.com/containers/common/pkg/cgroupv2"
	"github.com/hashicorp/golang-lru/v2/expirable"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/internal/helpers/container"
	ikube "go.opentelemetry.io/obi/pkg/internal/kube"
	"go.opentelemetry.io/obi/pkg/kube"
)

const (
	processCacheLen = 4096
	// bounds how long a reused pid keeps the container of the process that had it before
	processCacheTTL = time.Minute
)

// processPods finds the pod of the process that owns a socket. It labels hostNetwork pods,
// whose IP is their Node's.
type processPods struct {
	log        *slog.Logger
	store      *kube.Store
	infoForPID func(app.PID) (container.Info, error)
	// on cgroup v1 and hybrid hosts processes of different containers can share a cgroup id
	byCgroup bool
	// keyed by the cgroup id where it names a container (pure cgroup v2), else by the pid;
	// "" when the process is not in a container
	containerIDs *expirable.LRU[uint64, string]
}

func newProcessPods(store *kube.Store) *processPods {
	byCgroup, _ := cgroupv2.Enabled()
	return &processPods{
		log:          log(),
		store:        store,
		infoForPID:   container.InfoForPID,
		byCgroup:     byCgroup,
		containerIDs: expirable.NewLRU[uint64, string](processCacheLen, nil, processCacheTTL),
	}
}

func (p *processPods) pod(cgroupID uint64, pid uint32) *ikube.CachedObjMeta {
	key := uint64(pid)
	if p.byCgroup {
		key = cgroupID
	}

	containerID, ok := p.containerIDs.Get(key)
	if !ok {
		containerID, ok = p.lookupContainerID(pid)
		if !ok {
			return nil
		}
		p.containerIDs.Add(key, containerID)
	}
	if containerID == "" {
		return nil
	}

	// not cached: the pod can reach the store after its first socket
	return p.store.PodByContainerID(containerID)
}

// lookupContainerID returns false when the answer can't be cached: the process is gone, but
// another process in its cgroup may still answer.
func (p *processPods) lookupContainerID(pid uint32) (string, bool) {
	if pid == 0 {
		return "", false
	}

	info, err := p.infoForPID(app.PID(pid))
	if errors.Is(err, container.ErrContainerNotFound) {
		return "", true
	}
	if err != nil {
		p.log.Debug("can't find the container of the socket's process", "pid", pid, "error", err)
		return "", false
	}

	return info.ContainerID, true
}
