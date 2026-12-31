// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package otel // import "go.opentelemetry.io/obi/pkg/export/otel"

import (
	"sync"
	"time"

	"github.com/hashicorp/golang-lru/v2/simplelru"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
)

// Runtime snapshots may arrive after the process exit event. Keep a minute
// of exits, with room for over 12,000 exits/minute and a hard limit on bursts.
const (
	terminatedPIDTTL  = time.Minute
	maxTerminatedPIDs = 16 * 1024
)

type PidServiceTracker struct {
	pidToService   map[app.PID]svc.UID
	pidGenerations map[app.PID]uint64
	servicePIDs    map[svc.UID]map[app.PID]struct{}
	terminatedPIDs *simplelru.LRU[app.PID, pidServiceGeneration]
	lock           sync.Mutex
	names          map[svc.ServiceNameNamespace]svc.UID
}

type pidServiceGeneration struct {
	uid        svc.UID
	generation uint64
	exitedAt   time.Time
}

func NewPidServiceTracker() PidServiceTracker {
	terminated, _ := simplelru.NewLRU[app.PID, pidServiceGeneration](maxTerminatedPIDs, nil)
	return PidServiceTracker{
		pidToService:   map[app.PID]svc.UID{},
		pidGenerations: map[app.PID]uint64{},
		servicePIDs:    map[svc.UID]map[app.PID]struct{}{},
		terminatedPIDs: terminated,
		lock:           sync.Mutex{},
		names:          map[svc.ServiceNameNamespace]svc.UID{},
	}
}

func (p *PidServiceTracker) AddPID(pid app.PID, uid svc.UID) {
	p.AddPIDWithGeneration(pid, uid, 0)
}

func (p *PidServiceTracker) AddPIDWithGeneration(pid app.PID, uid svc.UID, generation uint64) {
	p.lock.Lock()
	defer p.lock.Unlock()

	p.terminatedPIDs.Remove(pid)
	p.pidToService[pid] = uid
	p.pidGenerations[pid] = generation

	pids, ok := p.servicePIDs[uid]
	if !ok {
		pids = map[app.PID]struct{}{}
		n := uid.NameNamespace()
		p.names[n] = uid
	}
	pids[pid] = struct{}{}
	p.servicePIDs[uid] = pids
}

func (p *PidServiceTracker) RemovePID(pid app.PID) (bool, svc.UID) {
	p.lock.Lock()
	defer p.lock.Unlock()

	uid, ok := p.pidToService[pid]
	if ok {
		delete(p.pidToService, pid)
		now := time.Now()
		p.expireTerminatedPIDs(now)
		p.terminatedPIDs.Add(pid, pidServiceGeneration{uid: uid, generation: p.pidGenerations[pid], exitedAt: now})
		delete(p.pidGenerations, pid)

		if pids, exists := p.servicePIDs[uid]; exists {
			delete(pids, pid)
			if len(pids) == 0 {
				delete(p.servicePIDs, uid)
				n := uid.NameNamespace()
				delete(p.names, n)
				return true, uid
			}
			return false, svc.UID{}
		}
	}

	return false, svc.UID{}
}

// Called with lock held. Peek leaves entries ordered by exit time, so we
// only need to visit the expired prefix.
func (p *PidServiceTracker) expireTerminatedPIDs(now time.Time) {
	for {
		_, oldest, ok := p.terminatedPIDs.GetOldest()
		if !ok || now.Sub(oldest.exitedAt) < terminatedPIDTTL {
			return
		}
		p.terminatedPIDs.RemoveOldest()
	}
}

func (p *PidServiceTracker) TracksPID(pid app.PID) (svc.UID, bool) {
	p.lock.Lock()
	defer p.lock.Unlock()

	u, ok := p.pidToService[pid]

	return u, ok
}

func (p *PidServiceTracker) PIDLiveOrUnknown(pid app.PID, uid svc.UID, generation uint64) bool {
	p.lock.Lock()
	defer p.lock.Unlock()

	if trackedUID, ok := p.pidToService[pid]; ok {
		if !trackedUID.Equals(&uid) {
			return false
		}
		trackedGeneration := p.pidGenerations[pid]
		return trackedGeneration == 0 || generation == 0 || trackedGeneration == generation
	}
	if p.terminatedPIDs == nil {
		return true
	}
	p.expireTerminatedPIDs(time.Now())
	terminatedProcess, terminated := p.terminatedPIDs.Peek(pid)
	if !terminated || !terminatedProcess.uid.Equals(&uid) {
		return true
	}
	return generation != 0 && terminatedProcess.generation != generation
}

func (p *PidServiceTracker) ReplaceUID(staleUID, newUID svc.UID) {
	p.lock.Lock()
	defer p.lock.Unlock()

	if staleUID.Equals(&newUID) {
		return
	}

	stalePIDs, ok := p.servicePIDs[staleUID]
	if !ok {
		return
	}

	newPIDs, ok := p.servicePIDs[newUID]
	if !ok {
		newPIDs = map[app.PID]struct{}{}
		p.servicePIDs[newUID] = newPIDs
	}

	for pid := range stalePIDs {
		p.pidToService[pid] = newUID
		newPIDs[pid] = struct{}{}
	}

	delete(p.servicePIDs, staleUID)

	staleName := staleUID.NameNamespace()
	if p.names[staleName] == staleUID {
		delete(p.names, staleName)
	}
	p.names[newUID.NameNamespace()] = newUID
}

func (p *PidServiceTracker) Count() int {
	p.lock.Lock()
	defer p.lock.Unlock()

	return len(p.pidToService)
}

func (p *PidServiceTracker) ServiceLive(uid svc.UID) bool {
	p.lock.Lock()
	defer p.lock.Unlock()

	_, exists := p.servicePIDs[uid]

	return exists
}

func (p *PidServiceTracker) IsTrackingServerService(n svc.ServiceNameNamespace) bool {
	p.lock.Lock()
	defer p.lock.Unlock()

	_, ok := p.names[n]
	return ok
}
