// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpfcommon // import "go.opentelemetry.io/obi/pkg/ebpf/common"

import (
	jvmruntime "go.opentelemetry.io/obi/pkg/appolly/app/runtime"
	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
)

func DecorateJVMGCEvent(filter ServiceFilter, event *jvmruntime.JVMGCEvent) bool {
	if filter == nil {
		return false
	}
	service, ok := ServiceForPID(filter, event.PID, event.PIDNamespaceID, PIDTypeKProbes)
	if ok {
		event.Service = service
	}
	return ok
}

func DecorateJVMRuntimeEvent(filter ServiceFilter, event *jvmruntime.JVMRuntimeEvent) bool {
	if filter == nil {
		return false
	}
	service, ok := ServiceForPID(filter, event.PID, event.PIDNamespaceID, PIDTypeKProbes)
	if !ok || service.SDKLanguage != svc.InstrumentableJava {
		return false
	}

	event.Service = service
	return true
}
