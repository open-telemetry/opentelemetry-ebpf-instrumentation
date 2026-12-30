// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package kube // import "go.opentelemetry.io/obi/pkg/internal/kube"

import (
	"maps"

	attr "go.opentelemetry.io/obi/pkg/export/attributes/names"
	"go.opentelemetry.io/obi/pkg/kube/kubecache/informer"
)

// TopOwner assumes that the owners slice as returned by the informers' cache library,
// is sorted from lower-level to upper-level, so the last owner will be the top owner
// (e.g. the Deployment that owns the ReplicaSet that owns a Pod).
func TopOwner(pod *informer.PodInfo) *informer.Owner {
	if pod == nil || len(pod.Owners) == 0 {
		return nil
	}
	return pod.Owners[len(pod.Owners)-1]
}

// CachedObjMeta is a wrapper around the informer.ObjectMeta that also contains
// the OTEL resource metadata.
type CachedObjMeta struct {
	Meta             *informer.ObjectMeta
	OTELResourceMeta map[attr.Name]string
}

// SetContainerAttributes panics if the object is not a pod.
func (m *CachedObjMeta) SetContainerAttributes(attrs map[attr.Name]string, clusterName, containerName string) {
	pod := m.Meta.Pod

	attrs[attr.K8sNamespaceName] = m.Meta.Namespace
	attrs[attr.K8sPodName] = m.Meta.Name
	attrs[attr.K8sContainerName] = containerName
	attrs[attr.K8sNodeName] = pod.NodeName
	attrs[attr.K8sPodUID] = pod.Uid
	attrs[attr.K8sPodStartTime] = pod.StartTimeStr
	attrs[attr.K8sClusterName] = clusterName

	// ownerKind could be also "Pod", but we won't insert it as "owner" label to avoid
	// growing cardinality
	if topOwner := TopOwner(pod); topOwner != nil {
		attrs[attr.K8sOwnerName] = topOwner.Name
		attrs[attr.K8sKind] = topOwner.Kind
	}

	for _, owner := range pod.Owners {
		if kindLabel := OwnerLabelName(owner.Kind); kindLabel != "" {
			attrs[kindLabel] = owner.Name
		}
	}

	maps.Copy(attrs, m.OTELResourceMeta)
}

func OwnerLabelName(kind string) attr.Name {
	switch kind {
	case "Deployment":
		return attr.K8sDeploymentName
	case "StatefulSet":
		return attr.K8sStatefulSetName
	case "DaemonSet":
		return attr.K8sDaemonSetName
	case "ReplicaSet":
		return attr.K8sReplicaSetName
	case "Job":
		return attr.K8sJobName
	case "CronJob":
		return attr.K8sCronJobName
	default:
		return ""
	}
}
