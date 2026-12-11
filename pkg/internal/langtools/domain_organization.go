// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package langtools // import "go.opentelemetry.io/obi/pkg/internal/langtools"

import (
	"net"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// DomainOrganization returns the organization label of the host's registrable domain,
// for example "opentelemetry" for "go.opentelemetry.io".
func DomainOrganization(host string) string {
	if net.ParseIP(host) != nil {
		return ""
	}
	domain, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return ""
	}
	organization, _, _ := strings.Cut(domain, ".")
	return organization
}
