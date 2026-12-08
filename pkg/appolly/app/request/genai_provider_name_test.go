// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package request

import (
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOpenAICompatibleProviderName(t *testing.T) {
	// The gateway names OBI v1 recognized are reported as configured.
	for _, configured := range []string{"litellm", "vllm", "localai", "openrouter", "openai", "anthropic"} {
		assert.Equal(t, configured, openAICompatibleProviderName(configured))
	}

	// Free-form names and the two new upstream providers keep their v1 value.
	for _, configured := range []string{"", "together", "fireworks", "LiteLLM", "acme-proxy", "mistral", "moonshot_ai"} {
		assert.Equal(t, "custom", openAICompatibleProviderName(configured))
	}
}

func TestGenAIProviderNamesMatchRegistry(t *testing.T) {
	path := filepath.Join("..", "..", "..", "..", "schemas", "obi", "groups", "gen_ai", "registry.yaml")
	body, err := os.ReadFile(path)
	require.NoError(t, err)

	// The provider enum is the first `members:` block in the file; stop at the
	// next attribute so later enums do not leak in.
	section := string(body)
	start := regexp.MustCompile(`(?m)^\s+- key: gen_ai\.provider\.name$`).FindStringIndex(section)
	require.NotNil(t, start, "gen_ai.provider.name not declared in %s", path)
	section = section[start[1]:]
	if end := regexp.MustCompile(`(?m)^\s+- key: gen_ai\.operation\.name$`).FindStringIndex(section); end != nil {
		section = section[:end[0]]
	}

	declared := map[string]struct{}{}
	for _, m := range regexp.MustCompile(`(?m)^\s+value: "([^"]+)"$`).FindAllStringSubmatch(section, -1) {
		declared[m[1]] = struct{}{}
	}
	require.NotEmpty(t, declared, "no enum members parsed from %s", path)

	assert.Equal(t, slices.Sorted(maps.Keys(declared)), slices.Sorted(maps.Keys(genAIProviderNames)))
}
