// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package dotnettools // import "go.opentelemetry.io/obi/pkg/internal/dotnettools"

import (
	"debug/pe"
	"encoding/json"
	"path/filepath"
	"strings"

	"github.com/microsoft/go-winmd/winmd"
	"github.com/tidwall/jsonc"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	attr "go.opentelemetry.io/obi/pkg/export/attributes/names"
	"go.opentelemetry.io/obi/pkg/internal/langtools"
	"go.opentelemetry.io/obi/pkg/internal/otelenv"
)

const (
	assemblyProductNamespace = "System.Reflection"
	assemblyProductAttribute = "AssemblyProductAttribute"

	appSettingsFile              = "appsettings.json"
	maxAppSettingsBytes    int64 = 1024 * 1024
	resourceAttributesKey        = "OTEL_RESOURCE_ATTRIBUTES"
	defaultHostEnvironment       = "Production"
)

// ASP.NET Core applications read ASPNETCORE_ENVIRONMENT before DOTNET_ENVIRONMENT.
var hostEnvironmentVariables = []string{"ASPNETCORE_ENVIRONMENT", "DOTNET_ENVIRONMENT"}

// serviceNamespace prefers the namespace that the OpenTelemetry .NET SDK reads from the
// application configuration, and then the entry assembly Product.
func (s metadataSource) serviceNamespace(pid app.PID, root string, env map[string]string) string {
	cwd := s.cwd
	if cwd == "" {
		if processCWD, err := cwdForPID(pid); err == nil {
			cwd = processCWD
		}
	}

	if namespace := appSettingsNamespace(root, cwd, env); namespace != "" {
		return namespace
	}
	entry, ok := langtools.ResolveProcessPath(root, cwd, s.entry)
	if !ok {
		return ""
	}
	return assemblyProduct(entry)
}

// appSettingsNamespace reads service.namespace from OTEL_RESOURCE_ATTRIBUTES in the
// appsettings files of the content root, which .NET hosts default to the working
// directory. As in .NET configuration, the environment file overrides the base file.
func appSettingsNamespace(root, cwd string, env map[string]string) string {
	files := []string{appSettingsFile}
	if environment := hostEnvironment(env); environment != "" {
		files = []string{"appsettings." + environment + ".json", appSettingsFile}
	}

	for _, file := range files {
		attributes, ok := appSettingsResourceAttributes(root, cwd, file)
		if !ok {
			continue
		}
		namespace, _ := normalizeMetadataValue(resourceAttributesNamespace(attributes))
		return namespace
	}
	return ""
}

func hostEnvironment(env map[string]string) string {
	environment := defaultHostEnvironment
	for _, name := range hostEnvironmentVariables {
		if value := strings.TrimSpace(env[name]); value != "" {
			environment = value
			break
		}
	}
	if filepath.Base(environment) != environment {
		return ""
	}
	return environment
}

func appSettingsResourceAttributes(root, cwd, file string) (string, bool) {
	path, ok := langtools.ResolveProcessPath(root, cwd, file)
	if !ok {
		return "", false
	}
	data, _, err := langtools.ReadMetadataFile(path, maxAppSettingsBytes)
	if err != nil || data == nil {
		return "", false
	}

	var settings map[string]json.RawMessage
	if err := json.Unmarshal(jsonc.ToJSON(data), &settings); err != nil {
		return "", false
	}
	// .NET configuration keys are case-insensitive.
	for key, raw := range settings {
		if !strings.EqualFold(key, resourceAttributesKey) {
			continue
		}
		var attributes string
		if err := json.Unmarshal(raw, &attributes); err != nil {
			return "", false
		}
		return attributes, true
	}
	return "", false
}

func resourceAttributesNamespace(attributes string) string {
	var namespace string
	otelenv.ParseKeyValues(attributes, func(key, value string) {
		if key == string(attr.ServiceNamespace) {
			namespace = otelenv.DecodeValue(value)
		}
	})
	return namespace
}

// assemblyProduct returns the AssemblyProduct attribute of an assembly. The .NET SDK
// sets it to the assembly name unless the project sets Product, so that default does
// not group services.
func assemblyProduct(path string) string {
	file, _ := langtools.OpenMetadataFile(path, MaxAssemblyBytes)
	if file == nil {
		return ""
	}
	defer file.Close()

	peFile, err := pe.NewFile(file)
	if err != nil {
		return ""
	}
	defer peFile.Close()

	md, err := winmd.New(peFile)
	if err != nil || md.Tables == nil {
		return ""
	}

	name, ok := assemblyName(md)
	if !ok {
		return ""
	}
	product, ok := normalizeMetadataValue(productAttribute(md))
	if !ok || product == name {
		return ""
	}
	return product
}

func assemblyName(md *winmd.Metadata) (string, bool) {
	for assembly, err := range md.Tables.Assembly.All() {
		if err != nil {
			return "", false
		}
		return assembly.Name.String(), true
	}
	return "", false
}

func productAttribute(md *winmd.Metadata) string {
	decoder := winmd.NewCustomAttributeDecoder(md)
	for attribute, err := range md.Tables.CustomAttribute.All() {
		if err != nil {
			return ""
		}
		if attribute.Parent.Tag != winmd.HasCustomAttribute_Assembly {
			continue
		}
		name, namespace, ok := CustomAttributeType(md, attribute)
		if !ok || name != assemblyProductAttribute || namespace != assemblyProductNamespace {
			continue
		}
		value, err := decoder.Decode(attribute)
		if err != nil || len(value.FixedArguments) == 0 {
			return ""
		}
		product, _ := value.FixedArguments[0].Value.(string)
		return product
	}
	return ""
}
