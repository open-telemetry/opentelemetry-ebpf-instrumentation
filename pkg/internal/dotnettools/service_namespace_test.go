// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package dotnettools

import (
	_ "embed"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
)

// Both assemblies are named Contoso.Orders.Api. See testdata/Makefile.
var (
	//go:embed testdata/product.dll.b64
	productAssembly string
	//go:embed testdata/default.dll.b64
	defaultAssembly string
)

func TestResolveServiceNamespace(t *testing.T) {
	t.Run("inference is opt-in", func(t *testing.T) {
		root := dotnetRoot(t)
		writeAssembly(t, filepath.Join(root, "app", "Contoso.Orders.Api.dll"), productAssembly)
		fileInfo := mockDotnetProcess(t, root, "/usr/bin/dotnet", []string{"Contoso.Orders.Api.dll"}, nil, nil)

		require.NoError(t, ResolveServiceMetadata(fileInfo, false))

		assert.Empty(t, fileInfo.ServiceAttrs().UID.Namespace)
	})

	t.Run("dotnet host uses the Product attribute", func(t *testing.T) {
		root := dotnetRoot(t)
		writeAssembly(t, filepath.Join(root, "app", "Contoso.Orders.Api.dll"), productAssembly)
		fileInfo := mockDotnetProcess(t, root, "/usr/bin/dotnet", []string{"Contoso.Orders.Api.dll"}, nil, nil)

		require.NoError(t, ResolveServiceMetadata(fileInfo, true))

		service := fileInfo.ServiceAttrs()
		assert.Equal(t, "Contoso.Orders.Api", service.UID.Name)
		assert.Equal(t, "Contoso.Orders", service.UID.Namespace)
		assert.True(t, service.AutoNamespace())
	})

	t.Run("application settings take precedence over the Product attribute", func(t *testing.T) {
		root := dotnetRoot(t)
		writeAssembly(t, filepath.Join(root, "app", "Contoso.Orders.Api.dll"), productAssembly)
		writeDotnetFile(t, filepath.Join(root, "app", "appsettings.json"),
			[]byte(`{"OTEL_RESOURCE_ATTRIBUTES": "service.namespace=Contoso.Sales"}`))
		fileInfo := mockDotnetProcess(t, root, "/app/Contoso.Orders.Api", nil, errors.New("must not inspect"), nil)

		require.NoError(t, ResolveServiceMetadata(fileInfo, true))

		assert.Equal(t, "Contoso.Sales", fileInfo.ServiceAttrs().UID.Namespace)
	})

	t.Run("default assembly metadata yields no namespace", func(t *testing.T) {
		root := dotnetRoot(t)
		writeAssembly(t, filepath.Join(root, "app", "Contoso.Orders.Api.dll"), defaultAssembly)
		fileInfo := mockDotnetProcess(t, root, "/usr/bin/dotnet", []string{"Contoso.Orders.Api.dll"}, nil, nil)

		require.NoError(t, ResolveServiceMetadata(fileInfo, true))

		assert.Empty(t, fileInfo.ServiceAttrs().UID.Namespace)
	})

	t.Run("explicit namespace is preserved", func(t *testing.T) {
		root := dotnetRoot(t)
		writeAssembly(t, filepath.Join(root, "app", "Contoso.Orders.Api.dll"), productAssembly)
		fileInfo := mockDotnetProcess(t, root, "/usr/bin/dotnet", []string{"Contoso.Orders.Api.dll"}, nil, nil)
		fileInfo.SetUID(svc.UID{Namespace: "production"})

		require.NoError(t, ResolveServiceMetadata(fileInfo, true))

		service := fileInfo.ServiceAttrs()
		assert.Equal(t, "Contoso.Orders.Api", service.UID.Name)
		assert.Equal(t, "production", service.UID.Namespace)
		assert.False(t, service.AutoNamespace())
	})
}

func TestAppSettingsNamespace(t *testing.T) {
	for _, test := range []struct {
		name  string
		env   map[string]string
		files map[string]string
		want  string
	}{
		{
			name:  "base file",
			files: map[string]string{"appsettings.json": `{"OTEL_RESOURCE_ATTRIBUTES": "team=checkout,service.namespace=Contoso.Orders"}`},
			want:  "Contoso.Orders",
		},
		{
			name: "comments, trailing commas and key case",
			files: map[string]string{"appsettings.json": `{
  // OpenTelemetry resource
  "otel_resource_attributes": "service.namespace=Contoso.Orders",
}`},
			want: "Contoso.Orders",
		},
		{
			name:  "percent-encoded value",
			files: map[string]string{"appsettings.json": `{"OTEL_RESOURCE_ATTRIBUTES": "service.namespace=Contoso%20Orders"}`},
			want:  "Contoso Orders",
		},
		{
			name: "Production is the default environment",
			files: map[string]string{
				"appsettings.json":            `{"OTEL_RESOURCE_ATTRIBUTES": "service.namespace=base"}`,
				"appsettings.Production.json": `{"OTEL_RESOURCE_ATTRIBUTES": "service.namespace=production"}`,
			},
			want: "production",
		},
		{
			name: "ASP.NET Core environment wins",
			env:  map[string]string{"ASPNETCORE_ENVIRONMENT": "Staging", "DOTNET_ENVIRONMENT": "Development"},
			files: map[string]string{
				"appsettings.Staging.json":     `{"OTEL_RESOURCE_ATTRIBUTES": "service.namespace=staging"}`,
				"appsettings.Development.json": `{"OTEL_RESOURCE_ATTRIBUTES": "service.namespace=development"}`,
			},
			want: "staging",
		},
		{
			name: "environment file replaces the base attributes",
			env:  map[string]string{"DOTNET_ENVIRONMENT": "Staging"},
			files: map[string]string{
				"appsettings.json":         `{"OTEL_RESOURCE_ATTRIBUTES": "service.namespace=base"}`,
				"appsettings.Staging.json": `{"OTEL_RESOURCE_ATTRIBUTES": "team=checkout"}`,
			},
		},
		{
			name: "environment file without attributes keeps the base file",
			env:  map[string]string{"DOTNET_ENVIRONMENT": "Staging"},
			files: map[string]string{
				"appsettings.json":         `{"OTEL_RESOURCE_ATTRIBUTES": "service.namespace=base"}`,
				"appsettings.Staging.json": `{"Logging": {}}`,
			},
			want: "base",
		},
		{
			name: "environment with a path only reads the base file",
			env:  map[string]string{"DOTNET_ENVIRONMENT": "../secrets"},
			files: map[string]string{
				"appsettings.json":            `{"OTEL_RESOURCE_ATTRIBUTES": "service.namespace=base"}`,
				"../appsettings.secrets.json": `{"OTEL_RESOURCE_ATTRIBUTES": "service.namespace=secrets"}`,
			},
			want: "base",
		},
		{
			name:  "non-string attributes",
			files: map[string]string{"appsettings.json": `{"OTEL_RESOURCE_ATTRIBUTES": {"service.namespace": "Contoso"}}`},
		},
		{
			name:  "malformed file",
			files: map[string]string{"appsettings.json": `{"OTEL_RESOURCE_ATTRIBUTES":`},
		},
		{name: "no files"},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := dotnetRoot(t)
			for name, contents := range test.files {
				writeDotnetFile(t, filepath.Join(root, "app", name), []byte(contents))
			}

			assert.Equal(t, test.want, appSettingsNamespace(root, "/app", test.env))
		})
	}

	t.Run("unknown working directory", func(t *testing.T) {
		root := dotnetRoot(t)
		writeDotnetFile(t, filepath.Join(root, "appsettings.json"),
			[]byte(`{"OTEL_RESOURCE_ATTRIBUTES": "service.namespace=Contoso"}`))

		assert.Empty(t, appSettingsNamespace(root, "", nil))
	})
}

func TestAssemblyProduct(t *testing.T) {
	t.Run("explicit Product", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "Contoso.Orders.Api.dll")
		writeAssembly(t, path, productAssembly)

		assert.Equal(t, "Contoso.Orders", assemblyProduct(path))
	})

	t.Run("SDK default is ignored", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "Contoso.Orders.Api.dll")
		writeAssembly(t, path, defaultAssembly)

		assert.Empty(t, assemblyProduct(path))
	})

	t.Run("symlink is ignored", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "target.dll")
		writeAssembly(t, target, productAssembly)
		path := filepath.Join(dir, "Contoso.Orders.Api.dll")
		require.NoError(t, os.Symlink(target, path))

		assert.Empty(t, assemblyProduct(path))
	})

	t.Run("not an assembly", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "Contoso.Orders.Api.dll")
		writeDotnetFile(t, path, []byte("MZ not a PE file"))

		assert.Empty(t, assemblyProduct(path))
	})
}

func dotnetRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	return root
}

func writeAssembly(t *testing.T, path, encoded string) {
	t.Helper()
	contents, err := base64.StdEncoding.DecodeString(encoded)
	require.NoError(t, err)
	writeDotnetFile(t, path, contents)
}
