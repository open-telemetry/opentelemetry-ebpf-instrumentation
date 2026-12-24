// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/otel/attribute"

	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	"go.opentelemetry.io/obi/pkg/export/otel/otelcfg"
)

func TestKeepEnvVar(t *testing.T) {
	for _, name := range []string{
		"OTEL_SERVICE_NAME",
		"OTEL_RESOURCE_ATTRIBUTES",
		"OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
		"TMPDIR",
		"CLASSPATH",
		"SPRING_APPLICATION_NAME",
		"PYTHONPATH",
		"GEM_HOME",
		"npm_package_json",
		"DENO_NO_PACKAGE_JSON",
		"APP_NAME",
	} {
		assert.True(t, keepEnvVar(name), name)
	}

	for _, name := range []string{
		"PATH",
		"HOME",
		"KUBERNETES_SERVICE_HOST",
		"ORDERS_PORT_8080_TCP_ADDR",
		"ORDERS_SERVICE_PORT",
		"otel_service_name",
	} {
		assert.False(t, keepEnvVar(name), name)
	}
}

func TestKeptEnvVarsServeOTelReads(t *testing.T) {
	service := svc.Attrs{EnvVars: keptEnv(map[string]string{
		"OTEL_EXPORTER_OTLP_TRACES_ENDPOINT": "http://collector:4319",
		"OTEL_EXPORTER_OTLP_PROTOCOL":        "grpc",
		"OTEL_RESOURCE_ATTRIBUTES":           "deployment.environment=prod",
		"ORDERS_PORT_8080_TCP_ADDR":          "10.0.0.1",
	})}
	assert.Equal(t, map[string]string{
		"OTEL_EXPORTER_OTLP_TRACES_ENDPOINT": "http://collector:4319",
		"OTEL_EXPORTER_OTLP_PROTOCOL":        "grpc",
		"OTEL_RESOURCE_ATTRIBUTES":           "deployment.environment=prod",
	}, service.EnvVars)

	span := request.Span{
		Type:     request.EventTypeGRPCClient,
		Path:     "/custom.Exporter/Export",
		HostPort: 4319,
		Service:  service,
	}
	assert.True(t, span.IsExportTracesSpan(4317))
	assert.False(t, span.IsExportMetricsSpan(4317))

	assert.Equal(t,
		[]attribute.KeyValue{attribute.String("deployment.environment", "prod")},
		otelcfg.ResourceAttrsFromEnv(&service))
}

func keptEnv(environ map[string]string) map[string]string {
	kept := map[string]string{}
	for name, value := range environ {
		if keepEnvVar(name) {
			kept[name] = value
		}
	}
	return kept
}

// TestEnvVarReadsAreKept fails when code reads a process environment variable,
// by a literal or constant name, that discovery does not keep.
func TestEnvVarReadsAreKept(t *testing.T) {
	reads := 0
	err := filepath.WalkDir(filepath.Join("..", ".."), func(dir string, entry fs.DirEntry, err error) error {
		if err != nil || !entry.IsDir() {
			return err
		}
		pkgs, err := parser.ParseDir(token.NewFileSet(), dir, func(info fs.FileInfo) bool {
			return !strings.HasSuffix(info.Name(), "_test.go")
		}, 0)
		if err != nil {
			return err
		}
		for _, pkg := range pkgs {
			consts := stringConstants(pkg)
			ast.Inspect(pkg, func(node ast.Node) bool {
				index, ok := node.(*ast.IndexExpr)
				if !ok || !isEnvVarsMap(index.X) {
					return true
				}
				if name, ok := envVarName(index.Index, consts); ok {
					reads++
					assert.True(t, keepEnvVar(name), "%s reads %s, which discovery drops", dir, name)
				}
				return true
			})
		}
		return nil
	})
	require.NoError(t, err)
	assert.NotZero(t, reads)
}

func isEnvVarsMap(expr ast.Expr) bool {
	switch x := expr.(type) {
	case *ast.Ident:
		return x.Name == "env"
	case *ast.SelectorExpr:
		return x.Sel.Name == "EnvVars"
	}
	return false
}

func envVarName(expr ast.Expr, consts map[string]string) (string, bool) {
	switch x := expr.(type) {
	case *ast.BasicLit:
		name, err := strconv.Unquote(x.Value)
		return name, err == nil
	case *ast.Ident:
		name, ok := consts[x.Name]
		return name, ok
	}
	return "", false
}

func stringConstants(pkg *ast.Package) map[string]string {
	consts := map[string]string{}
	ast.Inspect(pkg, func(node ast.Node) bool {
		decl, ok := node.(*ast.GenDecl)
		if !ok || decl.Tok != token.CONST {
			return true
		}
		for _, spec := range decl.Specs {
			valueSpec := spec.(*ast.ValueSpec)
			for i, value := range valueSpec.Values {
				if name, ok := envVarName(value, nil); ok {
					consts[valueSpec.Names[i].Name] = name
				}
			}
		}
		return false
	})
	return consts
}
