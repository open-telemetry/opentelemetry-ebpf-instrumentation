// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package jvmtools

import (
	"archive/zip"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	"go.opentelemetry.io/obi/pkg/appolly/discover/exec"
	attr "go.opentelemetry.io/obi/pkg/export/attributes/names"
)

func TestResolveServiceMetadata(t *testing.T) {
	t.Run("Spring Boot resource wins and manifest supplies version", func(t *testing.T) {
		root := t.TempDir()
		archivePath := filepath.Join(root, "app", "orders-1.2.3.jar")
		writeArchive(t, archivePath, map[string]string{
			"BOOT-INF/classes/application.properties": "spring.application.name=${app.name}\n",
			"META-INF/MANIFEST.MF": strings.Join([]string{
				"Manifest-Version: 1.0",
				"Implementation-Title: manifest-orders",
				"Implementation-Version: 1.2.3",
				"",
			}, "\r\n"),
		})
		fileInfo := mockJavaProcess(t, root, []string{"-jar", "/app/orders-1.2.3.jar"}, map[string]string{
			"APP_NAME": "spring-orders",
		})

		err := ResolveServiceMetadata(fileInfo, false)

		require.NoError(t, err)
		service := fileInfo.ServiceAttrs()
		assert.Equal(t, "spring-orders", service.UID.Name)
		assert.True(t, service.AutoName())
		assert.Equal(t, "1.2.3", service.Metadata[serviceVersion])
	})

	t.Run("manifest title wins over jar name", func(t *testing.T) {
		root := t.TempDir()
		archivePath := filepath.Join(root, "app", "orders-1.2.3.jar")
		writeArchive(t, archivePath, map[string]string{
			"META-INF/MANIFEST.MF": "Implementation-Title: Orders Service\r\nImplementation-Version: 2.0\r\n\r\n",
		})
		fileInfo := mockJavaProcess(t, root, []string{"-jar", "/app/orders-1.2.3.jar"}, nil)

		err := ResolveServiceMetadata(fileInfo, false)

		require.NoError(t, err)
		service := fileInfo.ServiceAttrs()
		assert.Equal(t, "Orders Service", service.UID.Name)
		assert.Equal(t, "2.0", service.Metadata[serviceVersion])
	})

	t.Run("explicit name still allows manifest version", func(t *testing.T) {
		root := t.TempDir()
		archivePath := filepath.Join(root, "app", "orders.jar")
		writeArchive(t, archivePath, map[string]string{
			"META-INF/MANIFEST.MF": "Implementation-Title: manifest-orders\r\nImplementation-Version: 2.0\r\n\r\n",
		})
		fileInfo := mockJavaProcess(t, root, []string{"-jar", "/app/orders.jar"}, nil)
		fileInfo.SetUID(svc.UID{Name: "explicit-orders"})

		err := ResolveServiceMetadata(fileInfo, false)

		require.NoError(t, err)
		service := fileInfo.ServiceAttrs()
		assert.Equal(t, "explicit-orders", service.UID.Name)
		assert.False(t, service.AutoName())
		assert.Equal(t, "2.0", service.Metadata[serviceVersion])
	})

	t.Run("explicit name and version skip process inspection", func(t *testing.T) {
		root := t.TempDir()
		expectedErr := errors.New("must not inspect")
		fileInfo := mockJavaProcessWithErrors(t, root, nil, nil, expectedErr, expectedErr)
		fileInfo.SetUID(svc.UID{Name: "explicit-orders"})
		fileInfo.SetMetadata(map[attr.Name]string{serviceVersion: "2.0"})

		err := ResolveServiceMetadata(fileInfo, false)

		require.NoError(t, err)
		service := fileInfo.ServiceAttrs()
		assert.Equal(t, "explicit-orders", service.UID.Name)
		assert.Equal(t, "2.0", service.Metadata[serviceVersion])
	})

	t.Run("jar name is the final Java-specific fallback", func(t *testing.T) {
		root := t.TempDir()
		archivePath := filepath.Join(root, "app", "orders-1.2.3.jar")
		writeArchive(t, archivePath, nil)
		fileInfo := mockJavaProcess(t, root, []string{"-jar", "/app/orders-1.2.3.jar"}, nil)

		err := ResolveServiceMetadata(fileInfo, false)

		require.NoError(t, err)
		assert.Equal(t, "orders-1.2.3", fileInfo.ServiceAttrs().UID.Name)
	})

	t.Run("plain main class has no Java-specific fallback", func(t *testing.T) {
		root := t.TempDir()
		require.NoError(t, os.MkdirAll(filepath.Join(root, "app", "classes"), 0o755))
		fileInfo := mockJavaProcess(t, root, []string{"-cp", "/app/classes", "com.example.Main"}, nil)

		err := ResolveServiceMetadata(fileInfo, false)

		require.NoError(t, err)
		assert.Empty(t, fileInfo.ServiceAttrs().UID.Name)
	})

	t.Run("process lookup failure is returned", func(t *testing.T) {
		root := t.TempDir()
		expectedErr := errors.New("process disappeared")
		fileInfo := mockJavaProcessWithErrors(t, root, nil, map[string]string{
			"SPRING_APPLICATION_NAME": "orders",
		}, expectedErr, expectedErr)

		err := ResolveServiceMetadata(fileInfo, false)

		require.ErrorIs(t, err, expectedErr)
		assert.Empty(t, fileInfo.ServiceAttrs().UID.Name)
	})

	t.Run("namespace is not inferred by default", func(t *testing.T) {
		root := t.TempDir()
		writeArchive(t, filepath.Join(root, "app", "orders.jar"), map[string]string{
			"META-INF/maven/com.acme/orders/pom.properties": "",
		})
		fileInfo := mockJavaProcess(t, root, []string{"-jar", "/app/orders.jar"}, nil)

		err := ResolveServiceMetadata(fileInfo, false)

		require.NoError(t, err)
		assert.Empty(t, fileInfo.ServiceAttrs().UID.Namespace)
	})
}

func TestResolveServiceVersion(t *testing.T) {
	manifest := "Implementation-Version: 1.0-manifest\r\n\r\n"
	for _, entry := range []string{buildInfoResource, bootClassesPrefix + buildInfoResource} {
		t.Run("build info at "+entry+" wins over manifest", func(t *testing.T) {
			root := t.TempDir()
			writeArchive(t, filepath.Join(root, "app", "orders.jar"), map[string]string{
				manifestResource: manifest,
				entry:            "build.group=com.acme\nbuild.version=2.0-build\n",
			})
			fileInfo := mockJavaProcess(t, root, []string{"-jar", "/app/orders.jar"}, nil)

			require.NoError(t, ResolveServiceMetadata(fileInfo, false))

			assert.Equal(t, "2.0-build", fileInfo.ServiceAttrs().Metadata[serviceVersion])
		})
	}

	t.Run("build info in a classes directory", func(t *testing.T) {
		root := t.TempDir()
		classes := filepath.Join(root, "app", "classes")
		require.NoError(t, os.MkdirAll(filepath.Join(classes, "META-INF"), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(classes, buildInfoResource), []byte("build.version=3.0\n"), 0o644))
		fileInfo := mockJavaProcess(t, root, []string{"-cp", "/app/classes", "com.acme.Main"}, nil)

		require.NoError(t, ResolveServiceMetadata(fileInfo, false))

		assert.Equal(t, "3.0", fileInfo.ServiceAttrs().Metadata[serviceVersion])
	})

	t.Run("symlinked META-INF in a classes directory is not followed", func(t *testing.T) {
		root := t.TempDir()
		outside := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(outside, "build-info.properties"), []byte("build.version=outside\n"), 0o644))
		classes := filepath.Join(root, "app", "classes")
		require.NoError(t, os.MkdirAll(classes, 0o755))
		require.NoError(t, os.Symlink(outside, filepath.Join(classes, "META-INF")))
		fileInfo := mockJavaProcess(t, root, []string{"-cp", "/app/classes", "com.acme.Main"}, nil)

		require.NoError(t, ResolveServiceMetadata(fileInfo, false))

		assert.Empty(t, fileInfo.ServiceAttrs().Metadata[serviceVersion])
	})

	t.Run("archive root build info wins over the classes copy", func(t *testing.T) {
		root := t.TempDir()
		writeArchive(t, filepath.Join(root, "app", "orders.jar"), map[string]string{
			buildInfoResource:                     "build.version=root\n",
			bootClassesPrefix + buildInfoResource: "build.version=classes\n",
		})
		fileInfo := mockJavaProcess(t, root, []string{"-jar", "/app/orders.jar"}, nil)

		require.NoError(t, ResolveServiceMetadata(fileInfo, false))

		assert.Equal(t, "root", fileInfo.ServiceAttrs().Metadata[serviceVersion])
	})

	t.Run("first classpath root with build info wins", func(t *testing.T) {
		root := t.TempDir()
		writeArchive(t, filepath.Join(root, "app", "lib", "first.jar"), nil)
		writeArchive(t, filepath.Join(root, "app", "lib", "second.jar"), map[string]string{
			buildInfoResource: "build.version=second\n",
		})
		writeArchive(t, filepath.Join(root, "app", "lib", "third.jar"), map[string]string{
			buildInfoResource: "build.version=third\n",
		})
		classpath := "/app/lib/first.jar:/app/lib/second.jar:/app/lib/third.jar"
		fileInfo := mockJavaProcess(t, root, []string{"-cp", classpath, "com.acme.Main"}, nil)

		require.NoError(t, ResolveServiceMetadata(fileInfo, false))

		assert.Equal(t, "second", fileInfo.ServiceAttrs().Metadata[serviceVersion])
	})

	t.Run("build info without a version falls back to the manifest", func(t *testing.T) {
		root := t.TempDir()
		writeArchive(t, filepath.Join(root, "app", "orders.jar"), map[string]string{
			manifestResource:  manifest,
			buildInfoResource: "build.group=com.acme\nbuild.name=orders\n",
		})
		fileInfo := mockJavaProcess(t, root, []string{"-jar", "/app/orders.jar"}, nil)

		require.NoError(t, ResolveServiceMetadata(fileInfo, false))

		assert.Equal(t, "1.0-manifest", fileInfo.ServiceAttrs().Metadata[serviceVersion])
	})

	t.Run("explicit version is not replaced by build info", func(t *testing.T) {
		root := t.TempDir()
		writeArchive(t, filepath.Join(root, "app", "orders.jar"), map[string]string{
			buildInfoResource: "build.version=2.0-build\n",
		})
		fileInfo := mockJavaProcess(t, root, []string{"-jar", "/app/orders.jar"}, nil)
		fileInfo.SetMetadata(map[attr.Name]string{serviceVersion: "explicit"})

		require.NoError(t, ResolveServiceMetadata(fileInfo, false))

		service := fileInfo.ServiceAttrs()
		assert.Equal(t, "explicit", service.Metadata[serviceVersion])
		assert.Equal(t, "orders", service.UID.Name)
	})
}

// The integration test JAR (javatestserver) has no build-info.properties, so this
// reproduces its layout with Spring Boot build info to cover all three attributes.
func TestResolveSpringBootFatJar(t *testing.T) {
	root := t.TempDir()
	writeArchive(t, filepath.Join(root, "greeting-service-1.2.0.jar"), map[string]string{
		manifestResource: strings.Join([]string{
			"Manifest-Version: 1.0",
			"Implementation-Title: greeting-service",
			"Implementation-Version: 1.2.0",
			"Main-Class: org.springframework.boot.loader.launch.JarLauncher",
			"Start-Class: de.fstab.demo.greeting.Application",
			"Spring-Boot-Classes: BOOT-INF/classes/",
			"",
		}, "\r\n"),
		"BOOT-INF/classes/application.properties":                      "server.port=8085\n",
		"BOOT-INF/classes/de/fstab/demo/greeting/Application.class":    "",
		"BOOT-INF/lib/spring-web.jar":                                  "",
		"META-INF/maven/de.fstab.demo/greeting-service/pom.properties": "groupId=de.fstab.demo\n",
		bootClassesPrefix + buildInfoResource:                          "build.group=de.fstab.demo\nbuild.version=1.2.0-build.7\n",
	})
	fileInfo := mockJavaProcess(t, root, []string{"-jar", "/greeting-service-1.2.0.jar"}, nil)

	require.NoError(t, ResolveServiceMetadata(fileInfo, true))

	service := fileInfo.ServiceAttrs()
	assert.Equal(t, "greeting-service", service.UID.Name)
	assert.True(t, service.AutoName())
	assert.Equal(t, "1.2.0-build.7", service.Metadata[serviceVersion])
	assert.Equal(t, "fstab", service.UID.Namespace)
	assert.True(t, service.AutoNamespace())
}

func TestSpringApplicationGroupSources(t *testing.T) {
	t.Run("system property", func(t *testing.T) {
		root := t.TempDir()
		writeArchive(t, filepath.Join(root, "app", "orders.jar"), nil)
		fileInfo := mockJavaProcess(t, root, []string{"-Dspring.application.group=payments", "-jar", "/app/orders.jar"}, nil)

		require.NoError(t, ResolveServiceMetadata(fileInfo, true))

		assert.Equal(t, "payments", fileInfo.ServiceAttrs().UID.Namespace)
	})

	t.Run("yaml in the working directory", func(t *testing.T) {
		root := t.TempDir()
		writeArchive(t, filepath.Join(root, "app", "orders.jar"), nil)
		yamlConfig := "spring:\n  application:\n    name: orders\n    group: checkout\n"
		require.NoError(t, os.WriteFile(filepath.Join(root, "app", "application.yml"), []byte(yamlConfig), 0o644))
		fileInfo := mockJavaProcess(t, root, []string{"-jar", "/app/orders.jar"}, nil)

		require.NoError(t, ResolveServiceMetadata(fileInfo, true))

		service := fileInfo.ServiceAttrs()
		assert.Equal(t, "orders", service.UID.Name)
		assert.Equal(t, "checkout", service.UID.Namespace)
	})

	t.Run("bootstrap properties on the classpath", func(t *testing.T) {
		root := t.TempDir()
		writeArchive(t, filepath.Join(root, "app", "orders.jar"), map[string]string{
			"bootstrap.properties": "spring.application.group=billing\n",
		})
		fileInfo := mockJavaProcess(t, root, []string{"-jar", "/app/orders.jar"}, nil)

		require.NoError(t, ResolveServiceMetadata(fileInfo, true))

		assert.Equal(t, "billing", fileInfo.ServiceAttrs().UID.Namespace)
	})

	t.Run("unresolved placeholder falls through to later sources", func(t *testing.T) {
		root := t.TempDir()
		writeArchive(t, filepath.Join(root, "app", "orders.jar"), map[string]string{
			"META-INF/maven/com.acme/orders/pom.properties": "",
		})
		fileInfo := mockJavaProcess(t, root, []string{"-jar", "/app/orders.jar", "--spring.application.group=${MISSING}"}, nil)

		require.NoError(t, ResolveServiceMetadata(fileInfo, true))

		assert.Equal(t, "acme", fileInfo.ServiceAttrs().UID.Namespace)
	})
}

func TestMavenCoordinatesFromEntry(t *testing.T) {
	for entry, expected := range map[string]string{
		"META-INF/maven/com.acme/orders/pom.properties":       "com.acme",
		"META-INF/maven/com.acme/orders/pom.xml":              "",
		"META-INF/maven/com.acme/pom.properties":              "",
		"META-INF/maven/com.acme/orders/extra/pom.properties": "",
		"META-INF/maven//orders/pom.properties":               "",
		"BOOT-INF/classes/META-INF/maven/a/b/pom.properties":  "",
	} {
		t.Run(entry, func(t *testing.T) {
			coordinates, _ := mavenCoordinatesFromEntry(entry)
			assert.Equal(t, expected, coordinates.groupID)
		})
	}
}

func TestResolveServiceNamespace(t *testing.T) {
	tests := []struct {
		name     string
		files    map[string]string
		args     []string
		env      map[string]string
		expected string
	}{
		{
			name: "Spring application group wins",
			files: map[string]string{
				"BOOT-INF/classes/application.properties":       "spring.application.group=${TEAM}\n",
				"META-INF/maven/com.acme/orders/pom.properties": "",
			},
			env:      map[string]string{"TEAM": "payments"},
			expected: "payments",
		},
		{
			name:     "Spring application group from program arguments",
			args:     []string{"--spring.application.group=checkout"},
			expected: "checkout",
		},
		{
			name:     "Spring application group from the environment",
			env:      map[string]string{"SPRING_APPLICATION_GROUP": "billing"},
			expected: "billing",
		},
		{
			name: "build info group wins over Maven groupId and main class",
			files: map[string]string{
				"META-INF/maven/com.acme/orders/pom.properties": "",
				bootClassesPrefix + buildInfoResource:           "build.group=uk.co.other\n",
				manifestResource:                                "Main-Class: io.example.Main\r\n\r\n",
			},
			expected: "other",
		},
		{
			name: "Maven groupId wins over main class",
			files: map[string]string{
				"META-INF/maven/com.acme/orders/pom.properties": "",
				manifestResource: "Main-Class: io.example.Main\r\n\r\n",
			},
			expected: "acme",
		},
		{
			name: "build info without a usable group falls back to Maven groupId",
			files: map[string]string{
				"META-INF/maven/com.acme/orders/pom.properties": "",
				buildInfoResource: "build.group=orders\nbuild.version=1.0\n",
			},
			expected: "acme",
		},
		{
			name: "shaded archive uses the artifact named by the archive",
			files: map[string]string{
				"META-INF/maven/com.google.guava/guava/pom.properties":        "",
				"META-INF/maven/io.github.acme/orders/pom.properties":         "",
				"META-INF/maven/io.github.other/orders-client/pom.properties": "",
			},
			expected: "acme",
		},
		{
			name: "single Maven entry of a dependency falls back to main class",
			files: map[string]string{
				"META-INF/maven/com.google.guava/guava/pom.properties": "",
				manifestResource: "Main-Class: com.acme.orders.Main\r\n\r\n",
			},
			expected: "acme",
		},
		{
			name: "shaded archive without a matching artifact falls back to main class",
			files: map[string]string{
				"META-INF/maven/com.google.guava/guava/pom.properties": "",
				"META-INF/maven/org.slf4j/slf4j-api/pom.properties":    "",
				manifestResource: "Main-Class: uk.co.acme.orders.Main\r\n\r\n",
			},
			expected: "acme",
		},
		{
			name: "Spring Boot start class",
			files: map[string]string{
				manifestResource: "Main-Class: org.springframework.boot.loader.launch.JarLauncher\r\n" +
					"Start-Class: com.github.acme.orders.OrdersApplication\r\n\r\n",
			},
			expected: "acme",
		},
		{
			name: "launcher main class is ignored",
			files: map[string]string{
				manifestResource: "Main-Class: io.quarkus.bootstrap.runner.QuarkusEntryPoint\r\n\r\n",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			writeArchive(t, filepath.Join(root, "app", "orders-1.0.jar"), tt.files)
			args := append([]string{"-jar", "/app/orders-1.0.jar"}, tt.args...)
			fileInfo := mockJavaProcess(t, root, args, tt.env)
			fileInfo.SetUID(svc.UID{Name: "orders"})

			require.NoError(t, ResolveServiceMetadata(fileInfo, true))

			service := fileInfo.ServiceAttrs()
			assert.Equal(t, tt.expected, service.UID.Namespace)
			assert.Equal(t, tt.expected != "", service.AutoNamespace())
		})
	}

	t.Run("classpath launch uses the main class package", func(t *testing.T) {
		root := t.TempDir()
		require.NoError(t, os.MkdirAll(filepath.Join(root, "app", "classes"), 0o755))
		fileInfo := mockJavaProcess(t, root, []string{"-Xmx1g", "-cp", "/app/classes", "io.opentelemetry.demo.Main"}, nil)

		require.NoError(t, ResolveServiceMetadata(fileInfo, true))

		assert.Equal(t, "opentelemetry", fileInfo.ServiceAttrs().UID.Namespace)
	})

	t.Run("explicit namespace is preserved", func(t *testing.T) {
		root := t.TempDir()
		expectedErr := errors.New("must not inspect")
		fileInfo := mockJavaProcessWithErrors(t, root, nil, nil, expectedErr, expectedErr)
		fileInfo.SetUID(svc.UID{Name: "orders", Namespace: "explicit"})
		fileInfo.SetMetadata(map[attr.Name]string{serviceVersion: "2.0"})

		require.NoError(t, ResolveServiceMetadata(fileInfo, true))

		assert.Equal(t, "explicit", fileInfo.ServiceAttrs().UID.Namespace)
	})
}

func TestReverseDomainOrganization(t *testing.T) {
	for name, expected := range map[string]string{
		"com.acme":                 "acme",
		"com.acme.orders":          "acme",
		"io.opentelemetry.contrib": "opentelemetry",
		"uk.co.acme.payments":      "acme",
		"io.github.acme.orders":    "acme",
		"com.github.acme.orders":   "acme",
		"com.gitlab.acme":          "acme",
		"com.github":               "github",
		"com.My-Company.app":       "my-company",
		"orders":                   "",
		"com":                      "",
		"uk.co":                    "",
		"internal.acme.orders":     "",
		"com..acme":                "",
		"com.acme/orders":          "",
		"":                         "",
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, expected, reverseDomainOrganization(name))
		})
	}
}

func TestMainClassNamespace(t *testing.T) {
	for mainClass, expected := range map[string]string{
		"com.acme.orders.Main": "acme",
		"Main":                 "",
		"org.springframework.boot.loader.launch.JarLauncher": "",
		"org.apache.catalina.startup.Bootstrap":              "",
		"org.apache.kafka.Main":                              "apache",
	} {
		t.Run(mainClass, func(t *testing.T) {
			assert.Equal(t, expected, mainClassNamespace(mainClass))
		})
	}
}

func TestMainClassFromArgs(t *testing.T) {
	tests := []struct {
		name     string
		args     []string
		expected string
	}{
		{name: "after options", args: []string{"-Xmx1g", "-Dfoo=bar", "-cp", "lib/*", "com.acme.Main", "arg"}, expected: "com.acme.Main"},
		{name: "after module path", args: []string{"--module-path", "mods", "--add-opens", "java.base/java.lang=ALL-UNNAMED", "com.acme.Main"}, expected: "com.acme.Main"},
		{name: "module with main class", args: []string{"-m", "com.acme.orders/com.acme.orders.Main"}, expected: "com.acme.orders.Main"},
		{name: "attached module with main class", args: []string{"--module=com.acme.orders/com.acme.orders.Main"}, expected: "com.acme.orders.Main"},
		{name: "module without main class", args: []string{"-m", "com.acme.orders"}},
		{name: "argument file", args: []string{"@launch.args", "com.acme.Main"}},
		{name: "jar launch", args: []string{"-jar", "orders.jar"}},
		{name: "module description", args: []string{"--describe-module", "com.acme.orders"}},
		{name: "no main class", args: []string{"-version"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.expected, mainClassFromArgs(tt.args))
		})
	}
}

func TestSpringNamePrecedence(t *testing.T) {
	env := map[string]string{"SPRING_APPLICATION_NAME": "environment"}
	args := []string{
		"-Dspring.application.name=old-system",
		"-Dspring.application.name=system",
		"-jar", "app.jar",
		"--spring.application.name=program",
	}

	assert.Equal(t, "program", springPropertyFromProgramArgs(args, springApplicationName, staticEnvironment(env)))
	assert.Equal(t, "system", springPropertyFromSystemProperties(args, springApplicationName, staticEnvironment(env)))
}

func TestSpringResourceParsing(t *testing.T) {
	t.Run("properties uses the last value and Java escapes", func(t *testing.T) {
		data := []byte(strings.Join([]string{
			"spring.application.name=old",
			"spring.application\\.name : order\\u0073-\\",
			"  service",
		}, "\n"))

		assert.Equal(t, "orders-service", propertyValue(data, springApplicationName))
	})

	t.Run("yaml reads the first document containing the nested name", func(t *testing.T) {
		data := []byte("other: value\n---\nspring:\n  application:\n    name: orders\n")

		assert.Equal(t, "orders", yamlNestedValue(data, springApplicationName))
	})

	t.Run("dotted yaml key is not treated as the nested Spring key", func(t *testing.T) {
		data := []byte("spring.application.name: orders\n")

		assert.Empty(t, yamlNestedValue(data, springApplicationName))
	})
}

func TestResolvePlaceholders(t *testing.T) {
	env := map[string]string{
		"APP_NAME":       "orders",
		"DEPLOYMENT_ENV": "prod",
		"MY_SERVICENAME": "checkout",
	}
	tests := []struct {
		name     string
		value    string
		expected string
		ok       bool
	}{
		{name: "exact environment name", value: "${APP_NAME}", expected: "orders", ok: true},
		{name: "Spring relaxed name", value: "${app.name}", expected: "orders", ok: true},
		{name: "Spring relaxed name removes dashes", value: "${my.service-name}", expected: "checkout", ok: true},
		{name: "embedded placeholders", value: "${APP_NAME}-${DEPLOYMENT_ENV}", expected: "orders-prod", ok: true},
		{name: "default", value: "${MISSING:fallback}", expected: "fallback", ok: true},
		{name: "missing", value: "${MISSING}", ok: false},
		{name: "empty", value: "", ok: false},
		{name: "malformed", value: "${APP_NAME", ok: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			actual, ok := resolvePlaceholders(tt.value, staticEnvironment(env))

			assert.Equal(t, tt.ok, ok)
			assert.Equal(t, tt.expected, actual)
		})
	}
}

func TestSpringPlaceholdersReadProcessEnvironment(t *testing.T) {
	root := t.TempDir()
	writeArchive(t, filepath.Join(root, "app", "orders.jar"), map[string]string{
		"BOOT-INF/classes/application.properties": "spring.application.name=${app.name}-${REGION}\n",
	})
	fileInfo := mockJavaProcess(t, root, []string{"-jar", "/app/orders.jar"}, map[string]string{
		"OTEL_SERVICE_NAMESPACE": "kept",
	})
	reads := 0
	envVarsForPID = func(pid app.PID) (map[string]string, error) {
		reads++
		assert.Equal(t, app.PID(1234), pid)
		return map[string]string{"APP_NAME": "orders", "REGION": "eu"}, nil
	}

	require.NoError(t, ResolveServiceMetadata(fileInfo, false))

	assert.Equal(t, "orders-eu", fileInfo.ServiceAttrs().UID.Name)
	assert.Equal(t, 1, reads)
}

func TestSpringEnvironmentNamesAreNotReadAgain(t *testing.T) {
	root := t.TempDir()
	writeArchive(t, filepath.Join(root, "app", "orders.jar"), nil)
	fileInfo := mockJavaProcess(t, root, []string{"-jar", "/app/orders.jar"}, map[string]string{
		"SPRING_APPLICATION_NAME": "orders",
	})
	envVarsForPID = func(app.PID) (map[string]string, error) {
		t.Fatal("the process environment must not be read for a kept variable")
		return nil, nil
	}

	require.NoError(t, ResolveServiceMetadata(fileInfo, false))

	assert.Equal(t, "orders", fileInfo.ServiceAttrs().UID.Name)
}

func TestUnsetKeptNamesAreNotReadAgain(t *testing.T) {
	root := t.TempDir()
	writeArchive(t, filepath.Join(root, "app", "orders.jar"), nil)
	fileInfo := mockJavaProcess(t, root, []string{"-jar", "/app/orders.jar"}, nil)
	envVarsForPID = func(app.PID) (map[string]string, error) {
		t.Fatal("the process environment must not be read for an unset kept variable")
		return nil, nil
	}

	require.NoError(t, ResolveServiceMetadata(fileInfo, true))

	assert.Equal(t, "orders", fileInfo.ServiceAttrs().UID.Name)
}

func TestSpringPlaceholdersWhenProcessIsGone(t *testing.T) {
	root := t.TempDir()
	writeArchive(t, filepath.Join(root, "app", "orders.jar"), map[string]string{
		"BOOT-INF/classes/application.properties": "spring.application.name=${APP_NAME:fallback}\n",
	})
	fileInfo := mockJavaProcess(t, root, []string{"-jar", "/app/orders.jar"}, nil)
	envVarsForPID = func(app.PID) (map[string]string, error) {
		return nil, errors.New("process exited")
	}

	require.NoError(t, ResolveServiceMetadata(fileInfo, false))

	assert.Equal(t, "fallback", fileInfo.ServiceAttrs().UID.Name)
}

func TestServiceResourceLimits(t *testing.T) {
	path := filepath.Join(t.TempDir(), "application.properties")
	require.NoError(t, os.WriteFile(path, make([]byte, maxServiceResourceBytes+1), 0o644))

	data, ok := readRegularFile(path)

	assert.False(t, ok)
	assert.Nil(t, data)
}

func TestParseManifest(t *testing.T) {
	manifest := []byte("Implementation-Title: Orders \r\n Service\r\nImplementation-Version: 1.2.3\r\n\r\nName: ignored\r\n")

	assert.Equal(t, map[string]string{
		manifestImplementationTitle:   "Orders Service",
		manifestImplementationVersion: "1.2.3",
	}, parseManifest(manifest))
}

func mockJavaProcess(t *testing.T, root string, args []string, env map[string]string) *exec.FileInfo {
	t.Helper()
	return mockJavaProcessWithErrors(t, root, args, env, nil, nil)
}

func mockJavaProcessWithErrors(
	t *testing.T,
	root string,
	args []string,
	env map[string]string,
	cmdlineErr error,
	cwdErr error,
) *exec.FileInfo {
	t.Helper()

	oldRootDirForPID := rootDirForPID
	oldCmdlineForPID := cmdlineForPID
	oldCwdForPID := cwdForPID
	oldEnvVarsForPID := envVarsForPID
	rootDirForPID = func(app.PID) string { return root }
	cmdlineForPID = func(app.PID) (string, []string, error) {
		return "java", args, cmdlineErr
	}
	cwdForPID = func(app.PID) (string, error) { return "/app", cwdErr }
	envVarsForPID = func(app.PID) (map[string]string, error) { return env, nil }
	t.Cleanup(func() {
		rootDirForPID = oldRootDirForPID
		cmdlineForPID = oldCmdlineForPID
		cwdForPID = oldCwdForPID
		envVarsForPID = oldEnvVarsForPID
	})

	return exec.New(exec.Init{
		Pid: app.PID(1234),
		Service: svc.Attrs{
			EnvVars:  env,
			Metadata: map[attr.Name]string{},
		},
	})
}

func staticEnvironment(env map[string]string) environment {
	return environment{kept: env, full: func() map[string]string { return env }}
}

func writeArchive(t *testing.T, path string, files map[string]string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))

	file, err := os.Create(path)
	require.NoError(t, err)
	writer := zip.NewWriter(file)
	for name, contents := range files {
		entry, err := writer.Create(name)
		require.NoError(t, err)
		_, err = entry.Write([]byte(contents))
		require.NoError(t, err)
	}
	require.NoError(t, writer.Close())
	require.NoError(t, file.Close())
}
