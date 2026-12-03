// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package jvmtools

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"

	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	attr "go.opentelemetry.io/obi/pkg/export/attributes/names"
)

const (
	mainClassManifest  = "Main-Class: com.example.Main\r\n\r\n"
	springBootManifest = "Main-Class: org.springframework.boot.loader.launch.JarLauncher\r\n" +
		"Start-Class: com.example.Main\r\n\r\n"

	// Written by kotlinc 2.2.20 for a module whose only top-level declaration
	// is in com.example.kotlintop.
	kotlincModuleHex = "0000000300000002000000020000000000000000" +
		"0a1f0a15636f6d2e6578616d706c652e6b6f746c696e746f7012064d61696e4b7422002a00"
	// Written by kotlinc 2.2.20 for a module without top-level declarations.
	kotlincClassesOnlyModuleHex = "000000030000000200000002000000000000000022002a00"
)

// Three version parts (2.2.0) followed by the flags written since metadata 1.4.
var kotlinMetadataHeader = []uint32{3, 2, 2, 0, 0}

func TestLanguageFromJar(t *testing.T) {
	applicationModule := kotlinModule(kotlinMetadataHeader, "com.example")
	libraryModule := kotlinModule(kotlinMetadataHeader, "okhttp3")
	classesOnlyModule := kotlinModule(kotlinMetadataHeader)

	tooManyModules := map[string]string{
		"META-INF/MANIFEST.MF":       mainClassManifest,
		"META-INF/app.kotlin_module": applicationModule,
	}
	for i := range maxKotlinModules {
		tooManyModules[fmt.Sprintf("META-INF/library-%d.kotlin_module", i)] = libraryModule
	}

	for _, tt := range []struct {
		name     string
		files    map[string]string
		language string
	}{
		{
			name: "java application",
			files: map[string]string{
				"META-INF/MANIFEST.MF":   mainClassManifest,
				"com/example/Main.class": "",
			},
		},
		{
			name: "kotlin module file",
			files: map[string]string{
				"META-INF/MANIFEST.MF":       mainClassManifest,
				"META-INF/app.kotlin_module": classesOnlyModule,
			},
			language: languageKotlin,
		},
		{
			name: "scala 3 main class tasty file",
			files: map[string]string{
				"META-INF/MANIFEST.MF":   mainClassManifest,
				"com/example/Main.tasty": "",
			},
			language: languageScala,
		},
		{
			name: "scala compiler manifest header",
			files: map[string]string{
				"META-INF/MANIFEST.MF": "Scala-Compiler-Version: 2.13.16\r\n" + mainClassManifest,
			},
			language: languageScala,
		},
		{
			name: "tasty file of a merged scala library",
			files: map[string]string{
				"META-INF/MANIFEST.MF":                  mainClassManifest,
				"scala/collection/immutable/List.tasty": "",
			},
		},
		{
			name: "java application merged with kotlin libraries",
			files: map[string]string{
				"META-INF/MANIFEST.MF":                 mainClassManifest,
				"META-INF/okhttp.kotlin_module":        libraryModule,
				"META-INF/kotlin-stdlib.kotlin_module": kotlinModule(kotlinMetadataHeader, "kotlin"),
			},
		},
		{
			name: "kotlin application merged with kotlin libraries",
			files: map[string]string{
				"META-INF/MANIFEST.MF":          mainClassManifest,
				"META-INF/app.kotlin_module":    applicationModule,
				"META-INF/okhttp.kotlin_module": libraryModule,
			},
			language: languageKotlin,
		},
		{
			name: "kotlin application in the default package merged with kotlin libraries",
			files: map[string]string{
				"META-INF/MANIFEST.MF":          "Main-Class: MainKt\r\n\r\n",
				"META-INF/app.kotlin_module":    kotlinModule(kotlinMetadataHeader, ""),
				"META-INF/okhttp.kotlin_module": libraryModule,
			},
			language: languageKotlin,
		},
		{
			name: "oversized kotlin module is not read",
			files: map[string]string{
				"META-INF/MANIFEST.MF": mainClassManifest,
				"META-INF/app.kotlin_module": kotlinModule(kotlinMetadataHeader,
					"com.example", strings.Repeat("a", maxKotlinModuleBytes)),
				"META-INF/okhttp.kotlin_module": libraryModule,
			},
		},
		{
			name:  "too many kotlin modules are not read",
			files: tooManyModules,
		},
		{
			name: "spring boot kotlin application",
			files: map[string]string{
				"META-INF/MANIFEST.MF":                        springBootManifest,
				"BOOT-INF/classes/META-INF/app.kotlin_module": classesOnlyModule,
			},
			language: languageKotlin,
		},
		{
			name: "spring boot scala 3 application",
			files: map[string]string{
				"META-INF/MANIFEST.MF":                    springBootManifest,
				"BOOT-INF/classes/com/example/Main.tasty": "",
			},
			language: languageScala,
		},
		{
			name: "spring boot module file outside the application classes",
			files: map[string]string{
				"META-INF/MANIFEST.MF":          springBootManifest,
				"META-INF/loader.kotlin_module": classesOnlyModule,
			},
		},
		{
			name: "kotlin and scala together",
			files: map[string]string{
				"META-INF/MANIFEST.MF":       mainClassManifest,
				"META-INF/app.kotlin_module": classesOnlyModule,
				"com/example/Main.tasty":     "",
			},
		},
		{
			name: "no main class",
			files: map[string]string{
				"META-INF/MANIFEST.MF":       "Manifest-Version: 1.0\r\n\r\n",
				"META-INF/app.kotlin_module": classesOnlyModule,
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "app.jar")
			writeArchive(t, path, tt.files)

			assert.Equal(t, tt.language, manifestServiceMetadata(path).Language)
		})
	}
}

func TestParseKotlinModule(t *testing.T) {
	kotlincModule, err := hex.DecodeString(kotlincModuleHex)
	require.NoError(t, err)
	kotlincClassesOnlyModule, err := hex.DecodeString(kotlincClassesOnlyModuleHex)
	require.NoError(t, err)

	for _, tt := range []struct {
		name     string
		data     string
		packages []string
	}{
		{
			name:     "kotlinc output",
			data:     string(kotlincModule),
			packages: []string{"com.example.kotlintop"},
		},
		{
			name: "kotlinc output without top-level declarations",
			data: string(kotlincClassesOnlyModule),
		},
		{
			name:     "several packages",
			data:     kotlinModule(kotlinMetadataHeader, "com.example", "com.example.util"),
			packages: []string{"com.example", "com.example.util"},
		},
		{
			name:     "metadata 1.4 has flags",
			data:     kotlinModule([]uint32{3, 1, 4, 0, 0}, "com.example"),
			packages: []string{"com.example"},
		},
		{
			name:     "metadata before 1.4 has no flags",
			data:     kotlinModule([]uint32{3, 1, 1, 16}, "com.example"),
			packages: []string{"com.example"},
		},
		{name: "empty file"},
		{name: "too few version parts", data: kotlinModule([]uint32{1, 2}, "com.example")},
		{name: "too many version parts", data: kotlinModule([]uint32{9, 2, 2, 0, 0, 0, 0, 0, 0, 0, 0}, "com.example")},
		{name: "truncated version", data: kotlinModule([]uint32{3, 2})},
		{name: "missing flags", data: kotlinModule([]uint32{3, 2, 2, 0})},
		{name: "truncated message", data: kotlinModule(kotlinMetadataHeader) + "\x0a\x05a"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.packages, parseKotlinModule([]byte(tt.data)))
		})
	}
}

func TestResolveJVMLanguage(t *testing.T) {
	kotlinJar := map[string]string{
		"META-INF/MANIFEST.MF":       "Implementation-Version: 9.9\r\n" + mainClassManifest,
		"META-INF/app.kotlin_module": kotlinModule(kotlinMetadataHeader),
	}

	t.Run("kotlin main jar", func(t *testing.T) {
		root := t.TempDir()
		writeArchive(t, filepath.Join(root, "app", "orders.jar"), kotlinJar)
		fileInfo := mockJavaProcess(t, root, []string{"-jar", "/app/orders.jar"}, nil)

		err := ResolveServiceMetadata(fileInfo)

		require.NoError(t, err)
		assert.Equal(t, languageKotlin, fileInfo.ServiceAttrs().Metadata[jvmLanguage])
	})

	t.Run("explicit name and version are kept", func(t *testing.T) {
		root := t.TempDir()
		writeArchive(t, filepath.Join(root, "app", "orders.jar"), kotlinJar)
		fileInfo := mockJavaProcess(t, root, []string{"-jar", "/app/orders.jar"}, nil)
		fileInfo.SetUID(svc.UID{Name: "explicit-orders"})
		fileInfo.SetMetadata(map[attr.Name]string{serviceVersion: "2.0"})

		err := ResolveServiceMetadata(fileInfo)

		require.NoError(t, err)
		service := fileInfo.ServiceAttrs()
		assert.Equal(t, "explicit-orders", service.UID.Name)
		assert.Equal(t, "2.0", service.Metadata[serviceVersion])
		assert.Equal(t, languageKotlin, service.Metadata[jvmLanguage])
	})

	t.Run("java main jar reports no language", func(t *testing.T) {
		root := t.TempDir()
		writeArchive(t, filepath.Join(root, "app", "orders.jar"), map[string]string{
			"META-INF/MANIFEST.MF": mainClassManifest,
		})
		fileInfo := mockJavaProcess(t, root, []string{"-jar", "/app/orders.jar"}, nil)

		err := ResolveServiceMetadata(fileInfo)

		require.NoError(t, err)
		assert.NotContains(t, fileInfo.ServiceAttrs().Metadata, jvmLanguage)
	})

	t.Run("classpath launch reports no language", func(t *testing.T) {
		root := t.TempDir()
		writeArchive(t, filepath.Join(root, "app", "orders.jar"), kotlinJar)
		fileInfo := mockJavaProcess(t, root, []string{"-cp", "/app/orders.jar", "com.example.Main"}, nil)

		err := ResolveServiceMetadata(fileInfo)

		require.NoError(t, err)
		assert.NotContains(t, fileInfo.ServiceAttrs().Metadata, jvmLanguage)
	})
}

// kotlinModule encodes a .kotlin_module file: the big-endian int32 header
// values, then one package entry per package with top-level declarations.
func kotlinModule(header []uint32, packages ...string) string {
	var data []byte
	for _, value := range header {
		data = binary.BigEndian.AppendUint32(data, value)
	}
	for _, name := range packages {
		packageParts := protowire.AppendTag(nil, kotlinPackagePartsFQName, protowire.BytesType)
		packageParts = protowire.AppendString(packageParts, name)

		data = protowire.AppendTag(data, kotlinModulePackageParts, protowire.BytesType)
		data = protowire.AppendBytes(data, packageParts)
	}
	return string(data)
}
