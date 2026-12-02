// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package jvmtools // import "go.opentelemetry.io/obi/pkg/internal/jvmtools"

import (
	"archive/zip"
	"encoding/binary"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"google.golang.org/protobuf/encoding/protowire"
)

const (
	languageKotlin = "kotlin"
	languageScala  = "scala"

	kotlinModulePattern  = "META-INF/*.kotlin_module"
	maxKotlinModules     = 256
	maxKotlinModuleBytes = 64 * 1024

	kotlinModuleIntSize         = 4
	maxKotlinMetadataVersionLen = 8
	kotlinModuleFlagsMajor      = 1
	kotlinModuleFlagsMinor      = 4

	kotlinModulePackageParts protowire.Number = 1
	kotlinPackagePartsFQName protowire.Number = 1
)

// A JAR can contain classes of any JVM language through its dependencies, so
// the language comes only from what the compiler wrote for the application
// itself. Java leaves no such metadata and is never reported.
func languageFromJar(files []*zip.File, headers map[string]string) string {
	classesPrefix, mainClass := "", headers["Main-Class"]
	if startClass := headers["Start-Class"]; startClass != "" {
		classesPrefix, mainClass = springBootClassesPrefix, startClass
	}
	if mainClass == "" {
		return ""
	}

	mainClassTasty := classesPrefix + strings.ReplaceAll(mainClass, ".", "/") + ".tasty"
	kotlin := builtWithKotlin(files, classesPrefix, mainClass)
	scala := archiveEntry(files, mainClassTasty) != nil || headers["Scala-Compiler-Version"] != ""

	switch {
	case kotlin && scala:
		return ""
	case kotlin:
		return languageKotlin
	case scala:
		return languageScala
	}
	return ""
}

// The Kotlin compiler writes one .kotlin_module file per module, so a single
// one belongs to the application. Libraries merged into the JAR bring their
// own, and then only a module listing the main class's package counts.
func builtWithKotlin(files []*zip.File, classesPrefix, mainClass string) bool {
	modules := kotlinModules(files, classesPrefix)
	if len(modules) == 1 {
		return true
	}
	if len(modules) > maxKotlinModules {
		return false
	}

	mainPackage := packageName(mainClass)
	for _, module := range modules {
		if module.UncompressedSize64 > maxKotlinModuleBytes {
			continue
		}
		data, ok := readZipEntry(module)
		if !ok {
			continue
		}
		if slices.Contains(parseKotlinModule(data), mainPackage) {
			return true
		}
	}
	return false
}

func kotlinModules(files []*zip.File, classesPrefix string) []*zip.File {
	var modules []*zip.File
	for _, file := range files {
		if ok, _ := path.Match(classesPrefix+kotlinModulePattern, filepath.ToSlash(file.Name)); ok {
			modules = append(modules, file)
		}
	}
	return modules
}

func packageName(className string) string {
	if dot := strings.LastIndexByte(className, '.'); dot >= 0 {
		return className[:dot]
	}
	return ""
}

func parseKotlinModule(data []byte) []string {
	var packages []string
	for _, packageParts := range protoBytesFields(kotlinModuleMessage(data), kotlinModulePackageParts) {
		for _, name := range protoBytesFields(packageParts, kotlinPackagePartsFQName) {
			packages = append(packages, string(name))
		}
	}
	return packages
}

// A .kotlin_module file holds big-endian int32 values (the number of metadata
// version parts, the parts and, since metadata version 1.4, flags) followed
// by a JvmModuleProtoBuf.Module message.
func kotlinModuleMessage(data []byte) []byte {
	if len(data) < kotlinModuleIntSize {
		return nil
	}
	versionLen := int(binary.BigEndian.Uint32(data))
	if versionLen < 2 || versionLen > maxKotlinMetadataVersionLen {
		return nil
	}

	headerLen := (1 + versionLen) * kotlinModuleIntSize
	if len(data) < headerLen {
		return nil
	}
	major := binary.BigEndian.Uint32(data[kotlinModuleIntSize:])
	minor := binary.BigEndian.Uint32(data[2*kotlinModuleIntSize:])
	if major > kotlinModuleFlagsMajor || (major == kotlinModuleFlagsMajor && minor >= kotlinModuleFlagsMinor) {
		headerLen += kotlinModuleIntSize
	}
	if len(data) < headerLen {
		return nil
	}
	return data[headerLen:]
}

func protoBytesFields(message []byte, field protowire.Number) [][]byte {
	var values [][]byte
	for len(message) > 0 {
		number, wireType, tagLen := protowire.ConsumeTag(message)
		if tagLen < 0 {
			return nil
		}
		valueLen := protowire.ConsumeFieldValue(number, wireType, message[tagLen:])
		if valueLen < 0 {
			return nil
		}

		if number == field && wireType == protowire.BytesType {
			value, _ := protowire.ConsumeBytes(message[tagLen:])
			values = append(values, value)
		}
		message = message[tagLen+valueLen:]
	}
	return values
}
