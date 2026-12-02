// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// select.go chooses recorded layouts for a binary's compiler, architecture,
// libraries, and channel types. It preserves supported probe groups when other
// layouts are missing or ambiguous.

package rustabi // import "go.opentelemetry.io/obi/internal/rustabi"

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

const (
	MessageCallback = 1
	MessageList     = 2
	MessageRequest  = 4
)

// SelectLayouts infers missing build information, validates the compiler, filters profiles by architecture
// and exact rustc version, then selects vector, HTTP-header, and channel layouts.
func SelectLayouts(build Build, database Database, channels ...string) (*Layouts, error) {
	build = database.InferBuild(build)
	if err := database.CheckCompiler(build); err != nil {
		return nil, err
	}

	var profiles []Profile
	for _, profile := range database.Profiles {
		// Compiler records and older, merged crate lists cannot establish a measured combination.
		if len(profile.CrateSets) == 0 {
			continue
		}

		if profile.Arch == build.Arch && profile.Rustc == build.Rustc {
			profiles = append(profiles, profile)
		}
	}

	if len(profiles) == 0 {
		return &Layouts{}, fmt.Errorf("rustc %q on %s has no recorded offset profile", build.Rustc, build.Arch)
	}

	vectors, vectorErr := selectVectorLayouts(build, profiles)
	headers, headerErr := selectHeaderLayouts(build, profiles)
	messages, messageErr := selectChannelLayouts(build, profiles, channels, headers.HTTP1 != 0)

	config := assembleLayouts(vectors, headers, messages)

	return &config, errors.Join(vectorErr, headerErr, messageErr)
}

// assembleLayouts combines the independently selected vector, header, and channel layouts into one Layouts value.
func assembleLayouts(vectors, headers, messages Layouts) Layouts {
	var config Layouts
	config.VecPtr = vectors.VecPtr
	config.VecLen = vectors.VecLen
	config.VecCap = vectors.VecCap

	config.HTTP1 = headers.HTTP1
	config.RequestHeaders = headers.RequestHeaders
	config.HeaderEntries = headers.HeaderEntries
	config.HeaderCount = headers.HeaderCount
	config.BucketSize = headers.BucketSize
	config.NamePtr = headers.NamePtr
	config.NameLen = headers.NameLen
	config.ValuePtr = headers.ValuePtr
	config.ValueLen = headers.ValueLen

	config.Message = messages.Message
	config.ListHead = messages.ListHead
	config.ListIndex = messages.ListIndex
	config.SlotMask = messages.SlotMask
	config.MessageTxTag = messages.MessageTxTag
	config.MessageTxSome = messages.MessageTxSome
	config.MessageTxPointer = messages.MessageTxPointer
	config.MessageRxTag = messages.MessageRxTag
	config.MessageRxSome = messages.MessageRxSome
	config.MessageRxPointer = messages.MessageRxPointer
	config.MessageRxHeaders = messages.MessageRxHeaders

	if vectors == (Layouts{}) {
		config.HTTP1 = 0
	}

	return config
}

func (measured CrateVersions) matchesDependencies(linked CrateVersions, dependencies []string) bool {
	for _, name := range dependencies {
		if len(linked[name]) == 0 || !sameVersions(measured[name], linked[name]) {
			return false
		}
	}
	return true
}

// selectGroup finds profiles matching the required dependencies, extracts one layout group from each, and rejects conflicting candidates as ambiguous.
func selectGroup(build Build, profiles []Profile, name string, dependencies []string, project func(Profile) (Layouts, bool)) (Layouts, error) {
	var selected Layouts
	found := false
	for _, profile := range profiles {
		if !slices.ContainsFunc(profile.CrateSets, func(measured CrateVersions) bool {
			return measured.matchesDependencies(build.Crates, dependencies)
		}) {
			continue
		}

		candidate, ok := project(profile)
		if !ok {
			continue
		}

		if found && selected != candidate {
			return Layouts{}, fmt.Errorf("%s has ambiguous recorded layouts", name)
		}

		selected, found = candidate, true
	}

	if found {
		return selected, nil
	}

	for _, dependency := range dependencies {
		if len(build.Crates[dependency]) > 0 {
			return Layouts{}, fmt.Errorf("%s has no matching measured profile", name)
		}
	}

	return Layouts{}, nil
}

// selectVectorLayouts selects the pointer, length, and capacity offsets for Rust vectors.
func selectVectorLayouts(build Build, profiles []Profile) (Layouts, error) {
	return selectGroup(build, profiles, "Rust vectors", nil, func(p Profile) (Layouts, bool) {
		c := p.Config
		return Layouts{VecPtr: c.VecPtr, VecLen: c.VecLen, VecCap: c.VecCap}, true
	})
}

// selectHeaderLayouts selects HTTP1 request header layouts, including header storage, bucket, name, and value offsets.
func selectHeaderLayouts(build Build, profiles []Profile) (Layouts, error) {
	return selectGroup(build, profiles, "Rust HTTP headers", []string{"http", "bytes"}, func(p Profile) (Layouts, bool) {
		c := p.Config
		return Layouts{
			HTTP1:          c.HTTP1,
			RequestHeaders: c.RequestHeaders,
			HeaderEntries:  c.HeaderEntries,
			HeaderCount:    c.HeaderCount,
			BucketSize:     c.BucketSize,
			NamePtr:        c.NamePtr,
			NameLen:        c.NameLen,
			ValuePtr:       c.ValuePtr,
			ValueLen:       c.ValueLen,
		}, c.HTTP1 != 0
	})
}

// selectChannelLayouts coordinates channel layout selection for the requested channel names.
func selectChannelLayouts(build Build, profiles []Profile, channels []string, headersAvailable bool) (Layouts, error) {
	if len(channels) == 0 {
		return Layouts{}, nil
	}

	config, slotErr := selectChannelSlotLayouts(build, profiles)
	callback, callbackErr := selectCallbackLayouts(build, profiles, channels)
	request, requestErr := selectRequestLayouts(build, profiles, channels)

	if callback.Message != 0 {
		config.Message |= MessageCallback
		config.MessageTxTag = callback.MessageTxTag
		config.MessageTxSome = callback.MessageTxSome
		config.MessageTxPointer = callback.MessageTxPointer
		config.MessageRxTag = callback.MessageRxTag
		config.MessageRxSome = callback.MessageRxSome
		config.MessageRxPointer = callback.MessageRxPointer
	}

	if request.Message != 0 && headersAvailable {
		config.Message |= MessageRequest
		config.MessageRxHeaders = request.MessageRxHeaders
		config.MessageRxTag = request.MessageRxTag
	}

	// Missing alternatives are harmless when another handoff identity remains usable.
	if config.Message != 0 {
		return config, nil
	}

	return config, errors.Join(slotErr, callbackErr, requestErr)
}

// selectChannelSlotLayouts selects Tokio channel slot list offsets, such as: list head, list index, and slot mask.
func selectChannelSlotLayouts(build Build, profiles []Profile) (Layouts, error) {
	return selectGroup(build, profiles, "Tokio channel slots", []string{"tokio"}, func(p Profile) (Layouts, bool) {
		var selected Layouts
		for _, layout := range p.Channels {
			candidate := Layouts{
				Message:   MessageList,
				ListHead:  layout.ListHead,
				ListIndex: layout.ListIndex,
				SlotMask:  layout.SlotMask,
			}
			if selected.Message != 0 && selected != candidate {
				return Layouts{}, false
			}
			selected = candidate
		}
		return selected, selected.Message != 0
	})
}

// selectCallbackLayouts selects callback-based sender/receiver layouts for each requested Hyper channel.
func selectCallbackLayouts(build Build, profiles []Profile, channels []string) (Layouts, error) {
	var message Layouts
	var failures []error
	compatible := true

	for _, channel := range channels {
		selected, err := selectGroup(build, profiles, "Hyper callback "+channel, []string{"tokio", "hyper", "reqwest"}, func(p Profile) (Layouts, bool) {
			layout, ok := p.Channels[channel]
			return Layouts{
				Message:          MessageCallback,
				MessageTxTag:     layout.TxTag,
				MessageTxSome:    layout.TxSome,
				MessageTxPointer: layout.TxPointer,
				MessageRxTag:     layout.RxTag,
				MessageRxSome:    layout.RxSome,
				MessageRxPointer: layout.RxPointer,
			}, ok
		})

		failures = append(failures, err)
		if selected.Message == 0 {
			compatible = false
		}

		if message.Message != 0 && selected != message {
			compatible = false
		}
		message = selected
	}

	if !compatible {
		return Layouts{}, errors.Join(failures...)
	}

	return message, errors.Join(failures...)
}

// selectRequestLayouts selects request layouts containing the receiver tag and request header offset.
// It looks at Tokio, Hyper, HTTP, and Bytes dependencies, and Reqwest for reqwest:: channels
func selectRequestLayouts(build Build, profiles []Profile, channels []string) (Layouts, error) {
	var request Layouts
	var failures []error
	compatible := true
	for _, channel := range channels {
		dependencies := []string{"tokio", "hyper", "http", "bytes"}
		if strings.Contains(channel, "reqwest::") {
			dependencies = append(dependencies, "reqwest")
		}

		selected, err := selectGroup(build, profiles, "Hyper request identity "+channel, dependencies, func(p Profile) (Layouts, bool) {
			layout, ok := p.Channels[channel]
			return Layouts{
				Message:          MessageRequest,
				MessageRxTag:     layout.RxTag,
				MessageRxHeaders: layout.RxHeaders,
			}, ok && layout.Request
		})

		failures = append(failures, err)
		if selected.Message == 0 {
			compatible = false
		}

		if request.Message != 0 && selected != request {
			compatible = false
		}
		request = selected
	}

	if !compatible {
		return Layouts{}, errors.Join(failures...)
	}

	return request, errors.Join(failures...)
}
