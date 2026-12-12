// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpfcommon // import "go.opentelemetry.io/obi/pkg/ebpf/common"

import (
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/x/bsonx/bsoncore"
)

// mongoBodyMetadata extracts telemetry fields from top-level BSON elements.
// It skips nested values without traversing them and copies retained strings
// so the result does not keep the input buffer alive.
func mongoBodyMetadata(elements []byte) bson.D {
	var doc bson.D
	first := true
	for {
		element, rest, ok := bsoncore.ReadElement(elements)
		if !ok || element.Validate() != nil {
			return doc
		}
		key := element.KeyBytes()
		if first || mongoMetadataKey(key) {
			if _, exists := findInBson(doc, string(key)); !exists {
				doc = append(doc, bson.E{Key: string(key), Value: mongoMetadataValue(element.Value())})
			}
		}
		first = false
		elements = rest
	}
}

func mongoMetadataKey(key []byte) bool {
	switch string(key) {
	case "$db", "ok", "code", "codeName", "errmsg":
		return true
	}
	return false
}

func mongoMetadataValue(value bsoncore.Value) any {
	switch value.Type {
	case bsoncore.TypeString:
		v, _ := value.StringValueOK()
		return v
	case bsoncore.TypeDouble:
		v, _ := value.DoubleOK()
		return v
	case bsoncore.TypeInt32:
		v, _ := value.Int32OK()
		return v
	case bsoncore.TypeInt64:
		v, _ := value.Int64OK()
		return v
	}
	return nil
}
