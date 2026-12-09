// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpfcommon // import "go.opentelemetry.io/obi/pkg/ebpf/common"

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"io"
	"sync"

	"github.com/klauspost/compress/snappy"
	"github.com/klauspost/compress/zstd"
	"go.mongodb.org/mongo-driver/v2/x/mongo/driver/wiremessage"
)

const (
	opCompressed              = 2012
	mongoCompressedHeaderSize = msgHeaderSize + 2*int32Size + 1
	// maxMongoDecompressedBytes caps decoded bodies at the maximum TCP capture
	// budget rather than MongoDB's larger wire-message limit.
	maxMongoDecompressedBytes = 1 << 16
)

var errMongoInvalidCompressedMessage = errors.New("invalid or incomplete compressed MongoDB message")

var mongoZstdDecoders = sync.Pool{
	New: func() any {
		decoder, err := zstd.NewReader(nil,
			zstd.WithDecoderConcurrency(1),
			zstd.WithDecoderMaxMemory(maxMongoDecompressedBytes),
			zstd.WithDecodeAllCapLimit(true),
		)
		if err != nil {
			panic(err)
		}
		return decoder
	},
}

func decompressMongoMessage(buf []byte, partialCapture bool) ([]byte, error) {
	if partialCapture || len(buf) < mongoCompressedHeaderSize {
		return nil, errMongoInvalidCompressedMessage
	}
	opcode, rest, ok := wiremessage.ReadCompressedOriginalOpCode(buf[msgHeaderSize:])
	if !ok || opcode != wiremessage.OpMsg {
		return nil, errMongoUnsupportedOpCode
	}
	size, rest, ok := wiremessage.ReadCompressedUncompressedSize(rest)
	if !ok || size < minOpMsgSize-msgHeaderSize || size > maxMongoDecompressedBytes {
		return nil, errMongoInvalidCompressedMessage
	}
	compressor, payload, ok := wiremessage.ReadCompressedCompressorID(rest)
	if !ok {
		return nil, errMongoInvalidCompressedMessage
	}
	switch compressor {
	case wiremessage.CompressorNoOp, wiremessage.CompressorSnappy, wiremessage.CompressorZLib, wiremessage.CompressorZstd:
	default:
		return nil, errMongoInvalidCompressedMessage
	}

	message := make([]byte, msgHeaderSize+int(size))
	body := message[msgHeaderSize:]
	switch compressor {
	case wiremessage.CompressorNoOp:
		if len(payload) != len(body) {
			return nil, errMongoInvalidCompressedMessage
		}
		copy(body, payload)
	case wiremessage.CompressorSnappy:
		decodedSize, err := snappy.DecodedLen(payload)
		if err != nil || decodedSize != len(body) {
			return nil, errMongoInvalidCompressedMessage
		}
		if _, err := snappy.Decode(body, payload); err != nil {
			return nil, errMongoInvalidCompressedMessage
		}
	case wiremessage.CompressorZLib:
		source := bytes.NewReader(payload)
		reader, err := zlib.NewReader(source)
		if err != nil {
			return nil, errMongoInvalidCompressedMessage
		}
		defer reader.Close()
		if _, err := io.ReadFull(reader, body); err != nil {
			return nil, errMongoInvalidCompressedMessage
		}
		// Read through EOF to validate the checksum and reject output beyond
		// the advertised size, without allocating another output buffer.
		var extra [1]byte
		if n, err := reader.Read(extra[:]); n != 0 || err != io.EOF || source.Len() != 0 {
			return nil, errMongoInvalidCompressedMessage
		}
	case wiremessage.CompressorZstd:
		decoder := mongoZstdDecoders.Get().(*zstd.Decoder)
		decoded, err := decoder.DecodeAll(payload, body[:0:len(body)])
		mongoZstdDecoders.Put(decoder)
		if err != nil || len(decoded) != len(body) {
			return nil, errMongoInvalidCompressedMessage
		}
	}

	copy(message, buf[:msgHeaderSize])
	binary.LittleEndian.PutUint32(message[:int32Size], uint32(len(message)))
	binary.LittleEndian.PutUint32(message[3*int32Size:msgHeaderSize], opMsg)
	return message, nil
}
