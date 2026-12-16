# MongoDB

OBI parses MongoDB `OP_MSG` requests and responses in userspace. It also
automatically handles `OP_COMPRESSED` messages wrapping `OP_MSG`, using noop,
snappy, zlib, or zstd. No additional instrumentation setting is required.
This does not enable compression in the application or database.

## Capture and decoding limits

Compressed messages must be captured in full. Their decompressed body must be
at most 64 KiB; zstd frames must also fit within a 64 KiB decoder window.
Incomplete, corrupt, oversized, or unsupported compressed messages are skipped.
Legacy MongoDB opcodes and nested compression are not supported.

The default inline capture holds up to 256 request bytes and 128 response
bytes. Larger compressed messages require increasing
`extensions.obi.capture.network.capture.buffer_size` in Config v2, up to
65536 bytes per direction. For example:

```yaml
file_format: "1.0"
extensions:
  obi:
    version: "2.0"
    capture:
      network:
        capture:
          buffer_size: 4096
```

Capture defaults are unchanged. Increasing the buffer increases capture traffic
and memory use. Even with a larger buffer, message fragmentation and lost
events can prevent a complete message from reaching the parser.

With large TCP capture enabled, the parser buffers compressed responses read
in separate header and payload operations. At most 128 incomplete responses
are retained, each within the configured capture budget, for up to five minutes.
Drivers that read headers separately need large TCP capture enabled even when
the complete compressed frame would fit in the inline response buffer.

Uncompressed messages retain support for extracting complete leading BSON
fields from a partial body. Compressed messages do not use that fallback, and
a compressed response containing only its standard header is not treated as a
successful operation.

## Metadata

The telemetry path extracts the command, collection, database, and response
status directly from BSON byte views. It retains only the scalar fields needed
for telemetry, without materializing result documents or keeping decompression
buffers in the pending-request cache. Authentication and user-management
failures retain only their error code and code name.

Nested documents, arrays, and JavaScript scopes are skipped by their encoded
length, without recursive validation.

See the [MongoDB wire protocol](https://www.mongodb.com/docs/manual/reference/mongodb-wire-protocol/)
for the message format.
