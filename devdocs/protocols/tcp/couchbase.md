# OBI Couchbase protocol parser

This document describes the Couchbase protocol parser that OBI provides.

## Protocol Overview

Couchbase bases its client-server communication on
the [Memcached Binary Protocol](https://github.com/couchbase/memcached/blob/master/docs/BinaryProtocol.md),
[extending it](https://github.com/couchbase/kv_engine/tree/master/include/mcbp/protocol) with custom opcodes and
features.
This is a binary protocol with a fixed 24-byte header followed by optional body data.

### Packet Header Format

All packets share the same 24-byte header structure, but the interpretation of bytes 2-3 differs
based on the magic byte (classic vs flexible framing format).

#### Classic Format (magic 0x80, 0x81, 0x82, 0x83)

```text
Header (24 bytes):
  magic         => UINT8   (byte 0)
  opcode        => UINT8   (byte 1)
  key_length    => UINT16  (bytes 2-3, big-endian)
  extras_length => UINT8   (byte 4)
  data_type     => UINT8   (byte 5)
  vbucket/status=> UINT16  (bytes 6-7, big-endian)
  body_length   => UINT32  (bytes 8-11, big-endian)
  opaque        => UINT32  (bytes 12-15, big-endian)
  cas           => UINT64  (bytes 16-23, big-endian)
```

#### Flexible Framing Format (magic 0x08, 0x18)

Flexible framing (also called "Alt Format") allows additional framing extras to be included
in the packet. The header interpretation of bytes 2-3 changes:

```text
Header (24 bytes):
  magic              => UINT8   (byte 0)
  opcode             => UINT8   (byte 1)
  framing_extras_len => UINT8   (byte 2)      <-- different from classic
  key_length         => UINT8   (byte 3)      <-- different from classic (8-bit, not 16-bit)
  extras_length      => UINT8   (byte 4)
  data_type          => UINT8   (byte 5)
  vbucket/status     => UINT16  (bytes 6-7, big-endian)
  body_length        => UINT32  (bytes 8-11, big-endian)
  opaque             => UINT32  (bytes 12-15, big-endian)
  cas                => UINT64  (bytes 16-23, big-endian)
```

Key differences in flexible framing:

- Byte 2 is the **framing extras length** (not part of key length)
- Byte 3 is the **key length** as a single byte (max 255 bytes)
- The body includes framing extras before the regular extras

**Magic bytes** identify the packet direction and format:

| Magic  | Format           | Direction                         |
|:-------|:-----------------|:----------------------------------|
| `0x80` | Classic          | Client request (client → server)  |
| `0x81` | Classic          | Server response (server → client) |
| `0x82` | Classic          | Server request (server → client)  |
| `0x83` | Classic          | Client response (client → server) |
| `0x08` | Flexible framing | Client request (client → server)  |
| `0x18` | Flexible framing | Server response (server → client) |

**Bytes 6-7** serve dual purpose:

- In requests: VBucket ID (partition identifier)
- In responses: Status code

### Body Structure

The body follows the header and contains (in order):

#### Classic Format

1. **Extras** - Command-specific extra data (e.g., flags, expiration for SET)
2. **Key** - Document key (for key-based operations)
3. **Value** - Document value or additional data

Body length = `extras_length + key_length + value_length`

#### Flexible Framing Format

1. **Framing Extras** - Protocol-level metadata (e.g., durability requirements, tracing info)
2. **Extras** - Command-specific extra data
3. **Key** - Document key
4. **Value** - Document value or additional data

Body length = `framing_extras_length + extras_length + key_length + value_length`

Framing extras consist of one or more frames, each with a 1-byte header encoding the frame ID
and length. Common frame types include durability requirements, read/write units, and tracing
context.

### Connection Setup Commands (Not Traced)

These commands are tracked for state but don't generate spans:
They are used to enrich subsequent operations with bucket and collection context.

| Opcode | Name              | Purpose                                    |
|:-------|:------------------|:-------------------------------------------|
| 0x89   | SELECT_BUCKET     | Selects the bucket for the connection      |
| 0xbb   | GET_COLLECTION_ID | Resolves scope.collection to collection ID |

## Bucket/Scope/Collection Tracking

Couchbase uses a hierarchical namespace: **Bucket → Scope → Collection**

### Connection-Scoped State

Unlike protocols where namespace is per-request, Couchbase uses connection-level state:

1. **SELECT_BUCKET (0x89)**: Client sends bucket name in key field. On success, all subsequent operations use this
   bucket.

2. **GET_COLLECTION_ID (0xbb)**: Client sends `scope.collection` in value field to resolve to a Collection ID (CID). On
   success, we cache the scope and collection names.

This is analogous to:

- MySQL's `USE database`
- Redis's `SELECT db_number`

### Per-Connection Cache

OBI maintains a per-connection cache (`couchbaseBucketCache`) that stores:

- `Bucket` - Selected bucket name
- `Scope` - Current scope name
- `Collection` - Current collection name

**Limitation**: If SELECT_BUCKET occurs before OBI starts tracing, the bucket name will be unknown for that connection. This also affects `db.query.text` — see "Collection ID prefix stripping" below for the best-effort fallback.

## Protocol Parsing

The Couchbase packet parsing flow:

1. TCP packets arrive at `ReadTCPRequestIntoSpan`
   in [tcp_detect_transform.go](../../../pkg/ebpf/common/tcp_detect_transform.go)

2. `processPossibleCouchbaseEvent`
   in [couchbase_detect_transform.go](../../../pkg/ebpf/common/couchbase_detect_transform.go) attempts to parse the
   packet

3. Parsing logic lives in the [couchbasekv package](../../../pkg/internal/ebpf/couchbasekv/):
    - `types.go` - Protocol constants (Magic, Opcode, Status, DataType)
    - `header.go` - Header and Packet parsing with truncation tolerance
    - `reader.go` - PacketReader utility for reading binary data

### Multiple Commands per Packet

The parser supports multiple Couchbase commands in a single TCP packet.
The parser iteratively processes each command until all bytes are consumed

### Truncation Tolerance

The parser handles truncated packets gracefully:

- Header fields are always available (24 bytes minimum)
- Key and value are parsed up to available bytes
- Partial keys/values are returned without error

## Span Attributes

OBI generates spans with the following OpenTelemetry semantic conventions:

| Attribute                 | Source             | Example                                |
|---------------------------|--------------------|----------------------------------------|
| `db.system.name`          | Constant           | `"couchbase"`                          |
| `db.operation.name`       | Opcode             | `"GET"`, `"SET"`                       |
| `db.namespace`            | Bucket             | `"mybucket"`                           |
| `db.collection.name`      | Scope + Collection | `"myscope.mycollection"`               |
| `db.query.text`           | Request packet     | `"SET user::1 TTL=3600 {\"name\":…}"`  |
| `db.response.status_code` | Status (on error)  | `"1"`                                  |
| `server.address`          | Connection info    | Server hostname                        |
| `server.port`             | Connection info    | `11210`                                |

### Query statement for KV Operations

We do not have the raw query statement, since it is parsed and transformed into the KV binary format.
We try to render the KV operation in a Redis-style textual format: `OP key [extras] [value]`.
It is optionally added to the `db.query.text` attribute and must be included in `attributes.select` to be emitted.

**Format by opcode family:**

| Opcode family             | Format                                 | Example                                          |
|---------------------------|----------------------------------------|--------------------------------------------------|
| GET, DELETE, GetK, GetMeta | `OP key`                              | `GET user::42`                                   |
| SET, ADD, REPLACE          | `OP key [TTL=N] [value]`             | `SET user::42 TTL=3600 {"name":"alice"}`         |
| APPEND, PREPEND            | `OP key [value]`                      | `APPEND log::1 more`                             |
| INCREMENT, DECREMENT       | `OP key DELTA=N [TTL=N]`             | `INCREMENT counter::x DELTA=1`                   |
| TOUCH, GAT                 | `OP key TTL=N`                        | `TOUCH user::42 TTL=60`                          |

**Value inclusion rules:**

- Values are included only when non-empty, valid UTF-8, not snappy-compressed (DataType flag 0x02),
  and not carrying extended attributes (DataType flag 0x04). When XATTR is set, the value bytes
  contain extended attribute metadata rather than the plain document payload.
- Truncated values are included as-is.
- SET/ADD/REPLACE extras: flags field is always omitted; TTL is shown only when non-zero.
- INCREMENT/DECREMENT extras: DELTA is always shown; INITIAL is omitted; TTL is shown only when non-zero.
- With `capture.instrumentation.db.sanitize_query_text: true` (config v2), a value that would be included,
  truncated or not, is replaced with `?`, for example `SET user::42 TTL=3600 ?`. Operations without a value
  are unchanged.

**Collection ID prefix stripping:**

Modern Couchbase SDKs (3.x+) negotiate collections via HELLO, causing all KV keys to carry a
LEB128-encoded collection ID prefix. OBI strips this prefix when building the query statement:

- When a named collection has been resolved via GET_COLLECTION_ID for the connection (scope and
  collection are cached), the full LEB128 prefix is stripped.
- As a best-effort fallback, a leading null byte (`0x00`, the default collection ID) is stripped
  even when no collection info is cached (e.g., default collection usage, or connections
  established before OBI started).
- Non-default collection IDs (1+) on connections without a cached collection cannot be reliably
  stripped because their LEB128 encoding overlaps with printable ASCII.

## Configuration

Couchbase tracing can be configured via:

- `ebpf.CouchbaseDBCacheSize` - Size of per-connection bucket cache (default matches other protocols)

## SQL++ (N1QL) Query Parsing

In addition to the binary KV protocol on port 11210, Couchbase supports SQL++ (also known as N1QL) queries via HTTP on
port 8093. OBI can parse these HTTP-based queries to generate database spans.

**Note:** SQL++ parsing is a generic feature that works with any database using the SQL++ protocol, not just Couchbase.
When the response contains the N1QL version header, `db.system.name` is set to `"couchbase"`. Otherwise, it is set to
`"other_sql"` for non-Couchbase SQL++ endpoints.

### How It Works

SQL++ queries are sent as HTTP POST requests to the `/query/service` endpoint. OBI intercepts these HTTP requests and:

1. **Detects SQL++ requests** by matching the endpoint pattern (`/query/service`)
2. **Parses the request body** to extract the SQL statement and query context
3. **Identifies Couchbase** by checking for the `version=X.X.X-N1QL` parameter in the response's `Content-Type` header
4. **Extracts operation and table** using the standard SQL parser
5. **Parses namespace information** from the table path or `query_context` field

### Request Formats

SQL++ requests can be sent in two formats:

**JSON:**

```json
{
  "statement": "SELECT * FROM `bucket`.`scope`.`collection` WHERE id = $1",
  "query_context": "default:`bucket`.`scope`"
}
```

**Form-encoded:**

```text
statement=SELECT+*+FROM+users&query_context=default:`mybucket`.`myscope`
```

### Prepared Statements

SDKs can prepare a statement once and then execute it by name. gocb does this by default; other SDKs do it when the query is not ad hoc. The request shapes are:

| Request                                                       | Meaning                                                                   |
|---------------------------------------------------------------|---------------------------------------------------------------------------|
| `{"statement": "PREPARE <stmt>", "auto_execute": true}`       | Prepare and run. The server returns the name in a top-level `"prepared"`. |
| `{"statement": "PREPARE <stmt>"}`                             | Prepare only. The name is in `results[0].name`.                           |
| `{"statement": "PREPARE [FORCE] <name> FROM\|AS <stmt>"}`     | Prepare under a client-chosen name.                                       |
| `{"prepared": "<name>"}` (optionally with `encoded_plan`)     | Execute by name. No `statement` field.                                    |
| `{"statement": "EXECUTE <name> [USING ...]"}`                 | Execute by name in SQL++.                                                 |

OBI strips the `PREPARE` prefix before parsing, so a PREPARE span reports the inner statement. The first token after `PREPARE [FORCE]` is only taken as a name when the text after `FROM`/`AS` starts a statement, so `PREPARE DELETE FROM ...` stays anonymous.

OBI remembers a server-assigned name whenever an HTTP 200 response carries it, even if the auto-executed query then failed. Server-assigned names are derived from the statement, so they are shared across query nodes. A client-chosen name is remembered only when the PREPARE succeeded, and only for the query node it was sent to. Names and their statements live in an LRU keyed by process, `query_context` and name, sized by the Config v2 setting `capture.instrumentation.http.payload_extraction.sqlpp.prepared_statements_cache_size` (default 1024). The generic and Go tracers each keep their own cache; a process's traffic only reaches one of them.

Executions stay unresolved, with operation `EXECUTE`, when OBI never saw the PREPARE:

- **OBI attached late:** an application that prepared its statements before OBI started, including after an OBI restart, keeps executing them by name. SDKs re-prepare only when the server reports the plan as missing or invalid, so those executions can stay unresolved for the life of the process.
- **Eviction:** a name evicted from the cache stays unresolved for the same reason.
- **Processing order:** Go HTTP client spans wait until their buffers have been idle for `go_http_client_buffer_timeout` (default 1s), so executions in the first moments after a PREPARE can be processed before it.

`EXECUTE FUNCTION` calls user-defined functions and is parsed as a plain statement.

### Namespace Resolution

The parser extracts bucket and collection information from multiple sources:

1. **Table path in statement**: `SELECT * FROM`bucket`.`scope`.`collection``
    - Bucket: `bucket`
    - Collection: `scope.collection`

2. **query_context field**: When present, provides the default namespace
    - Format: `default:`bucket`.`scope``
    - The bucket is extracted from this context if not in the table path

3. **Single identifier**: Interpretation depends on whether `query_context` is set
    - With `query_context`: treated as collection name
    - Without `query_context`: treated as bucket name (legacy mode)

### Response Error Handling

SQL++ responses include a status field and optional errors array:

```json
{
  "status": "fatal",
  "errors": [
    {
      "code": 12003,
      "msg": "Keyspace not found in CB datastore: default:bucket.scope.collection"
    }
  ]
}
```

When `status` is not `"success"`, OBI captures the first error's code and message.

### Span Attributes

SQL++ spans are generated with the following attributes:

| Attribute                 | Source                     | Example                              |
|---------------------------|----------------------------|--------------------------------------|
| `db.system.name`          | N1QL header detection      | `"couchbase"` or `"other_sql"`       |
| `db.operation.name`       | SQL parser                 | `"SELECT"`, `"INSERT"`, `"UPDATE"`   |
| `db.namespace`            | Table path / query_context | `"mybucket"`                         |
| `db.collection.name`      | Table path                 | `"myscope.mycollection"`             |
| `db.query.text`           | Request body               | `"SELECT * FROM users WHERE id = ?"` |
| `db.response.status_code` | Error code (on error)      | `"12003"`                            |
| `error.type`              | Error message (on error)   | `"Keyspace not found..."`            |

For prepared statements, `db.operation.name` and `db.query.text` come from the prepared statement. A PREPARE without `auto_execute` reports `db.operation.name` = `"PREPARE"`. An execution whose name OBI never saw prepared reports `db.operation.name` = `"EXECUTE"`; `db.query.text` is the `EXECUTE ...` text when the SQL++ form was used, and empty for a name-only request.

Set `capture.instrumentation.db.sanitize_query_text: true` (config v2) to replace string, numeric and boolean literals in `db.query.text` with `?`, as for SQL spans.

### Configuration

SQL++ parsing requires the following configuration:

- `OTEL_EBPF_HTTP_SQLPP_ENABLED` - Enable/disable SQL++ parsing (default: `false`)
- `OTEL_EBPF_BPF_BUFFER_SIZE_HTTP` - Must be set to a value large enough to capture SQL++ request/response bodies
  (e.g., `2048`). The default is 0 (disabled), which prevents SQL++ body parsing. This is a **per-request and
  per-response limit**: OBI captures up to the configured number of bytes for the request body and, separately, up to
  the same limit for the response body. Maximum is 65535 bytes.
- Endpoint patterns are configured internally to match `/query/service`

### Implementation

The SQL++ parsing logic is implemented in:

- [sqlpp.go](../../../pkg/ebpf/common/http/sqlpp.go) - Main parsing logic
- [sqlpp_test.go](../../../pkg/ebpf/common/http/sqlpp_test.go) - Unit tests
