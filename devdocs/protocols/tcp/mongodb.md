# MongoDB

OBI instruments MongoDB client operations over uncompressed `OP_MSG` and legacy
wire-protocol messages. The server version alone does not select the wire
format: MongoDB introduced `OP_MSG` in 3.6, deprecated legacy opcodes in 5.0, and
removed them in 5.1 except for `OP_QUERY` connection handshakes.
[MongoDB wire protocol](https://www.mongodb.com/docs/manual/reference/mongodb-wire-protocol/)

## Legacy operations

| Opcode | Operation |
| --- | --- |
| `OP_QUERY` | `find` for collection queries; the command name for queries against `<database>.$cmd` |
| `OP_REPLY` | Completes a captured query or cursor request using `responseTo` |
| `OP_GET_MORE` | `getMore` on the named collection |
| `OP_INSERT` | `insert` on the named collection |
| `OP_UPDATE` | `update` on the named collection |
| `OP_DELETE` | `delete` on the named collection |
| `OP_KILL_CURSORS` | `killCursors`; database and collection are unavailable in this message |

OBI derives the database and collection from the legacy namespace, splitting at
the first dot. Commands wrapped in `$query` or `query` are supported. Collectionless
commands such as `{aggregate: 1}` retain the database and omit the collection.
Connection handshakes and heartbeat commands, including both `isMaster` and
`ismaster`, are ignored.
Authentication and user-management errors retain only the error code and code
name, as on the `OP_MSG` path.

Query and `getMore` durations run from the first captured request bytes to the
end of the reply. An empty result batch is successful. OBI reads query-failure
and cursor-not-found flags; application documents are never interpreted as
command status. Commands use their reply's `ok` field. Exhaust queries complete
when the server closes the cursor or returns an error.

Legacy inserts, updates, deletes, and cursor kills have no direct reply. OBI
reports their captured send duration, which is zero when sent in one socket
operation, with span status unset. This does not confirm server success. A
subsequent `getLastError` command is reported separately, including any write
error; its outcome and duration are not assigned to the preceding write.
[Legacy message formats](https://www.mongodb.com/docs/manual/legacy-opcodes/)

## Capture limits

Legacy frame lengths are capped at 48,000,000 bytes, the documented
[`hello.maxMessageSizeBytes` default](https://www.mongodb.com/docs/manual/reference/command/hello/#mongodb-data-hello.maxMessageSizeBytes).
This is a fixed framing sanity bound; OBI does not learn per-server limits from
handshakes.

Legacy decoding reassembles split headers and bodies and walks coalesced frames
using their declared lengths. It retains at most 4 KiB of each frame's leading
bytes and 128 outstanding requests per connection. The shared TCP decoder cache
holds at most 1,024 process and connection pairs. Replyless operations are
reported while the socket remains open.

The normal TCP capture budget still applies. Uncaptured payload can be skipped
when its wire length is known, but an uncaptured frame header stops decoding
that direction for the rest of the record. After a framing error, OBI retries
header decoding at the next TCP record. Commands whose name or status cannot be
recovered from captured BSON are omitted. Lost request events, ambiguous request
IDs, and unmatched replies do not produce reply-backed spans.

Compressed `OP_COMPRESSED` payloads remain unsupported. Ordinary `OP_MSG`
exchanges use the existing MongoDB parser. Go driver library instrumentation is
separate from this wire-protocol path.
