# OBI AMQP 0-9-1 protocol parser

OBI traces RabbitMQ client operations over AMQP 0-9-1 on plaintext TCP connections and TLS connections using OpenSSL.

## Protocol Overview

Each frame has a seven-byte header containing the frame type, channel, and payload size. A frame-end marker follows the payload (`0xCE`). A method frame identifies the operation. Content header and body frames carry the message properties and data.

| Method | Client operation | Span kind | Span duration |
|--------|------------------|-----------|---------------|
| `Basic.Publish` | `publish` | Producer | None: the span is instantaneous at the send |
| `Basic.Deliver` | `process` | Consumer | From the read of the delivery to the send of the `Basic.Ack`, `Basic.Nack` or `Basic.Reject` that acknowledges it |
| `Basic.Get-Ok` | `receive` | Client | From the send of the `Basic.Get` on the same channel to the read of the `Basic.Get-Ok` |

A `Basic.Get-Empty` answers a `Basic.Get` without a message and produces no span.

## Protocol Parsing

The [eBPF parser](../../../bpf/generictracer/protocol_amqp.h) recognizes the eight-byte AMQP 0-9-1 greeting. On an existing connection, it can also recognize a complete Basic method frame.

For example, a RabbitMQ client can receive a whole delivery in one socket read. The eBPF parser uses each frame's payload size to locate its end marker and advance to the next frame.

| Frame in this read | What the eBPF parser does |
|--------------------|---------------------------|
| Method: `Basic.Deliver` | Reads the class and method IDs, then saves the offset and length of the method payload. |
| Content header: message properties and body size | Steps over the properties using the frame size. |
| Body: `{"order":1234}` | Steps over the order data using the frame size. |

The parser walks reads and writes separately, and keeps each one's position for the next buffer, so a frame can span buffers in either direction. A method frame cut by the end of a buffer is kept until the next buffer of that direction completes it. One-byte reads, which py-amqp makes for every frame end, reach the parser on AMQP connections. The [k_tracer.c](../../../bpf/generictracer/k_tracer.c) receive path finds those connections by socket in `amqp_sockets` before it resolves the connection, so other protocols' one-byte reads still return early.

When several deliveries arrive together, the parser sends one event to Go per recorded method. Each event carries the method's payload up to 781 bytes, the longest `Basic.Deliver` the protocol allows, and the ringbuf record ends after those bytes.

On kernels with `bpf_loop` (5.17 and later), one program walks the frames of a buffer, and the walk sends the recorded methods in batches of 64 through the emit program, up to 15 batches (960 recorded methods) per buffer. Older kernels walk at most 16 frames in each of 16 programs, which reaches 91 deliveries with one-byte bodies. A buffer with more frames than that is cut short, and the parser loses sync.

The [Go parser](../../../pkg/internal/ebpf/amqpparser/amqp091.go) decodes the exchange, routing key, and delivery tag from the captured `Basic.Deliver` payload. If the exchange is `shop` and the routing key is `orders.created`, OBI emits the span `process shop:orders.created` with `messaging.system=rabbitmq`. The destination uses the exchange or routing key alone when only one is present, and `amq.default` when both are empty. Deliveries do not carry the queue name.

### Losing and regaining sync

The parser loses sync when a frame header has an invalid type or a size above 1 MiB, when a frame end marker is not `0xCE`, or when a buffer has more frames than the walk can reach. It also loses sync when a frame runs past the end of the kernel's 8 KiB copy of a longer buffer, which OBI reads for every plaintext write and for reads into more than one user buffer. It then scans for a frame it can trust: a method frame of a Basic method OBI traces, whose header, payload and end marker are all in the buffer. Spans resume at that frame. The scan starts right after the frame that failed, and at the start of each later buffer until it finds one, up to 64 KiB into a buffer (about 4 KiB on kernels without `bpf_loop`). A read of exactly one frame header with a valid type and size also resumes the walk, because py-amqp reads each frame header on its own.

## Span Timing

The eBPF parser also sends Go the methods that time the spans: the `Basic.Get`, `Basic.Ack`, `Basic.Nack`, `Basic.Reject` and `Basic.Consume` the client sends, and the `Basic.Get-Empty` it receives. Each event carries the frame's channel and the time OBI saw the read or send: when `tcp_recvmsg` or `SSL_read` has copied the data, when `tcp_sendmsg` starts, or when `SSL_write` returns.

[Go](../../../pkg/ebpf/common/amqp091_timing.go) holds a delivery's span until an acknowledgement on its connection and channel names its delivery tag. An acknowledgement with `multiple` set covers every held delivery up to that tag, or all of them when the tag is zero. A span keeps the trace context captured when OBI read the delivery. A `Basic.Get-Ok` that answers no `Basic.Get` OBI saw on its channel in the last 30 seconds gives an instantaneous receive span.

A delivery's span is instantaneous at its read when:

- the `Basic.Consume` that registered its consumer set `no-ack`, so no acknowledgement follows;
- no acknowledgement arrives within 30 seconds;
- it is the oldest of the 4096 deliveries OBI holds, and another delivery arrives.

## Limitations

- A buffer holds at most 960 traced methods on kernels with `bpf_loop`, and about 90 deliveries (16 frames in each of 16 programs) on older kernels. The rest of the buffer goes unparsed, and spans resume at the next frame the scan trusts.
- After a loss of sync, the deliveries before the frame the scan finds have no spans. The scan needs a whole method frame in one buffer or a read of one frame header, so a connection read byte by byte stays out of sync.
- A plaintext write longer than 8 KiB, or a plaintext read of more than 8 KiB into several buffers, loses sync when a frame continues past the kernel's copy. The frames up to the next one the scan trusts have no spans.
- A frame header whose size field is wrong but below 1 MiB is followed as a real frame until its end marker fails to match, so the frames it covers go unparsed.
- A `Basic.Consume` whose arguments make its payload longer than 781 bytes keeps only its first 781 bytes.
- Publish spans have no duration. OBI omits messaging operation duration histograms for AMQP 0-9-1.
- A process span lasts until the acknowledgement, which a consumer can send before or after it handles the message.
- OBI recognizes a `no-ack` consumer by the tag its `Basic.Consume` names. When OBI missed that method, for example because OBI started later, or the broker assigned the tag, the consumer's spans wait for the 30-second timeout.
- pika's I/O loop wakes itself with a one-byte write on a Unix socket pair from the calling thread. OBI then looks up that thread's request under the socket's inode, so the thread's later spans do not join the request it serves.
- Trace context propagation through message headers and applications instrumented by OBI's Go tracer are unsupported.
