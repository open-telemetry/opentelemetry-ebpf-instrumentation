# Redis Pub/Sub

OBI traces go-redis/v9 `PubSub.ReceiveMessage`, `Receive`, and `ReceiveTimeout`
for ordinary and pattern subscriptions over RESP2 and RESP3. `PUBLISH`, `SUBSCRIBE`, and
`PSUBSCRIBE` remain separate Redis command spans.

## Application receives

Each receive call that returns a message produces a `CLIENT` span covering
the outermost receive call's entry through its return, following the OpenTelemetry
[receive conventions][messaging]. Socket reads alone do not establish when
the application receives a message.

The span contains:

- `messaging.system=redis`.
- `messaging.operation.name=receive` and `messaging.operation.type=receive`.
- `messaging.destination.name`: the returned message's actual channel, including
  for pattern subscriptions.
- `messaging.message.body.size`: the payload's byte length. Payload contents are
  not captured.

The span uses the caller's current trace context. Redis Pub/Sub carries no
trace context linking the receive to its publisher. Broker address attributes
are omitted because the receive result does not identify the connection that
supplied the message.

## Limitations

- Nested receive calls produce one span. Acknowledgements, pongs, failed calls,
  and timeouts do not produce message spans.
- Empty channel names and payloads are supported. Channel names longer than
  256 bytes or containing invalid UTF-8 are not exported.

## Go channels

`Channel`, `ChannelSize`, and `ChannelWithSubscriptions` register their returned
Go channels. OBI observes successful application receives through
`runtime.chanrecv` and `runtime.selectgo`, including direct reads, range loops,
nonblocking reads, and selects with other cases. These emit the same `CLIENT`
`receive` spans, timed from the receive or select call to its successful return.
They do not measure the application's subsequent processing.

Buffered messages produce no receive spans until the application takes them.
A closed channel can still deliver buffered messages; an empty or closed-channel
result, a selected timeout, or a subscription acknowledgement produces no
message span. Reusing a channel allocation clears its old Redis registration.
The runtime probes attach only to binaries containing Redis channel APIs and
only when trace output is enabled. They do not depend on Go channel span links.

The probes read the value copied to the application's receive destination.
A receive expression that discards the value and gives the runtime no destination
cannot supply message attributes and is not exported. A nil message pointer is
also not exported. Channel names and payload sizes use the limits above.

## Node.js callbacks

OBI's Node.js injection observes callback dispatch in ioredis and node-redis:

- ioredis: `DataHandler.handleSubscriberReply`, handling Pub/Sub messages over
  RESP2 and RESP3. A span is emitted only when a message has
  registered string or Buffer listeners.
- node-redis: `PubSub.handleMessageReply`, with registered ordinary or pattern
  listeners. Buffer and string callbacks for the same message share one span.

These emit `CONSUMER` spans with `messaging.operation.name=process` and
`messaging.operation.type=process`. The span covers the dispatch call, including
synchronous application callbacks. Work continuing after a callback returns is
outside that duration. Channel and body-size attributes match Go receives;
payloads are not recorded. Exceptions retain their original behavior and mark
the dispatch span as failed.

Each dispatch starts a new trace and makes its processing span active while
calling listeners. Outgoing requests and asynchronous work started by those
listeners inherit that context, including after dispatch returns. When manual
spans are enabled, spans created by listeners also inherit it. The previous
context is restored when dispatch exits. OBI does not infer publisher context
or inherit an old HTTP context from the subscription socket.

Buffered socket writes retain their consumer parent when the batch belongs to
one span. If Node.js combines writes from different spans into one native write,
OBI omits the ambiguous consumer parent and preserves the application's batching.

Injection finds the clients' CommonJS dispatch modules already in `require.cache`
and patches copies loaded later. Bundled clients that do not expose those
modules are not covered. This uses the existing Node.js injection and tracing
settings; enabling manual spans is not required. The tests exercise ioredis
5.8.2 and node-redis's client 5.10.0; live RESP2/RESP3 coverage also uses ioredis
6.1.0.

[messaging]: https://github.com/open-telemetry/semantic-conventions/blob/v1.41.0/docs/messaging/messaging-spans.md#consumer-spans
