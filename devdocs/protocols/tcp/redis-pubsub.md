# Redis Pub/Sub

OBI traces `github.com/redis/go-redis/v9.(*PubSub).ReceiveMessage` for ordinary
and pattern subscriptions over RESP2 and RESP3. `PUBLISH`, `SUBSCRIBE`, and
`PSUBSCRIBE` remain separate Redis command spans.

## Application receives

Each successful `ReceiveMessage` call produces a `CLIENT` span covering the
call's entry through its return, following the OpenTelemetry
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

- `Receive`, `ReceiveTimeout`, `Channel`, and `ChannelWithSubscriptions` are not
  instrumented. In particular, `Channel` prefetch does not produce receive spans.
- Failed calls do not produce spans.
- Empty channel names and payloads are supported. Channel names longer than
  256 bytes or containing invalid UTF-8 are not exported.

## Node.js callbacks

OBI's Node.js injection observes callback dispatch in ioredis and node-redis:

- ioredis: `DataHandler.handleSubscriberReply`, used by RESP2 replies and RESP3
  pushes. A span is emitted only when an ordinary or pattern message has
  registered string or Buffer listeners.
- node-redis: `PubSub.handleMessageReply`, with registered ordinary or pattern
  listeners. Buffer and string callbacks for the same message share one span.

These emit `CONSUMER` spans with `messaging.operation.name=process` and
`messaging.operation.type=process`. The span covers the dispatch call, including
synchronous application callbacks. Work continuing after a callback returns is
outside that duration. Channel and body-size attributes match Go receives;
payloads are not recorded. Exceptions retain their original behavior and mark
the dispatch span as failed.

Dispatch spans start new traces. The subscription socket can retain an old HTTP
context, which is not a parent of later messages. OBI does not infer publisher
context or make these spans parents of asynchronous callback work.

Injection finds the clients' CommonJS dispatch modules already in `require.cache`
and patches copies loaded later. Bundled clients that do not expose those
modules are not covered. This uses the existing Node.js injection and tracing
settings; enabling manual spans is not required. The tests exercise ioredis
5.8.2 and node-redis's client 5.10.0; live RESP2/RESP3 coverage also uses ioredis
6.1.0.

[messaging]: https://github.com/open-telemetry/semantic-conventions/blob/v1.41.0/docs/messaging/messaging-spans.md#consumer-spans
