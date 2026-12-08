# Redis Pub/Sub observations

Redis command instrumentation observes `PUBLISH`, `SUBSCRIBE`, and `PSUBSCRIBE`
commands. The shared TCP parser can observe subscription commands when the Go
Redis tracer leaves their connections available to shared capture. Go Redis
subscription writes run outside the command methods instrumented by OBI; a
`WithWriter` call alone must not claim their connection as a traced command.
Connection initialization also uses command probes. Their connection claim
ends after reply reading, or a failed write, before the connection returns
to the pool.

## Span conventions

OBI pins OpenTelemetry semantic conventions v1.41.0 in
[`schemas/obi/manifest.yaml`](../../../schemas/obi/manifest.yaml).
The existing [Redis client conventions][redis] apply to command spans:

- Kind: `CLIENT`.
- Attributes: `db.system.name=redis`, `db.operation.name` containing the command,
  and the existing server address and port attributes. Query text follows OBI's
  existing attribute selection and sanitization settings.
- Timing: command execution for the Go command probes, or the captured command
  write through the reply read for shared capture. A subscription command ends
  with its acknowledgement, rather than the lifetime of the subscription.

An incoming Pub/Sub frame proves that message bytes reached a client socket.
It does not establish when a client library passes a message to its caller,
which API the application uses, or how long a callback runs.

The pinned [messaging span conventions][messaging] define `receive` (`CLIENT`)
for an application-initiated pull and `process` (`CONSUMER`) for application
handoff in a push API, normally covering a callback or handler. They prohibit
creating these spans for library-prefetched or cached messages before handoff.
Socket reads alone do not establish either operation. The deprecated `deliver`
value, renamed to `process`, does not establish a separate transport operation.

OBI's NATS and AMQP parsers infer consumer operations from incoming frames.
That existing implementation pattern does not establish the application
handoff required by the pinned messaging conventions for Redis Pub/Sub.

## Application receives

The Go tracer observes `github.com/redis/go-redis/v9.(*PubSub).ReceiveMessage`
from entry to its successful return. It emits a `CLIENT` span with
`messaging.system=redis`, `messaging.operation.name=receive`,
`messaging.operation.type=receive`, `messaging.destination.name` set to the
returned message's channel, and `messaging.message.body.size` set to the
payload's byte length. The payload itself is not captured.

The same hook handles RESP2 and RESP3 and ordinary and pattern subscriptions.
For a pattern subscription, the destination is the message's actual channel.
Empty channel names and empty payloads are preserved. Channels longer than
256 bytes or with invalid UTF-8 are not exported by this hook.

The receive span uses the caller's current context. Redis Pub/Sub carries no
trace context, so OBI does not connect it to a publisher span. Broker address
attributes are omitted: the current connection may have changed since a
message was received.

`Receive`, `ReceiveTimeout`, `Channel`, and `ChannelWithSubscriptions` are not
instrumented by this hook. In particular, `Channel` fills a buffer using
`Receive`; observing that read would count prefetch before the application
consumes a message. These APIs require their own handoff boundaries.

The `messaging.system` registry adds the value `redis`, which is absent from
the pinned enum. The operation, kind, attributes, and timing use existing
OpenTelemetry conventions; no custom delivery operation is introduced.

Further application handoff coverage remains part of
[Redis Pub/Sub support](https://github.com/open-telemetry/opentelemetry-ebpf-instrumentation/issues/1144).

[redis]: https://github.com/open-telemetry/semantic-conventions/blob/v1.41.0/docs/db/redis.md
[messaging]: https://github.com/open-telemetry/semantic-conventions/blob/v1.41.0/docs/messaging/messaging-spans.md#consumer-spans
