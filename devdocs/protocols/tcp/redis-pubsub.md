# Redis Pub/Sub observations

Redis command instrumentation observes `PUBLISH`, `SUBSCRIBE`, and `PSUBSCRIBE`
commands. The shared TCP parser can observe subscription commands when the Go
Redis tracer leaves their connections available to shared capture. Go Redis
subscription writes run outside the command methods instrumented by OBI; a
`WithWriter` call alone must not claim their connection as a traced command.
Connection initialization also uses command probes, so their connection claim
must end when the command returns.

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

This change does not add message-delivery spans, a custom messaging operation,
or registry extensions. Application handoff and its timing remain unresolved
for [Redis Pub/Sub support](https://github.com/open-telemetry/opentelemetry-ebpf-instrumentation/issues/1144).

[redis]: https://github.com/open-telemetry/semantic-conventions/blob/v1.41.0/docs/db/redis.md
[messaging]: https://github.com/open-telemetry/semantic-conventions/blob/v1.41.0/docs/messaging/messaging-spans.md#consumer-spans
