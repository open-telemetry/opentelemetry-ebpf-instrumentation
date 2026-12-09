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

[messaging]: https://github.com/open-telemetry/semantic-conventions/blob/v1.41.0/docs/messaging/messaging-spans.md#consumer-spans
