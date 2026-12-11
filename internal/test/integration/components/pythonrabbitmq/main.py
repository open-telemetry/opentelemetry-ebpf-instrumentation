# Copyright The OpenTelemetry Authors
# SPDX-License-Identifier: Apache-2.0

import os
import socket
import time
from functools import partial
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pika
from kombu import Connection, Exchange, Producer, Queue, binding

BROKER_URL = os.getenv("AMQP_URL", "amqp://guest:guest@127.0.0.1:5672/")
TIMEOUT_SECONDS = 5
# more deliveries in one read than the walk without bpf_loop reaches
BIG_BATCH = 300
# the longest names a Basic.Deliver can carry
LONG_EXCHANGE = "long-" + "e" * 250
LONG_ROUTING_KEY = "long-" + "r" * 250
# how long the pika consumer handles a delivery before acknowledging it
PROCESSING_SECONDS = 0.05

# The queues are exclusive: RabbitMQ deprecates transient queues that are not
PIKA_QUEUE = "oats-pika"

KOMBU_EXCHANGE = Exchange("oats-kombu", type="direct", durable=False)
KOMBU_QUEUE = Queue("oats-kombu", exchange=KOMBU_EXCHANGE, routing_key="kombu", exclusive=True)

# py-amqp reads a one-byte body and its frame end in separate reads,
# and the second delivery follows the first one's body
KOMBU_SHORT_KEYS = ("short-a", "short-b")
KOMBU_SHORT_QUEUE = Queue(
    "oats-kombu-short",
    bindings=[binding(KOMBU_EXCHANGE, routing_key=key) for key in KOMBU_SHORT_KEYS],
    exclusive=True,
)


def pika_roundtrip(url: str, queue: str) -> None:
    """Publishes twice to the default exchange: one message is delivered to a
    consumer (Basic.Deliver), the other is pulled (Basic.Get-Ok)."""
    connection = pika.BlockingConnection(pika.URLParameters(url))
    try:
        channel = connection.channel()
        channel.queue_declare(queue=queue, exclusive=True)
        channel.basic_qos(prefetch_count=1)

        channel.basic_publish(exchange="", routing_key=queue, body=b"consumed")
        for method, _, _ in channel.consume(queue, inactivity_timeout=TIMEOUT_SECONDS):
            if method is None:
                raise TimeoutError("no delivery")
            time.sleep(PROCESSING_SECONDS)
            channel.basic_ack(method.delivery_tag)
            break
        channel.cancel()

        channel.basic_publish(exchange="", routing_key=queue, body=b"pulled")
        deadline = time.monotonic() + TIMEOUT_SECONDS
        while time.monotonic() < deadline:
            method, _, _ = channel.basic_get(queue, auto_ack=True)
            if method is not None:
                return
            time.sleep(0.1)
        raise TimeoutError("nothing to get")
    finally:
        connection.close()


def kombu_roundtrip(queue: Queue, routing_keys: tuple[str, ...], body: bytes) -> None:
    """Publishes a message per routing key to a direct exchange and consumes them
    through py-amqp, Celery's client."""
    received = []

    def on_message(_body, message) -> None:
        message.ack()
        received.append(message)

    with Connection(BROKER_URL, transport="pyamqp", connect_timeout=TIMEOUT_SECONDS) as conn:
        producer = Producer(conn)
        for routing_key in routing_keys:
            producer.publish(body, exchange=KOMBU_EXCHANGE, routing_key=routing_key, declare=[queue])
        with conn.Consumer(queue, callbacks=[on_message]):
            while len(received) < len(routing_keys):
                conn.drain_events(timeout=TIMEOUT_SECONDS)


def delivery(exchange: str, tag: int, routing_key: str = "") -> bytes:
    method = pika.spec.Basic.Deliver("c", tag, False, exchange, routing_key or str(tag))
    return b"".join((
        pika.frame.Method(1, method).marshal(),
        pika.frame.Header(1, 1, pika.BasicProperties()).marshal(),
        pika.frame.Body(1, b"x").marshal(),
    ))


def receive_chunks(*chunks: bytes) -> None:
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        with socket.create_connection(listener.getsockname(), TIMEOUT_SECONDS) as client:
            peer, _ = listener.accept()
            with peer:
                client.sendall(pika.frame.ProtocolHeader().marshal())
                for chunk in chunks:
                    peer.sendall(chunk)
                    if client.recv(len(chunk), socket.MSG_WAITALL) != chunk:
                        raise ValueError("incomplete delivery read")


def receive_delivery_batch() -> None:
    receive_chunks(b"".join(delivery("batch", tag) for tag in range(1, 66)))


def receive_big_batch() -> None:
    receive_chunks(b"".join(delivery("many", tag) for tag in range(1, BIG_BATCH + 1)))


def receive_long_names() -> None:
    first = delivery(LONG_EXCHANGE, 1, LONG_ROUTING_KEY)
    # 300 bytes end inside the 527-byte method
    receive_chunks(first[:300], first[300:] + delivery(LONG_EXCHANGE, 2, LONG_ROUTING_KEY))


def send_split_publish() -> None:
    """Writes a Basic.Publish cut inside its method frame, then the rest."""
    frames = b"".join((
        pika.frame.Method(1, pika.spec.Basic.Publish(exchange="split", routing_key="publish-cut")).marshal(),
        pika.frame.Header(1, 1, pika.BasicProperties()).marshal(),
        pika.frame.Body(1, b"x").marshal(),
    ))
    cut = 12
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        with socket.create_connection(listener.getsockname(), TIMEOUT_SECONDS) as client:
            peer, _ = listener.accept()
            with peer:
                client.sendall(pika.frame.ProtocolHeader().marshal())
                for part in (frames[:cut], frames[cut:]):
                    client.sendall(part)
                    peer.recv(len(part), socket.MSG_WAITALL)


def receive_split_method() -> None:
    for exchange in ("class-cut", "exchange-cut"):
        first = delivery(exchange, 1)
        # Seven header bytes and the two-byte class ID, or the start of the
        # exchange short string (its length byte precedes the exchange name).
        cut = 7 + 2 if exchange == "class-cut" else first.index(exchange.encode()) - 1
        receive_chunks(first[:cut], first[cut:] + delivery(exchange, 2))


def receive_split_header() -> None:
    first = delivery("header-cut", 1)
    receive_chunks(first[:2], first[2:4], first[4:] + delivery("header-cut", 2))

    first = delivery("one-byte-cut", 1)
    receive_chunks(first[:2], first[2:3], first[3:7], first[7:] + delivery("one-byte-cut", 2))


ROUTES = {
    "/split-header": receive_split_header,
    "/delivery-batch": receive_delivery_batch,
    "/big-batch": receive_big_batch,
    "/long-names": receive_long_names,
    "/publish-split": send_split_publish,
    "/split-method": receive_split_method,
    "/pika": partial(pika_roundtrip, BROKER_URL, PIKA_QUEUE),
    "/pika-tls": partial(pika_roundtrip, os.getenv("AMQPS_URL", "amqps://localhost:5671/"), "oats-pika-tls"),
    "/kombu": partial(kombu_roundtrip, KOMBU_QUEUE, ("kombu",), b"kombu"),
    "/kombu-short": partial(kombu_roundtrip, KOMBU_SHORT_QUEUE, KOMBU_SHORT_KEYS, b"x"),
}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        roundtrip = ROUTES.get(self.path)
        if roundtrip is None:
            self.send_response(404)
            self.end_headers()
            return

        try:
            roundtrip()
        except Exception as exc:  # noqa: BLE001 - the error becomes the response
            self.reply(500, str(exc).encode())
            return
        self.reply(200, b"OK")

    def reply(self, status: int, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, _format: str, *_args: object) -> None:
        return


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
