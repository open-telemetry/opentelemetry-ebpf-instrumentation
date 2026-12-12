# Copyright The OpenTelemetry Authors
# SPDX-License-Identifier: Apache-2.0

import itertools
import os
import select
import socket
import struct
import time
from urllib.parse import urlparse

from bson import BSON, decode_all


# Fixed framing bound from MongoDB's documented maxMessageSizeBytes default.
# https://www.mongodb.com/docs/manual/reference/command/hello/#mongodb-data-hello.maxMessageSizeBytes
DEFAULT_MAX_MESSAGE_SIZE = 48_000_000
EMPTY_REPLY_SIZE = struct.calcsize("<iiii") + struct.calcsize("<iqii")


class LegacyMongo:
    def __init__(self):
        uri = urlparse(os.environ.get("MONGO_URI", "mongodb://mongo:27017/"))
        self.sock = socket.create_connection((uri.hostname, uri.port or 27017), timeout=5)
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
        self.ids = itertools.count(10)

    def send(self, opcode, body, split_at=(), retry=False):
        request_id = next(self.ids)
        wire = struct.pack("<iiii", len(body) + 16, request_id, 0, opcode) + body
        if retry:
            self.send_with_retries(wire)
        elif split_at:
            start = 0
            for end in (*split_at, len(wire)):
                self.sock.sendall(wire[start:end])
                start = end
                time.sleep(0.02)
        else:
            self.sock.sendall(wire)
        return request_id

    def send_with_retries(self, wire):
        timeout = self.sock.gettimeout()
        remaining = memoryview(wire)
        short_sends = 0
        self.sock.setblocking(False)
        try:
            while remaining:
                try:
                    sent = self.sock.send(remaining)
                except BlockingIOError:
                    if not select.select([], [self.sock], [], timeout)[1]:
                        raise TimeoutError("MongoDB send retry timed out")
                    continue
                if sent == 0:
                    raise RuntimeError("MongoDB closed during send")
                short_sends += sent < len(remaining)
                remaining = remaining[sent:]
        finally:
            self.sock.settimeout(timeout)
        if short_sends == 0:
            raise RuntimeError("Expected a nonblocking short send")

    def read(self, size):
        data = bytearray()
        while len(data) < size:
            # Request the whole body so large replies cross the BPF iovec capture limit.
            chunk = self.sock.recv(size - len(data), socket.MSG_WAITALL)
            if not chunk:
                raise RuntimeError("MongoDB closed the legacy connection")
            data.extend(chunk)
        return bytes(data)

    def reply(self, request_id):
        # Empty OP_REPLY frames are 36 bytes: force a final one-byte receive.
        prefix = self.read(EMPTY_REPLY_SIZE - 1)
        size, _, response_to, opcode = struct.unpack("<iiii", prefix[:16])
        if opcode != 1 or response_to != request_id or not EMPTY_REPLY_SIZE <= size <= DEFAULT_MAX_MESSAGE_SIZE:
            raise RuntimeError("Invalid legacy MongoDB reply header")
        body = prefix[16:] + self.read(size - len(prefix))
        flags, cursor, _, count = struct.unpack("<iqii", body[:20])
        docs = decode_all(body[20:])
        if len(docs) != count or flags & 3:
            raise RuntimeError(f"Legacy MongoDB query failed: {docs}")
        return cursor, docs

    def query(self, namespace, query, batch_size=2, split_at=(), retry=False):
        body = struct.pack("<i", 0) + namespace.encode() + b"\0"
        body += struct.pack("<ii", 0, batch_size) + BSON.encode(query)
        return self.reply(self.send(2004, body, split_at, retry))

    def command(self, command, database="legacydb"):
        _, docs = self.query(f"{database}.$cmd", command, batch_size=-1)
        if len(docs) != 1 or docs[0].get("ok") != 1 or docs[0].get("err"):
            raise RuntimeError(f"Legacy MongoDB command failed: {docs}")
        return docs[0]

    def exercise(self):
        # An 81-byte MongoDB request with ID ten resembles a PostgreSQL Q frame.
        probe = {"ping": 1, "comment": ""}
        overhead = 16 + 4 + len(b"legacydb.$cmd\0") + 8 + len(BSON.encode(probe))
        probe["comment"] = "x" * (81 - overhead)
        self.command(probe)
        namespace = b"legacydb.legacyitems\0"
        self.send(2006, struct.pack("<i", 0) + namespace + struct.pack("<i", 0) + BSON.encode({}))
        self.command({"getLastError": 1})
        documents = b"".join(BSON.encode({"_id": i, "value": "x" * (16 * 1024)}) for i in range(3))
        self.send(2002, struct.pack("<i", 0) + namespace + documents)
        self.command({"getLastError": 1})
        self.send(2001, struct.pack("<i", 0) + namespace + struct.pack("<i", 0)
                  + BSON.encode({"_id": 0}) + BSON.encode({"$set": {"updated": True}}))
        self.command({"getLastError": 1})

        cursor, docs = self.query("legacydb.legacyitems", {}, split_at=(8, 16))
        if len(docs) != 2 or cursor == 0:
            raise RuntimeError("Expected a legacy cursor after the first batch")
        get_more = struct.pack("<i", 0) + namespace + struct.pack("<iq", 1, cursor)
        _, docs = self.reply(self.send(2005, get_more))
        if len(docs) != 1:
            raise RuntimeError("Expected the remaining legacy cursor document")

        self.query("legacydb.largesenditems", {"$comment": "x" * (16 * 1024)})
        self.query("legacydb.aftersenditems", {})
        self.query("legacydb.splitheaderitems", {"$comment": "x" * (16 * 1024)}, split_at=(8,))
        self.query("legacydb.aftersplititems", {})
        self.query("legacydb.shortsenditems", {"$comment": "x" * (4 * 1024 * 1024)}, retry=True)
        self.query("legacydb.afterretryitems", {})
        self.command({"count": "legacyitems", "query": {"updated": True}})
        self.command({"query": {"count": "querywrappeditems"}})
        self.command({
            "aggregate": 1,
            "pipeline": [{"$currentOp": {}}, {"$limit": 1}, {"$project": {"_id": 1}}],
            "cursor": {},
        }, database="admin")
        cursor, _ = self.query("legacydb.legacyitems", {})
        if cursor == 0:
            raise RuntimeError("Expected a cursor to kill")
        self.send(2007, struct.pack("<iiq", 0, 1, cursor))
        # Keep the socket open: killCursors telemetry must not depend on close.
        return {"legacy_opcodes": [2001, 2002, 2004, 2005, 2006, 2007]}


client = None


def exercise_legacy():
    global client
    if client is None:
        client = LegacyMongo()
    try:
        return client.exercise()
    except Exception:
        client.sock.close()
        client = None
        raise
