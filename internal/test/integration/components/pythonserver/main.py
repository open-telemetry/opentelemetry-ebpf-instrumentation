from flask import Flask, request, Response
import os
import subprocess
import click
import requests
import time
import json
import logging


class SimpleJsonFormatter(logging.Formatter):
    def format(self, record):
        data = {
            "message": record.getMessage(),
            "level": record.levelname
        }
        return json.dumps(data)


app = Flask(__name__)

handler = logging.StreamHandler()
handler.setFormatter(SimpleJsonFormatter())
app.logger.handlers = [handler]
app.logger.setLevel(logging.INFO)


@app.cli.command("hello")
@click.argument("name")
def create_user(name):
    print(f"Hello {name}")

@app.cli.command("migrate")
@click.argument("name")
def create_user(name):
    print(f"Nothing to migrate for {name}")

@app.route("/smoke")
def smoke():
    return Response(status=200)

@app.route("/greeting")
def ping():
    return "PONG!"

@app.get(
    "/api/customers/<customer_id>",
)
def customer(customer_id):
    return {"customer_id": customer_id}

@app.get(
    "/files/<path:files>",
)
def files(files):
    return {"files": files}

@app.route("/chunks")
def chunks():
    return Response(b"x" * 1000 for _ in range(5))

@app.route("/fetch_chunks")
def fetch_chunks():
    response = requests.get("http://localhost:8380/chunks", timeout=5)
    return str(len(response.content))

@app.route("/tracemetoo")
def traceme():
    response = requests.get("https://utestserverssl:3043/users", verify=False)
    if response.status_code == 200:
        return response.json()
    return "PONG!"

@app.route("/black_hole")
def black_hole():
    time.sleep(200000)

    return "LIGHT!"

@app.route("/v1/traces", methods=["POST"])
def otlp_traces():
    return Response(status=200)

@app.route("/users", methods=['POST'])
def users():
    content = request.json
    return content

@app.route("/bad_dns")
def bad_dns():
    try:
        requests.get("https://www.opentelemetry.invalid")
    except Exception:
        pass
    return "Invalid DNS"

@app.route("/ok_dns")
def ok_dns():
    try:
        requests.get("https://opentelemetry.io")
    except Exception:
        pass

    return "OK DNS"

@app.route("/json_logger")
def json_logger():
    log = "this is a json log"
    app.logger.info(log)
    return log


@app.route("/nested_logger")
def nested_logger():
    # log after a nested HTTP client span must keep the server span context
    rid = request.args.get("id", "")
    app.logger.info(f"nested: before client {rid}")
    requests.get("http://testservergrpcgo:8080/smoke", timeout=5)
    app.logger.info(f"nested: after client {rid}")
    return "ok"


FORKED_STATUS = 230
EXECD_STATUS = 231
PERL_GET = (
    r'my $s = IO::Socket::INET->new("localhost:8380") or exit 1;'
    r' print $s "GET /execd HTTP/1.0\r\nHost: localhost\r\n\r\n";'
    r' my $l = <$s>; exit($l =~ / 231 / ? 0 : 1);'
)


@app.route("/fork/<int:jobs>")
def fork_jobs(jobs):
    for _ in range(jobs):
        pid = os.fork()
        if pid == 0:
            status = 1
            try:
                if requests.get("http://localhost:8380/forked", timeout=5).status_code == FORKED_STATUS:
                    status = 0
            finally:
                os._exit(status)
        _, status = os.waitpid(pid, 0)
        if status != 0:
            return Response(status=500)
    return Response(status=200)


@app.route("/forked")
def forked():
    return Response(status=FORKED_STATUS)


@app.route("/exec/<int:jobs>")
def exec_jobs(jobs):
    for _ in range(jobs):
        if subprocess.call(["perl", "-MIO::Socket::INET", "-e", PERL_GET]) != 0:
            return Response(status=500)
    return Response(status=200)


@app.route("/execd")
def execd():
    return Response(status=EXECD_STATUS)


if __name__ == '__main__':
    print(f"Server running: port={8380} process_id={os.getpid()}")
    app.run(host="0.0.0.0", port=8380, debug=False)
