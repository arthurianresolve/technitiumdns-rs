#!/usr/bin/env python3
"""Exercise the S01 administration limits against the built daemon."""

import argparse
import contextlib
import selectors
import signal
import socket
import subprocess
import time


@contextlib.contextmanager
def daemon(binary):
    process = subprocess.Popen(
        [binary, "--admin-listen", "127.0.0.1:0"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            if not selector.select(5):
                raise AssertionError("administration listener did not become ready")
        line = process.stdout.readline().strip()
        prefix = "admin listening on "
        if not line.startswith(prefix):
            raise AssertionError(f"unexpected readiness line {line!r}")
        host, port = line.removeprefix(prefix).rsplit(":", 1)
        if host != "127.0.0.1":
            raise AssertionError(f"administration bound to {host!r}")
        yield process, (host, int(port))
    finally:
        if process.poll() is None:
            process.send_signal(signal.SIGTERM)
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        process.stdout.close()
        process.stderr.close()


def closes_without_reply(connection):
    connection.settimeout(1)
    try:
        result = connection.recv(1)
    except ConnectionResetError:
        return
    if result:
        raise AssertionError(f"closed connection returned response bytes {result!r}")


def check_connection_deadline(binary):
    with daemon(binary) as (process, address):
        with socket.create_connection(address, timeout=2) as connection:
            connection.sendall(b"GET /healthz HTTP/1.1\r\n")
            started = time.monotonic()
            connection.settimeout(5)
            if connection.recv(1):
                raise AssertionError("incomplete request received a response")
            elapsed = time.monotonic() - started
            if not 2.8 <= elapsed < 5:
                raise AssertionError(f"connection deadline took {elapsed:.3f}s")
        process.send_signal(signal.SIGTERM)
        if process.wait(timeout=2) != 0:
            raise AssertionError("daemon failed to stop after connection deadline")
    return elapsed


def check_shutdown_grace(binary):
    with daemon(binary) as (process, address):
        with contextlib.ExitStack() as stack:
            active = []
            for _ in range(32):
                connection = stack.enter_context(socket.create_connection(address, timeout=2))
                connection.sendall(b"GET /healthz HTTP/1.1\r\n")
                active.append(connection)
            time.sleep(0.1)
            queued = stack.enter_context(socket.create_connection(address, timeout=2))
            queued.sendall(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n")
            queued.settimeout(0.1)
            try:
                queued.recv(1)
            except socket.timeout:
                pass
            else:
                raise AssertionError("queued request entered before a slot cleared")

            started = time.monotonic()
            process.send_signal(signal.SIGTERM)
            if process.wait(timeout=2) != 0:
                raise AssertionError("daemon failed to stop within two seconds")
            elapsed = time.monotonic() - started
            if not 0.2 <= elapsed < 2:
                raise AssertionError(f"administration shutdown took {elapsed:.3f}s")
            for connection in active:
                closes_without_reply(connection)
            closes_without_reply(queued)
    return elapsed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", help="built tdnsd executable")
    args = parser.parse_args()
    deadline = check_connection_deadline(args.binary)
    shutdown = check_shutdown_grace(args.binary)
    print(f"S01 administration deadline {deadline:.3f}s, drain {shutdown:.3f}s, queued request suppressed")


if __name__ == "__main__":
    main()
