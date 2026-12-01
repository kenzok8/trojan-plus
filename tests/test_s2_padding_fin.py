#!/usr/bin/env python3
"""Short-session FIN handling for S2 padding (008064e), fork-adapted e2e test.

Upstream test_s2_padding_fin.py is NOT portable as-is: it extracts
QuicProxySession::receive_tcp_data() from src/quic/quic_session.cpp and
compiles it standalone (with tp::string / memallocator / BoringSSL). The fork
has no quic/ directory, so there is no such method to extract. The same
008064e behaviour lives in the fork's TCP/TLS ServerSession instead:
- src/session/serversession.cpp in_async_read(): EOF while padded and NOT at
  a frame boundary logs "Truncated padded CONNECT frame stream" and destroys
  the session (partial frames are never delivered);
- out_async_read(): EOF after padded data was sent and the encoder has not
  ended sets padding_finish and emits a final END (in_async_write({})).
This file tests that behaviour end-to-end against the real server binary:
a short session that closes after complete DATA/PAD frames (no END) must
still deliver its data, while a session that closes mid-frame must deliver
nothing and must leave the server alive.

Pass BINARY or set S2_BINARY; temporary artifacts are cleaned up unless
S2_LOG_DIR is set.
"""
import os
from pathlib import Path
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest

BINARY = sys.argv.pop(1) if len(sys.argv) > 1 and not sys.argv[1].startswith('-') else os.environ.get('S2_BINARY')
if not BINARY:
    candidates = [Path(__file__).resolve().parents[1] / 'build/trojan',
                  Path.home() / 'workspace/build/trojan-plus-strategy-b/build-integrated/trojan']
    BINARY = next((str(path) for path in candidates if path.is_file()), None)
if not BINARY and ('TF_BUILD' in os.environ or 'CI' in os.environ):
    sys.exit('S2 padding FIN: binary missing; pass BINARY, set S2_BINARY, or build build/trojan')

import hashlib
PASSWORD = 's2-integration-test'
PASSWORD_HASH = hashlib.sha224(PASSWORD.encode()).hexdigest().encode()
TIMEOUT = 10


def exact(sock, size):
    result = bytearray()
    while len(result) < size:
        chunk = sock.recv(size - len(result))
        if not chunk:
            raise EOFError('connection closed before expected bytes')
        result.extend(chunk)
    return bytes(result)


def frame(kind, payload=b''):
    return struct.pack('!BH', kind, len(payload)) + payload


def address(port):
    return b'\x01\x7f\x00\x00\x01' + struct.pack('!H', port)


def request(command, port):
    return PASSWORD_HASH + b'\r\n' + bytes([command]) + address(port) + b'\r\n'


def free_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


class Peer:
    """Recording echo peer: records everything received, echoes it back."""
    def __init__(self):
        self.received = bytearray()
        self.got_data = threading.Event()
        self.lock = threading.Lock()
        self.stopped = threading.Event()
        self.sockets = set()
        self.workers = []
        self.errors = []
        self.listener = socket.socket()
        self.listener.bind(('127.0.0.1', 0))
        self.port = self.listener.getsockname()[1]
        self.listener.listen()
        self.listener.settimeout(.2)
        self.thread = threading.Thread(target=self.accept, name='s2fin-listener')
        self.thread.start()

    def accept(self):
        while not self.stopped.is_set():
            try:
                sock, _ = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                if not self.stopped.is_set():
                    self.errors.append(sys.exc_info()[1])
                return
            sock.settimeout(TIMEOUT)
            with self.lock:
                self.sockets.add(sock)
            worker = threading.Thread(target=self.serve, args=(sock,), name='s2fin-peer')
            self.workers.append(worker)
            worker.start()

    def serve(self, sock):
        try:
            while True:
                data = sock.recv(65536)
                if not data:
                    return
                with self.lock:
                    self.received.extend(data)
                self.got_data.set()
                sock.sendall(data)
        except (ConnectionError, EOFError, ssl.SSLError):
            pass
        except Exception as exc:
            if not self.stopped.is_set():
                self.errors.append(exc)
        finally:
            with self.lock:
                self.sockets.discard(sock)
            sock.close()

    def close(self):
        self.stopped.set()
        self.listener.close()
        self.thread.join(TIMEOUT)
        with self.lock:
            for sock in self.sockets:
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                sock.close()
        for worker in self.workers:
            worker.join(TIMEOUT)
        if self.thread.is_alive() or any(worker.is_alive() for worker in self.workers):
            raise AssertionError('fixture thread failed to stop')
        if self.errors:
            raise AssertionError(f'fixture failures: {self.errors}')


class Process:
    def __init__(self, work, name, config):
        import json
        self.ready = threading.Event()
        path = work / (name + '.json')
        path.write_text(json.dumps(config, indent=2))
        self.log = (work / (name + '.log')).open('wb')
        self.proc = subprocess.Popen([str(Path(BINARY).resolve()), '-c', str(path)],
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.reader = threading.Thread(target=self.capture, name='s2fin-log')
        self.reader.start()
        if not self.ready.wait(TIMEOUT):
            self.close()
            raise AssertionError(f'binary readiness timeout; evidence: {work}')
        if self.proc.poll() is not None:
            self.close()
            raise AssertionError(f'binary exited during startup; evidence: {work}')

    def capture(self):
        for line in self.proc.stdout:
            self.log.write(line)
            self.log.flush()
            if b'service (' in line and b') started at ' in line:
                self.ready.set()

    def close(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(TIMEOUT)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(TIMEOUT)
        self.reader.join(TIMEOUT)
        self.proc.stdout.close()
        self.log.close()
        if self.reader.is_alive():
            raise AssertionError('binary log reader failed to stop')


@unittest.skipUnless(BINARY, 'pass BINARY or set S2_BINARY')
class PaddingFin(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        output = os.environ.get('S2_LOG_DIR')
        if output:
            Path(output).mkdir(parents=True, exist_ok=True)
            cls.work = Path(tempfile.mkdtemp(prefix='s2-padding-fin-', dir=output))
        else:
            work = tempfile.TemporaryDirectory(prefix='s2-padding-fin-')
            cls.addClassCleanup(work.cleanup)
            cls.work = Path(work.name)
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                        '-keyout', str(cls.work / 'key.pem'), '-out', str(cls.work / 'cert.pem'),
                        '-days', '1', '-subj', '/CN=localhost'], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def config(self, port, remote_port):
        return {'run_type': 'server', 'local_addr': '127.0.0.1', 'local_port': port,
                'remote_addr': '127.0.0.1', 'remote_port': remote_port,
                'password': [PASSWORD], 'log_level': 0,
                'ssl': {'cert': str(self.work / 'cert.pem'), 'key': str(self.work / 'key.pem'),
                        'verify': False, 'verify_hostname': False, 'sni': 'localhost',
                        'alpn': ['http/1.1']}, 'experimental': {'pipeline_num': 0}}

    def server(self, name):
        peer = Peer()
        self.addCleanup(peer.close)
        port = free_port()
        proc = Process(self.work, name, self.config(port, 1))
        self.addCleanup(proc.close)
        return port, peer, proc

    def tls(self, port):
        sock = socket.create_connection(('127.0.0.1', port), TIMEOUT)
        self.addCleanup(sock.close)
        ctx = ssl._create_unverified_context()
        ctx.set_alpn_protocols(['http/1.1'])
        tls = ctx.wrap_socket(sock, server_hostname='localhost')
        self.addCleanup(tls.close)
        return tls

    def assert_server_alive(self, port, peer):
        # Fresh legacy CONNECT must still echo after the FIN session ended.
        with self.tls(port) as tls:
            tls.sendall(request(1, peer.port) + b'ping')
            self.assertEqual(exact(tls, 4), b'ping')

    def test_short_session_fin_after_complete_frames(self):
        # 008064e: a short session may close before END, but never inside a
        # frame. Complete DATA frame + FIN (no END) must deliver the data.
        port, peer, _proc = self.server('server-fin-complete')
        with self.tls(port) as tls:
            tls.sendall(request(5, peer.port) + frame(0, b'short'))
            self.assertTrue(peer.got_data.wait(TIMEOUT), 'target never received the short payload')
        self.assertEqual(bytes(peer.received), b'short')
        self.assert_server_alive(port, peer)

    def test_short_session_fin_mid_frame_rejected(self):
        # FIN inside a DATA frame: the partial frame must not be delivered,
        # and the server must stay alive for the next connection.
        port, peer, proc = self.server('server-fin-midframe')
        with self.tls(port) as tls:
            tls.sendall(request(5, peer.port) + frame(0, b'0123456789')[:5])
            time.sleep(0.5)
            # Clean TLS shutdown (close_notify both ways): a bare TCP close
            # surfaces on the server as stream_truncated, not eof, and would
            # never reach the 008064e EOF branch. unwrap() performs the full
            # close_notify exchange, so the server's in_async_read sees eof.
            tls.settimeout(5)
            try:
                tls.unwrap()
            except OSError:
                pass
        time.sleep(0.5)
        self.assertEqual(bytes(peer.received), b'',
                         'partial frame bytes must not reach the target')
        self.assert_server_alive(port, peer)
        self.assertIn('Truncated padded CONNECT frame stream',
                      (self.work / 'server-fin-midframe.log').read_text())


if __name__ == '__main__':
    if not BINARY:
        print('SKIP S2 padding FIN: pass BINARY, set S2_BINARY, or build build/trojan')
    unittest.main()
