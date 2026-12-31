"""Check the production curl invocation against synthetic loopback SOCKS peers."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import secrets
import socket
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
import endpoint
from transition import curl_via_socks


def serve(listener, credentials, downgrade):
    if credentials is not None:
        conn, _ = listener.accept()
        with conn, conn.makefile('rb') as stream:
            conn.settimeout(4)
            if stream.read(3) != b'\x05\x01\x00':
                raise ValueError('Expected an unauthenticated SOCKS5 probe')
            conn.sendall(b'\x05\x00' if downgrade else b'\x05\xff')
        if downgrade:
            return

    conn, _ = listener.accept()
    with conn, conn.makefile('rb') as stream:
        conn.settimeout(4)
        version, count = stream.read(2)
        method = 0 if credentials is None else 2
        if version != 5 or method not in stream.read(count):
            raise ValueError('Unexpected SOCKS5 methods')
        conn.sendall(bytes([5, method]))
        if credentials is not None:
            if stream.read(1) != b'\x01':
                raise ValueError('Unexpected SOCKS5 password version')
            for key in ('user', 'password'):
                if stream.read(stream.read(1)[0]) != credentials[key].encode():
                    raise ValueError('SOCKS5 credentials changed during transport')
            conn.sendall(b'\x01\x00')
        if stream.read(4) != bytes([5, 1, 0, 3]):
            raise ValueError('Expected CONNECT with remote DNS')
        if stream.read(stream.read(1)[0]) != b'lab.test' or stream.read(2) != bytes([0, 80]):
            raise ValueError('Unexpected target')
        conn.sendall(bytes([5, 0, 0, 1, 127, 0, 0, 1, 0, 80]))
        while stream.readline() not in (b'\r\n', b''):
            pass
        conn.sendall(b'HTTP/1.0 200 OK\r\n\r\nip=1.1.1.1\n')


def check(credentials, downgrade=False):
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 0))
        listener.settimeout(6)
        listener.listen(1)
        ep = endpoint.Endpoint(*listener.getsockname())
        with ThreadPoolExecutor(max_workers=1) as pool:
            worker = pool.submit(serve, listener, credentials, downgrade)
            try:
                result = curl_via_socks(ep, 'http://lab.test', credentials, interface='lo')
            except ValueError as exc:
                if not downgrade or 'без пароля' not in str(exc):
                    raise
            else:
                if downgrade or result != f'ip=1.1.1.1\n\n200 127.0.0.1 127.0.0.1 {ep.port}':
                    raise SystemExit('Unexpected curl peer information')
            finally:
                worker.result()


if __name__ == '__main__':
    check(None)
    pair = dict(user='client-test', password=' :$"\\#@ ' + secrets.token_hex(123) + '"')
    check(pair)
    check(pair, downgrade=True)
    print('[OK] curl на loopback проверен с паролем и без. Переход на iponly отклонён.')
