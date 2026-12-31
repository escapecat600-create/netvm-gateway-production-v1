"""Fixed lab.test DNS and TCP responder inside the upstream guest namespace."""
import socket

DEST = '192.0.2.10'
QUESTION = b'\x03lab\x04test\x00\x00\x01\x00\x01'


def answer(query):
    if (len(query) < 12 or query[2] & 0x80 or query[4:6] != b'\x00\x01'
            or query[12:12+len(QUESTION)].lower() != QUESTION):
        raise ValueError('Expected one lab.test A request')
    return (query[:2] + bytes.fromhex('8180 0001 0001 0000 0000')
            + query[12:12+len(QUESTION)] + bytes.fromhex('c00c 0001 0001 0000003c 0004')
            + socket.inet_aton(DEST))


def serve(source):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as dns, socket.socket() as server:
        dns.bind((DEST, 53))
        server.bind((DEST, 8088))
        server.listen(1)
        dns.settimeout(300)
        server.settimeout(15)
        print('STACK_READY', flush=True)
        request, client = dns.recvfrom(1024)
        if client[0] != source:
            raise ValueError('Unexpected DNS source')
        dns.sendto(answer(request), client)
        print('STACK_DNS', flush=True)
        peer, addr = server.accept()
        with peer:
            peer.settimeout(10)
            if addr[0] != source or peer.makefile('rb').readline(128) != b'TEST_REQUEST\n':
                raise ValueError('Unexpected TCP source or payload')
            peer.sendall(b'TEST_RESPONSE\n')
            print('STACK_RECEIVED', flush=True)


if __name__ == '__main__':
    import sys
    serve(sys.argv[1])
