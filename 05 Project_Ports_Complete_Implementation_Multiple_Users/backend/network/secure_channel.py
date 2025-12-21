import json, socket

def recv_all(sock, n):
    """Read exactly n bytes from a blocking socket."""
    parts = []
    remaining = n
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            raise ConnectionError("Socket closed while receiving")
        parts.append(chunk)
        remaining -= len(chunk)
    return b"".join(parts)

def tcp_send(ip, port, obj):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.connect((ip, port))
        data = json.dumps(obj).encode()
        s.sendall(len(data).to_bytes(4, 'big') + data)
        resp_len_bytes = recv_all(s, 4)
        resp_len = int.from_bytes(resp_len_bytes, 'big')
        resp = recv_all(s, resp_len)
        return json.loads(resp.decode())
    finally:
        try:
            s.close()
        except Exception:
            pass

def tcp_listen(port, handler):
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("", port))
    server.listen()
    print(f"[TCP] Listening on {port}")
    while True:
        conn, addr = server.accept()
        try:
            length_bytes = recv_all(conn, 4)
            length = int.from_bytes(length_bytes, 'big')
            payload = recv_all(conn, length)
            obj = json.loads(payload.decode())
            response = handler(obj)
            data = json.dumps(response).encode()
            conn.sendall(len(data).to_bytes(4, 'big') + data)
        except Exception as e:
            # best-effort: return error to client
            try:
                err = {"error": str(e)}
                data = json.dumps(err).encode()
                conn.sendall(len(data).to_bytes(4, 'big') + data)
            except Exception:
                pass
        finally:
            try:
                conn.close()
            except Exception:
                pass
