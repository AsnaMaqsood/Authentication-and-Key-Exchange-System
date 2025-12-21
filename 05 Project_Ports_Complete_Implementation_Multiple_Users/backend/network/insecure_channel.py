import json, socket

def udp_send(ip, port, obj):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    # If caller provided a desired return/source port, bind so replies go there
    try:
        ret_port = obj.get("return_port")
        if isinstance(ret_port, int) and 0 < ret_port < 65536:
            # Bind to all interfaces on the specified port
            s.bind(("", ret_port))
    except Exception:
        # Non-fatal: fall back to ephemeral port
        pass
    s.sendto(json.dumps(obj).encode(), (ip, port))
    s.close()

def udp_listen(port, handler):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("", port))
    print(f"[UDP] Listening on {port}")
    while True:
        data, addr = s.recvfrom(65535)
        obj = json.loads(data.decode())
        handler(obj, addr)
