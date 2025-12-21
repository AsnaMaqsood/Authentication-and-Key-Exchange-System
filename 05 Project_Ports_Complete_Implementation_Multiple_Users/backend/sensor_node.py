# sensor_node.py
import socket
import json
import argparse
import time
from base64 import b64encode, b64decode
from protocol.sensor_logic import SensorNode
import traceback

GATEWAY_TCP_HOST = "127.0.0.1"
GATEWAY_TCP_PORT = 8000
GATEWAY_UDP_HOST = "127.0.0.1"
GATEWAY_UDP_PORT = 9000

def recv_all(sock, n):
    parts = []
    remaining = n
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            raise ConnectionError("Socket closed while receiving")
        parts.append(chunk)
        remaining -= len(chunk)
    return b"".join(parts)

def pack_tcp_and_send(msg):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.connect((GATEWAY_TCP_HOST, GATEWAY_TCP_PORT))
        payload = json.dumps(msg).encode()
        s.sendall(len(payload).to_bytes(4, "big") + payload)
        length_bytes = recv_all(s, 4)
        length = int.from_bytes(length_bytes, "big")
        resp = recv_all(s, length)
        return json.loads(resp.decode())
    finally:
        try:
            s.close()
        except Exception:
            pass

def udp_send(addr, obj):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.sendto(json.dumps(obj).encode(), addr)
    finally:
        sock.close()

def udp_listener(sensor_obj, listen_port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", listen_port))
    print(f"[SENSOR] Listening for M2 on UDP 127.0.0.1:{listen_port}")
    while True:
        data, addr = s.recvfrom(65535)
        try:
            msg = json.loads(data.decode())
        except Exception:
            print("[SENSOR] Bad UDP msg")
            continue
        if msg.get("type") == "M2":
            M2 = {
                "SKn": b64decode(msg["SKn"]),
                "beta": b64decode(msg["beta"]),
                "C": b64decode(msg["C"])
            }
            result = sensor_obj.receive_M2_from_gateway_and_generate_M3_for_gateway(M2)
            if "error" in result:
                print("[SENSOR] Error processing M2:", result)
            else:
                m3 = {
                    "type": "M3",
                    "gamma": b64encode(result["gamma"]).decode(),
                    "SN": b64encode(sensor_obj.SN).decode()
                }
                udp_send((GATEWAY_UDP_HOST, GATEWAY_UDP_PORT), m3)
                print("[SENSOR] Sent M3 back to gateway")
        else:
            print("[SENSOR] Unknown UDP message:", msg)

def register_sensor_over_tcp(sensor_obj, listen_port):
    msg = {"type":"register_sensor", "SN": b64encode(sensor_obj.SN).decode(), "udp_port": listen_port}
    resp = pack_tcp_and_send(msg)
    if resp is None:
        raise RuntimeError("No response from gateway during registration")
    SID = b64decode(resp["SID"])
    C   = b64decode(resp["C"])
    sensor_obj.SID = SID
    # compute R = PUF(C) and send R to gateway
    R = sensor_obj.PUF(C)
    msg2 = {"type":"sensor_R", "SN": b64encode(sensor_obj.SN).decode(), "R": b64encode(R).decode()}
    pack_tcp_and_send(msg2)
    print("[SENSOR] Registration finished. Received SID, sent R to gateway.")
    return SID, C

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--sn", default="sensor-1")
    parser.add_argument("--udp-port", type=int, default=9100)
    args = parser.parse_args()

    sensor = SensorNode(args.sn)
    try:
        SID, C = register_sensor_over_tcp(sensor, args.udp_port)
        print("[SENSOR] SID (base64):", b64encode(SID).decode())
    except Exception:
        traceback.print_exc()
        raise SystemExit(1)

    udp_listener(sensor, args.udp_port)
