# user_client.py (patched)
import socket
import json
import threading
import time
from base64 import b64encode, b64decode
from protocol.user_logic import User
from protocol.sensor_logic import SensorNode
import requests

GATEWAY_TCP_HOST = "127.0.0.1"
GATEWAY_TCP_PORT = 8000
GATEWAY_UDP_HOST = "127.0.0.1"
GATEWAY_UDP_PORT = 9000
UDP_USER_PORT = 9101  # where user listens for M4
API_BASE = "http://127.0.0.1:5000"

# --- TCP helper ---
def pack_tcp_and_send(msg):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.connect((GATEWAY_TCP_HOST, GATEWAY_TCP_PORT))
    payload = json.dumps(msg).encode()
    s.sendall(len(payload).to_bytes(4, "big") + payload)
    length_bytes = s.recv(4)
    if not length_bytes:
        s.close()
        return None
    length = int.from_bytes(length_bytes, "big")
    resp = s.recv(length)
    s.close()
    return json.loads(resp.decode())

# --- UDP listener for M4 ---
def udp_listener(user_obj, password, sock):
    print(f"[USER] Listening for M4 on UDP {sock.getsockname()}")
    while True:
        data, addr = sock.recvfrom(65535)
        try:
            msg = json.loads(data.decode())
        except Exception:
            print("[USER] Bad UDP packet")
            continue
        if "SKi" in msg and "lambda" in msg:
            print("[USER] Received M4 from gateway")
            user_obj.receive_M4(msg, password)
        else:
            print("[USER] Unknown UDP message:", msg)

if __name__ == "__main__":
    username = input("Enter username: ").strip()
    password = input("Enter password: ").strip()
    sensor_sid_b64 = ""

    sensor_choice = input("Enter sensor ID to bind (leave blank to paste SID manually): ").strip()
    if sensor_choice:
        try:
            resp = requests.get(f"{API_BASE}/sensor/current_sid", params={"sensorId": sensor_choice}, timeout=5)
            if resp.ok:
                data = resp.json()
                sensor_sid_b64 = (data.get("currentSid") or data.get("initialSid") or "").strip()
                if sensor_sid_b64:
                    print(f"[USER] Retrieved SID for sensor '{sensor_choice}'.")
                else:
                    print(f"[USER] Sensor '{sensor_choice}' did not return a SID; please paste manually.")
            else:
                print(f"[USER] Failed to fetch SID for sensor '{sensor_choice}': HTTP {resp.status_code}")
        except Exception as exc:
            print(f"[USER] Error fetching SID for sensor '{sensor_choice}': {exc}")

    if not sensor_sid_b64:
        sensor_sid_b64 = input("Paste sensor SID: ").strip()

    # Initialize user
    user = User(username)

    # TCP registration via stub
    class GatewayStub:
        def register_user(self, ID, k):
            msg = {
                "type": "register_user",
                "ID": b64encode(ID).decode(),
                "k": b64encode(k).decode()
            }
            resp = pack_tcp_and_send(msg)
            return b64decode(resp["DID"])

    gwstub = GatewayStub()
    user.register(password, gwstub)
    print("[USER] Registered locally. DID (hex):", user.DID.hex())

    # Create a single UDP socket bound to the user's port (used for send+recv)
    user_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    user_sock.bind(("127.0.0.1", UDP_USER_PORT))

    # Start UDP listener in background (using the same socket)
    t = threading.Thread(target=udp_listener, args=(user, password, user_sock), daemon=True)
    t.start()

    # Prepare sensor placeholder
    sid_bytes = b64decode(sensor_sid_b64)
    sensor_placeholder = SensorNode(sensor_choice or "placeholder")
    sensor_placeholder.SID = sid_bytes
    user.nodes.append(sensor_placeholder.SID)  # bind sensor

    # --- Authentication ---
    print("[USER] Starting authentication with sensor...")
    user.authenticate(password, sensor_placeholder.SID, udp_sock=user_sock)

    # Keep main thread alive
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("User client exiting.")
