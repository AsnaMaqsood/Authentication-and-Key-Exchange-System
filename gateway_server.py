# gateway_server.py (fixed with event-based M3 wait)
import socket, threading, json, time
import requests
from protocol.gateway_logic import Gateway
from base64 import b64encode, b64decode
import traceback

# Ports
TCP_HOST = "127.0.0.1"
TCP_PORT = 8000   # secure registration channel
UDP_HOST = "127.0.0.1"
UDP_PORT = 9000   # insecure authentication channel

gateway = Gateway()

# Mapping SN_bytes -> ("127.0.0.1", port)
sensor_netinfo = {}

# Mailbox for M3 messages and per-sensor events
mailbox = {}           # SN_base64 -> M3 dict
mailbox_lock = threading.Lock()
mailbox_events = {}    # SN_base64 -> threading.Event

# --- TCP helpers ---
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

def to_b64(b: bytes) -> str:
    return b64encode(b).decode()

def from_b64(s: str) -> bytes:
    return b64decode(s.encode())

def key_for_sn(sn_bytes: bytes) -> str:
    return to_b64(sn_bytes)

# --- SensorProxy using Event to wait for M3 ---
class SensorProxy:
    def __init__(self, SN_bytes):
        self.SN = SN_bytes

    def receive_M2_from_gateway_and_generate_M3_for_gateway(self, M2):
        sn_b64 = key_for_sn(self.SN)
        addr = sensor_netinfo.get(self.SN)
        if not addr:
            return {"error": "Sensor network info unknown"}

        # Send M2 to sensor
        m2pack = {
            "type": "M2",
            "SKn": to_b64(M2["SKn"]),
            "beta": to_b64(M2["beta"]),
            "C": to_b64(M2["C"])
        }
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.sendto(json.dumps(m2pack).encode(), addr)
            print(f"[SensorProxy] Sent M2 to sensor at {addr} (SN base64={sn_b64})")
            try:
                requests.post("http://127.0.0.1:5000/log", json={
                    "direction": "out",
                    "src": "gateway",
                    "dst": f"sensor:{sn_b64}",
                    "type": "M2",
                    "details": {"udp_addr": str(addr)}
                })
            except Exception:
                pass
        finally:
            sock.close()

        # --- Check mailbox first (M3 might have arrived early) ---
        with mailbox_lock:
            if sn_b64 in mailbox:
                m3 = mailbox.pop(sn_b64)
                # Early M3 arrived before wait; consume silently to avoid noisy logs
                return {"gamma": b64decode(m3["gamma"])}

            # Otherwise, create Event and store it
            event = threading.Event()
            mailbox_events[sn_b64] = event

        # Wait for M3
        if event.wait(15.0):  # 15s timeout
            with mailbox_lock:
                m3 = mailbox.pop(sn_b64)
                mailbox_events.pop(sn_b64, None)
            print(f"[SensorProxy] Received M3 for sensor {sn_b64}")
            return {"gamma": b64decode(m3["gamma"])}
        else:
            with mailbox_lock:
                mailbox_events.pop(sn_b64, None)
            return {"error": f"Timed out waiting for M3 from sensor after 15s"}

# --- TCP server for registration ---
def handle_tcp_client(conn, addr):
    try:
        length_bytes = recv_all(conn, 4)
        length = int.from_bytes(length_bytes, "big")
        payload = recv_all(conn, length)
        msg = json.loads(payload.decode())
        typ = msg.get("type")
        if typ == "register_user":
            ID = b64decode(msg["ID"])
            k  = b64decode(msg["k"])
            DID = gateway.register_user(ID, k)
            resp = {"DID": b64encode(DID).decode()}
            conn.sendall(len(json.dumps(resp).encode()).to_bytes(4, "big") + json.dumps(resp).encode())
            print(f"[TCP] Registered user {ID} -> DID returned")
        elif typ == "register_sensor":
            SN = b64decode(msg["SN"])
            udp_port = int(msg.get("udp_port", 0))
            SID, C = gateway.register_sensor(SN)
            sensor_netinfo[SN] = (addr[0], udp_port)
            resp = {"SID": to_b64(SID), "C": to_b64(C)}
            conn.sendall(len(json.dumps(resp).encode()).to_bytes(4, "big") + json.dumps(resp).encode())
            print(f"[TCP] Registered sensor {SN} -> SID returned. sensor_netinfo set to {sensor_netinfo[SN]}")
        elif typ == "sensor_R":
            SN = b64decode(msg["SN"])
            R  = b64decode(msg["R"])
            gateway.receive_R_from_sensor(SN, R)
            resp = {"status": "ok"}
            conn.sendall(len(json.dumps(resp).encode()).to_bytes(4, "big") + json.dumps(resp).encode())
            print(f"[TCP] Stored R for sensor {SN}")
        else:
            resp = {"error":"unknown"}
            conn.sendall(len(json.dumps(resp).encode()).to_bytes(4, "big") + json.dumps(resp).encode())
    except Exception:
        traceback.print_exc()
    finally:
        try: conn.close()
        except: pass

def tcp_server():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((TCP_HOST, TCP_PORT))
    server.listen(8)
    print(f"[TCP] Gateway secure server listening on {TCP_HOST}:{TCP_PORT}")
    while True:
        conn, addr = server.accept()
        threading.Thread(target=handle_tcp_client, args=(conn, addr), daemon=True).start()

# --- UDP listener for authentication ---
def udp_listener():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((UDP_HOST, UDP_PORT))
    print(f"[UDP] Gateway insecure listener on {UDP_HOST}:{UDP_PORT}")
    while True:
        data, addr = s.recvfrom(65535)
        try:
            msg = json.loads(data.decode())
        except Exception:
            print("Bad UDP packet")
            continue
        if msg.get("type") == "M1":
            # Handle M1 in a worker thread so this listener can keep receiving M3.
            def handle_M1(m1_msg, client_addr):
                try:
                    M1_local = {
                        "N": b64decode(m1_msg["N"]),
                        "alpha": b64decode(m1_msg["alpha"]),
                        "DID": b64decode(m1_msg["DID"]),
                        "SID": b64decode(m1_msg["SID"]),
                        "ephemeral_public_key": m1_msg.get("ephemeral_public_key", "")  # ECDHE
                    }
                    matched_SN_local = None
                    for SN, info in gateway.sensor_registration_list.items():
                        if gateway.sensor_registration_list[SN]["SID"] == M1_local["SID"]:
                            matched_SN_local = SN
                            break
                    if matched_SN_local is None:
                        err = {"error":"Sensor not registered. Authentication failed."}
                        sock_out = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                        try:
                            sock_out.sendto(json.dumps(err).encode(), client_addr)
                        finally:
                            sock_out.close()
                        return
                    proxy_local = SensorProxy(matched_SN_local)
                    print(f"[UDP] (worker) Processing M1 from {client_addr} for sensor SN(base64)={key_for_sn(matched_SN_local)}")
                    M4_local = gateway.receive_M1_from_user_and_generate_M_2_for_sensor_and_receive_M3_from_sensor_and_generate_M4_for_user(M1_local, proxy_local)
                    sock_out = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    try:
                        if "error" in M4_local:
                            print("[UDP] (worker) Gateway logic returned error:", M4_local)
                            sock_out.sendto(json.dumps(M4_local).encode(), client_addr)
                        else:
                            resp_local = {
                                "SKi": to_b64(M4_local["SKi"]), 
                                "lambda": to_b64(M4_local["lambda"]),
                                "gateway_ephemeral_public_key": to_b64(M4_local["gateway_ephemeral_public_key"])  # ECDHE
                            }
                            sock_out.sendto(json.dumps(resp_local).encode(), client_addr)
                            print("[UDP] (worker) Sent M4 to user", client_addr)
                    finally:
                        sock_out.close()
                except Exception:
                    traceback.print_exc()

            threading.Thread(target=handle_M1, args=(msg, addr), daemon=True).start()

        elif msg.get("type") == "M3":
            try:
                SN = b64decode(msg["SN"])
                key = key_for_sn(SN)
                with mailbox_lock:
                    mailbox[key] = msg
                    # Notify any waiting SensorProxy
                    if key in mailbox_events:
                        mailbox_events[key].set()
                print(f"[UDP] Received M3 from sensor and stored in mailbox for SN (base64): {key}")
                try:
                    # Enrich details for frontend visualization
                    gamma_bytes = b64decode(msg.get("gamma", "")) if isinstance(msg.get("gamma"), str) else b""
                    sid_b64 = None
                    try:
                        sid_b64 = b64encode(gateway.sensor_registration_list.get(SN, {}).get("SID", b"" )).decode()
                    except Exception:
                        sid_b64 = None
                    requests.post("http://127.0.0.1:5000/log", json={
                        "direction": "in",
                        "src": f"sensor:{key}",
                        "dst": "gateway",
                        "type": "M3",
                        "details": {
                            "sn_b64": key,
                            "sid_b64": sid_b64,
                            "gamma_len": len(gamma_bytes)
                        }
                    })
                except Exception:
                    pass
            except Exception:
                print("[UDP] Malformed M3 message:", msg)
        else:
            print("[UDP] Unknown UDP message:", msg)

if __name__ == "__main__":
    threading.Thread(target=tcp_server, daemon=True).start()
    threading.Thread(target=udp_listener, daemon=True).start()
    print(f"Gateway server running (TCP {TCP_PORT} / UDP {UDP_PORT}).")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("Gateway shutting down.")
