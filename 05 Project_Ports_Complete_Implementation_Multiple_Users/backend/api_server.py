import threading
import socket
import time
from typing import Dict, Any, List, Optional

from flask import Flask, request, jsonify
from flask_cors import CORS

# Reuse existing logic/components
from protocol.user_logic import User
from protocol.sensor_logic import SensorNode
from base64 import b64encode, b64decode

# Reuse gateway listeners so the whole stack runs together
import gateway_server as gw
from sensor_node import register_sensor_over_tcp, udp_listener as sensor_udp_listener


app = Flask(__name__)
CORS(app)


# In-memory state (demo only)
users: Dict[str, User] = {}
sensors: Dict[str, Dict[str, Any]] = {}  # key: sensorId (string)

# Simple global log buffer for M1–M4 visualization
logs: List[Dict[str, Any]] = []
LOG_MAX = 500
_log_seq = 0
active_sessions: Dict[str, Dict[str, Any]] = {}  # key: sensorId -> { sessionId, username, startedTs }


def serialize_user(username: str, user: User) -> Dict[str, Any]:
    return {
        "username": username,
        "did": b64encode((user.DID or b"")).decode() if hasattr(user, "DID") else "",
        "boundSids": [b64encode(sid).decode() for sid in getattr(user, "nodes", [])],
    }


def serialize_sensor(sensor_id: str, record: Dict[str, Any]) -> Dict[str, Any]:
    node = record["node"]
    return {
        "sensorId": sensor_id,
        "initialSid": b64encode(record.get("initial_sid", b"")).decode(),
        "sid": b64encode(record.get("sid", b"")).decode(),
        "currentSid": b64encode((node.SID or b"") if getattr(node, "SID", None) is not None else b"").decode(),
        "udpPort": record.get("udp_port"),
        "hasActiveSession": sensor_id in active_sessions,
        "activeSessionId": active_sessions.get(sensor_id, {}).get("sessionId"),
    }


def add_log(entry: Dict[str, Any]):
    global _log_seq
    entry.setdefault("ts", time.time())
    _log_seq += 1
    entry.setdefault("seq", _log_seq)
    logs.append(entry)
    if len(logs) > LOG_MAX:
        del logs[: len(logs) - LOG_MAX]


def rotate_sensor_sid(sensor_id: str, old_sid: bytes, new_sid: bytes):
    if not sensor_id or not new_sid or new_sid == old_sid:
        return
    record = sensors.get(sensor_id)
    if not record:
        return
    record["sid"] = new_sid
    node = record.get("node")
    try:
        if node is not None:
            node.SID = new_sid
    except Exception:
        pass

    # Update every bound user so they hold the latest SID
    for user in users.values():
        try:
            user.nodes = [new_sid if sid == old_sid else sid for sid in user.nodes]
        except Exception:
            continue


def resolve_sensor_sid_info(sensor_id: str) -> Optional[Dict[str, Any]]:
    record = sensors.get(sensor_id)
    if record:
        node = record.get("node")
        current_sid = None
        try:
            if node is not None:
                current_sid = getattr(node, "SID", None)
        except Exception:
            current_sid = None
        current_sid = current_sid or record.get("sid")
        return {
            "sensorId": sensor_id,
            "initialSid": record.get("initial_sid") or record.get("sid"),
            "currentSid": current_sid,
            "source": "api",
        }

    try:
        sn_bytes = sensor_id.encode()
    except Exception:
        return None
    entry = gw.gateway.sensor_registration_list.get(sn_bytes)
    if entry:
        sid = entry.get("SID")
        return {
            "sensorId": sensor_id,
            "initialSid": sid,
            "currentSid": sid,
            "source": "gateway",
        }
    return None


def start_gateway_threads_once():
    # Start the Gateway TCP/UDP listeners in background if not already
    # Use attributes on the module as a simple singleton guard
    if getattr(gw, "_api_started_threads", False):
        return
    threading.Thread(target=gw.tcp_server, daemon=True).start()
    threading.Thread(target=gw.udp_listener, daemon=True).start()
    gw._api_started_threads = True


def get_free_udp_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("", 0))
    port = s.getsockname()[1]
    s.close()
    return port


@app.route("/health", methods=["GET"])
def health():
    return {"ok": True}


@app.route("/log", methods=["POST"])
def external_log_sink():
    # Gateway posts M2/M3 logs here
    data = request.get_json(force=True, silent=True) or {}
    if not data:
        return {"status": "ignored"}, 400
    # Try to enrich with sessionId based on sensorId (from src/dst fields)
    entry = {"source": "gateway", **data}
    try:
        # src like "sensor:base64id" or dst like it; derive sensorId by matching registered sensors
        sensor_b64 = None
        if isinstance(entry.get("src"), str) and entry["src"].startswith("sensor:"):
            sensor_b64 = entry["src"].split(":", 1)[1]
        elif isinstance(entry.get("dst"), str) and entry["dst"].startswith("sensor:"):
            sensor_b64 = entry["dst"].split(":", 1)[1]
        if sensor_b64:
            # Map base64 SN back to our sensorId key
            for sid_key, s in sensors.items():
                try:
                    if b64encode(s["node"].SN).decode() == sensor_b64:
                        sess = active_sessions.get(sid_key)
                        if sess:
                            entry["sessionId"] = sess.get("sessionId")
                        break
                except Exception:
                    pass
    except Exception:
        pass
    add_log(entry)
    return {"status": "ok"}


@app.route("/logs", methods=["GET"])
def get_logs():
    return jsonify(logs)


@app.route("/logs/clear", methods=["POST"])
def clear_logs():
    logs.clear()
    return {"status": "cleared"}


@app.route("/users", methods=["GET"])
def list_users():
    data = [serialize_user(username, user) for username, user in users.items()]
    return {"users": data}


@app.route("/sensors", methods=["GET"])
def list_sensors():
    data = [serialize_sensor(sensor_id, record) for sensor_id, record in sensors.items()]
    return {"sensors": data}


@app.route("/sensor/register", methods=["POST"])
def sensor_register():
    start_gateway_threads_once()
    body = request.get_json(force=True)
    sensor_id = (body.get("sensorId") or body.get("sn") or "").strip()
    if not sensor_id:
        return {"error": "sensorId is required"}, 400

    if sensor_id in sensors:
        sid = sensors[sensor_id]["sid"]
        return {
            "sensorId": sensor_id,
            "sid": b64encode(sid).decode(),
            "udpPort": sensors[sensor_id]["udp_port"],
            "alreadyRegistered": True,
        }

    # Create sensor node and UDP listener to receive M2 and send M3
    node = SensorNode(sensor_id)
    udp_port = get_free_udp_port()

    # Register over TCP to gateway and send R automatically
    sid, C = register_sensor_over_tcp(node, udp_port)

    # Start background listener for M2 on chosen port
    t = threading.Thread(target=sensor_udp_listener, args=(node, udp_port), daemon=True)
    t.start()

    sensors[sensor_id] = {
        "node": node,
        "udp_port": udp_port,
        "sid": sid,
        "initial_sid": sid,
        "C": C,
    }

    add_log({
        "direction": "meta",
        "src": f"sensor:{sensor_id}",
        "dst": "gateway",
        "type": "REGISTER_SENSOR",
        "details": {"udp_port": udp_port, "sid": b64encode(sid).decode()},
    })

    return {
        "sensorId": sensor_id,
        "sid": b64encode(sid).decode(),
        "udpPort": udp_port,
    }


@app.route("/sensor/status", methods=["GET"])
def sensor_status():
    sensor_id = (request.args.get("sensorId") or "").strip()
    if not sensor_id:
        return {"error": "sensorId is required"}, 400
    info = resolve_sensor_sid_info(sensor_id)
    if not info or not info.get("currentSid"):
        return {"error": "sensor not registered"}, 404

    return {
        "sensorId": sensor_id,
        "initialSid": b64encode(info.get("initialSid") or b"").decode(),
        "currentSid": b64encode(info.get("currentSid") or b"").decode(),
        "source": info.get("source"),
    }


@app.route("/sensor/current_sid", methods=["GET"])
def sensor_current_sid():
    sensor_id = (request.args.get("sensorId") or "").strip()
    if not sensor_id:
        return {"error": "sensorId is required"}, 400
    info = resolve_sensor_sid_info(sensor_id)
    if not info or not info.get("currentSid"):
        return {"error": "sensor not registered"}, 404
    return {
        "sensorId": sensor_id,
        "currentSid": b64encode(info.get("currentSid") or b"").decode(),
        "initialSid": b64encode(info.get("initialSid") or b"").decode(),
        "source": info.get("source"),
    }


@app.route("/user/register", methods=["POST"])
def user_register():
    start_gateway_threads_once()
    body = request.get_json(force=True)
    username = (body.get("username") or "").strip()
    password = (body.get("password") or "").strip()
    if not username or not password:
        return {"error": "username and password are required"}, 400

    if username in users:
        return {"error": "user already registered"}, 400

    user = User(username)

    class GatewayStub:
        def register_user(self, ID, k):
            # Reuse gateway TCP channel via gw.handle_tcp
            # Construct raw TCP packet to gateway listener as the user_client does
            import json as _json, socket as _socket
            s = _socket.socket(_socket.AF_INET, _socket.SOCK_STREAM)
            try:
                s.connect((gw.TCP_HOST, gw.TCP_PORT))
                payload = _json.dumps({
                    "type": "register_user",
                    "ID": b64encode(ID).decode(),
                    "k": b64encode(k).decode(),
                }).encode()
                s.sendall(len(payload).to_bytes(4, "big") + payload)
                length_bytes = s.recv(4)
                if not length_bytes:
                    return None
                length = int.from_bytes(length_bytes, "big")
                resp = s.recv(length)
                data = _json.loads(resp.decode())
                return b64decode(data["DID"]) if data and "DID" in data else None
            finally:
                try:
                    s.close()
                except Exception:
                    pass

    try:
        user.register(password, GatewayStub())
    except Exception as exc:
        return {"error": f"registration failed: {exc}"}, 500

    users[username] = user

    add_log({
        "direction": "meta",
        "src": f"user:{username}",
        "dst": "gateway",
        "type": "REGISTER_USER",
        "details": {"did": user.DID.hex()},
    })

    return {"username": username, "did": b64encode(user.DID).decode()}


@app.route("/bind", methods=["POST"])
def bind_user_sensor():
    body = request.get_json(force=True)
    username = (body.get("username") or "").strip()
    sensor_id = (body.get("sensorId") or "").strip()
    if not username or not sensor_id:
        return {"error": "username and sensorId are required"}, 400

    if username not in users:
        return {"error": "user not registered"}, 400
    if sensor_id not in sensors:
        return {"error": "sensor not registered"}, 400

    sid = sensors[sensor_id]["sid"]
    user = users[username]
    # Only store SID list on the user per existing logic
    if sid not in user.nodes:
        user.nodes.append(sid)

    add_log({
        "direction": "meta",
        "src": f"user:{username}",
        "dst": f"sensor:{sensor_id}",
        "type": "BIND",
        "details": {"sid": b64encode(sid).decode()},
    })

    return {"username": username, "sensorId": sensor_id, "sid": b64encode(sid).decode()}


@app.route("/authenticate", methods=["POST"])
def authenticate():
    start_gateway_threads_once()
    body = request.get_json(force=True)
    username = (body.get("username") or "").strip()
    password = (body.get("password") or "").strip()
    sensor_id = (body.get("sensorId") or "").strip()
    if not username or not password or not sensor_id:
        return {"error": "username, password, and sensorId are required"}, 400

    if username not in users:
        return {"error": "user not registered"}, 400
    if sensor_id not in sensors:
        return {"error": "sensor not registered"}, 400

    user = users[username]
    sid = sensors[sensor_id]["sid"]

    # Ensure the user is currently bound to this sensor's SID
    if sid not in getattr(user, "nodes", []):
        return {"error": "user is not bound to this sensor"}, 403

    # Create a UDP socket bound to a free port for M4 response
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    return_port = sock.getsockname()[1]

    # Create sessionId and record active session for this sensor
    session_id = f"{username}:{sensor_id}:{int(time.time()*1000)}"
    active_sessions[sensor_id] = {"sessionId": session_id, "username": username, "startedTs": time.time()}

    # Send M1 via user logic; also push a UI log entry
    # user.authenticate will send UDP M1 to gateway
    user.authenticate(password, sid, udp_sock=sock)
    try:
        # Add M1 log for UI
        add_log({
            "direction": "out",
            "src": f"user:{username}",
            "dst": "gateway",
            "type": "M1",
            "details": {"sid": b64encode(sid).decode(), "return_port": return_port},
            "sessionId": session_id,
        })

        sock.settimeout(15.0)
        data, _addr = sock.recvfrom(65535)
        import json as _json
        msg = _json.loads(data.decode())
        # Log M4 immediately for UI
        add_log({
            "direction": "in",
            "src": "gateway",
            "dst": f"user:{username}",
            "type": "M4",
            "details": {"has_SKi": "SKi" in msg, "has_lambda": "lambda" in msg},
            "sessionId": session_id,
        })

        # Let user object complete processing and state updates
        user.receive_M4(msg, password)

        new_sid = None
        try:
            node = sensors[sensor_id]["node"]
            new_sid = getattr(node, "SID", None)
        except Exception:
            new_sid = None
        if new_sid:
            rotate_sensor_sid(sensor_id, sid, new_sid)
            if new_sid != sid:
                add_log({
                    "direction": "meta",
                    "src": f"sensor:{sensor_id}",
                    "dst": "system",
                    "type": "SID_ROTATE",
                    "details": {
                        "old": b64encode(sid).decode(),
                        "new": b64encode(new_sid).decode(),
                    },
                    "sessionId": session_id,
                })

        ok = "SK" in user.__dict__ and user.SK is not None
        sid_updated = bool(new_sid and new_sid != sid)
        return {"ok": bool(ok), "sidUpdated": sid_updated}
    except socket.timeout:
        add_log({
            "direction": "in",
            "src": "gateway",
            "dst": f"user:{username}",
            "type": "M4",
            "details": {"error": "timeout waiting for M4"},
        })
        return {"error": "Timeout waiting for M4"}, 504
    finally:
        try:
            sock.close()
        except Exception:
            pass
        # Clear active session for this sensor
        try:
            if active_sessions.get(sensor_id, {}).get("sessionId") == session_id:
                active_sessions.pop(sensor_id, None)
        except Exception:
            pass


if __name__ == "__main__":
    start_gateway_threads_once()
    app.run(host="127.0.0.1", port=5000, debug=False)
