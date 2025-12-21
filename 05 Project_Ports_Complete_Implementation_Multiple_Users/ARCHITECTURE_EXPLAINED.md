# Architecture Explanation: Why Two Layers?

## The Problem

**Question**: Why have `gateway_server.py`, `sensor_node.py`, `user_client.py` when we already have `Gateway`, `User`, `SensorNode` classes in the protocol folder?

**Answer**: Separation of Concerns - Logic vs Infrastructure

---

## Layer 1: Protocol Classes (Pure Logic)

### `protocol/gateway_logic.py` - Gateway Class

```python
class Gateway:
    def register_user(self, ID: bytes, k: bytes) -> bytes:
        # Pure logic - just calculations
        DID, b_i = self.calculate_DID(ID)
        self.user_registration_list[ID] = {
            "k": k, "b_i": b_i, "DID": DID
        }
        return DID  # Just returns bytes
```

**What it does**: 
- ✅ Compute DID = b_i ⊕ ID
- ✅ Store in dictionary
- ✅ Return DID

**What it does NOT do**:
- ❌ Doesn't know about TCP/UDP
- ❌ Doesn't know about sockets
- ❌ Doesn't know about JSON encoding
- ❌ Doesn't know if it's being called from web API or CLI

**Why?** 
- This class can be used ANYWHERE
- Web server, mobile app, desktop app, testing
- Logic is independent of communication method

---

### `protocol/user_logic.py` - User Class

```python
class User:
    def authenticate(self, password, SID, udp_sock=None):
        # Calculate M1 components
        k = fuzzy_rep(self.hid, password)
        b_i = os.urandom(16)
        N = xor_bytes(b_i, h16(k))
        alpha = h(b_i + k + self.DID + SID)
        
        # Create M1 dictionary
        M1 = {
            "type": "M1",
            "N": b64encode(N).decode(),
            "alpha": b64encode(alpha).decode(),
            # ...
        }
        
        # If socket provided, use it
        if udp_sock is not None:
            udp_sock.sendto(json.dumps(M1).encode(), UDP_GATEWAY)
```

**Notice**: 
- The class CAN send messages (optional parameter `udp_sock`)
- But it also just returns the M1 dictionary
- Can be used with OR without actual network

---

## Layer 2: Infrastructure Files (Network Communication)

### `gateway_server.py` - Network Wrapper

```python
gateway = Gateway()  # ← Uses the protocol class!

def tcp_server():
    # Sets up TCP socket, binds to port 8000
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 8000))
    
    while True:
        conn, addr = server.accept()
        payload = conn.recv(...)
        msg = json.loads(payload)
        
        if msg["type"] == "register_user":
            # Extract from network format
            ID = b64decode(msg["ID"])
            k = b64decode(msg["k"])
            
            # Call the protocol class
            DID = gateway.register_user(ID, k)  # ← Pure logic
            
            # Send back over network
            response = {"DID": b64encode(DID).decode()}
            conn.sendall(json.dumps(response).encode())
```

**What it adds**:
- ✅ TCP socket handling
- ✅ JSON encoding/decoding
- ✅ Base64 encoding (for binary data over JSON)
- ✅ Network protocol (length-prefix, etc.)
- ✅ Error handling for network issues

**Why separate?**
- Network code is MESSY (sockets, threading, timeouts)
- Logic code should be CLEAN (just math and algorithms)
- You can test logic WITHOUT network
- You can change network layer WITHOUT changing logic

---

### `sensor_node.py` - Standalone Sensor Process

```python
sensor = SensorNode("sensor-1")  # ← Uses the protocol class!

def udp_listener(sensor_obj, listen_port):
    # Network setup
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", listen_port))
    
    while True:
        # Receive from network
        data, addr = sock.recvfrom(65535)
        msg = json.loads(data)
        
        # Extract M2
        M2 = {
            "SKn": b64decode(msg["SKn"]),
            "beta": b64decode(msg["beta"]),
            "C": b64decode(msg["C"])
        }
        
        # Call protocol logic
        result = sensor_obj.receive_M2_from_gateway_and_generate_M3_for_gateway(M2)
        
        # Send M3 back over network
        m3 = {"type": "M3", "gamma": b64encode(result["gamma"]).decode()}
        sock.sendto(json.dumps(m3).encode(), GATEWAY_ADDR)
```

**What it adds**:
- ✅ UDP socket listening
- ✅ JSON parsing
- ✅ Base64 encoding
- ✅ Command-line arguments (--sn, --udp-port)
- ✅ Main loop to keep process alive

---

### `api_server.py` - Web API Wrapper

```python
gateway = Gateway()  # ← Uses the SAME protocol class!
users = {}
sensors = {}

@app.route("/sensor/register", methods=["POST"])
def register_sensor():
    data = request.get_json()
    sensor_id = data["sensorId"]
    
    # Create SensorNode object
    node = SensorNode(sensor_id)
    
    # Call protocol logic
    SID, C = gateway.register_sensor(sensor_id.encode())
    
    # Store in memory
    sensors[sensor_id] = {"node": node, "sid": SID}
    
    # Return as HTTP JSON response
    return jsonify({"sid": b64encode(SID).decode()})
```

**What it adds**:
- ✅ HTTP endpoints
- ✅ Flask web framework
- ✅ CORS for frontend
- ✅ In-memory storage
- ✅ Logging for visualization

---

## How They Link Together

### **Scenario 1: Using Frontend (api_server.py)**

```
User clicks "Register Sensor" in browser
    ↓
Frontend sends HTTP POST to /sensor/register
    ↓
api_server.py receives request
    ↓
Creates: node = SensorNode(sensor_id)          ← Protocol class
    ↓
Calls: gateway.register_sensor(SN)              ← Protocol class
    ↓
Returns HTTP JSON response to frontend
```

**Protocol classes used**: ✅  
**Network code**: HTTP (Flask)  
**Where objects live**: In memory (api_server.py's `sensors` dict)

---

### **Scenario 2: Using CLI (standalone files)**

```
Terminal 1: python gateway_server.py
    ↓
Creates: gateway = Gateway()                    ← Protocol class
Starts TCP/UDP listeners
    ↓
Terminal 2: python sensor_node.py --sn sensor-1
    ↓
Creates: sensor = SensorNode("sensor-1")        ← Protocol class
Sends TCP to gateway_server
    ↓
gateway_server receives TCP
    ↓
Calls: gateway.register_sensor(SN)              ← Protocol class
Sends TCP response back
    ↓
sensor_node receives response, starts UDP listener
```

**Protocol classes used**: ✅ (SAME ones)  
**Network code**: TCP/UDP (raw sockets)  
**Where objects live**: In separate processes

---

## Why This Is Good Design

### **1. Testability**
```python
# Can test Gateway logic WITHOUT network
gateway = Gateway()
DID = gateway.register_user(b"alice", b"key123")
assert len(DID) == 16  # No sockets needed!
```

### **2. Reusability**
```python
# Use SAME Gateway class in:
# - Web server (api_server.py)
# - CLI server (gateway_server.py)  
# - Mobile app (future)
# - Testing scripts
```

### **3. Separation of Concerns**
```
Protocol Classes:
- Focus on: Cryptography, algorithms, state management
- Don't care about: Networks, formats, infrastructure

Infrastructure Files:
- Focus on: Sockets, encoding, processes, endpoints
- Don't care about: How DID is calculated
```

### **4. Flexibility**
Want to change from UDP to WebSockets?
- ✅ Only change `gateway_server.py` and `sensor_node.py`
- ❌ Don't touch `Gateway` or `SensorNode` classes

Want to add database instead of in-memory?
- ✅ Only change `api_server.py`
- ❌ Don't touch protocol classes

---

## Real-World Analogy

Think of a **Restaurant**:

### **Protocol Classes = Recipes (Logic)**
- Recipe says: "Mix flour, eggs, sugar. Bake at 350°F"
- Doesn't care WHO cooks it
- Doesn't care what KITCHEN it's in
- Pure instructions

### **Infrastructure Files = Kitchens (Communication)**
- **Kitchen 1 (api_server.py)**: Fancy restaurant
  - Takes orders via tablet (HTTP)
  - Serves on fancy plates (JSON)
  - But uses SAME recipes

- **Kitchen 2 (gateway_server.py)**: Food truck
  - Takes orders via window (TCP/UDP)
  - Serves in boxes (raw sockets)
  - But uses SAME recipes

**The recipe (protocol class) doesn't change!**

---

## Visual Summary

```
┌─────────────────────────────────────────────────────┐
│            YOUR PROTOCOL CLASSES                     │
│  (Gateway, User, SensorNode - PURE LOGIC)           │
│  • No network code                                   │
│  • Just algorithms and state                         │
│  • Can be used anywhere                              │
└───────────────┬─────────────────────────────────────┘
                │
        ┌───────┴────────┬────────────────┬──────────┐
        │                │                │          │
        ▼                ▼                ▼          ▼
┌──────────────┐ ┌──────────────┐ ┌─────────┐ ┌─────────┐
│api_server.py │ │gateway_      │ │sensor_  │ │user_    │
│              │ │server.py     │ │node.py  │ │client.py│
├──────────────┤ ├──────────────┤ ├─────────┤ ├─────────┤
│• HTTP/Flask  │ │• TCP socket  │ │• UDP    │ │• UDP    │
│• JSON API    │ │• UDP socket  │ │  socket │ │  socket │
│• CORS        │ │• Threading   │ │• CLI    │ │• CLI    │
│• Logging     │ │• Mailbox     │ │  args   │ │  input  │
└──────────────┘ └──────────────┘ └─────────┘ └─────────┘
   Wrapper         Wrapper         Wrapper     Wrapper
   for Web         for Network     for Sensor  for User
```

---

## The Answer

**"Why not use protocol classes directly?"**

We DO use them directly! But:
- **Protocol classes** = Core logic (portable, testable)
- **Server/client files** = Network wrappers (specific to deployment)

You need BOTH because:
1. Protocol classes can't run on their own (no main loop, no sockets)
2. Server files can't work without protocol classes (no logic)

It's like having:
- **Engine** (protocol classes) - does the work
- **Car body** (server files) - lets you drive it

You need both to have a working car! 🚗

---

## For Your Presentation

**Teacher asks: "Why so many files?"**

**You answer:**
> "I separated the authentication logic from the network communication. The `protocol/` folder has pure cryptographic logic - just math and algorithms. The server files like `gateway_server.py` are network wrappers that handle TCP/UDP sockets and JSON encoding. This way, I can use the same logic in both a web application (via Flask API) and standalone command-line tools (via raw sockets). It's good software design - separation of concerns."

**Follow-up: "Show me"**

**You show:**
1. Open `protocol/gateway_logic.py` - point to `register_user()` method
2. Open `gateway_server.py` - show where it calls `gateway.register_user()`
3. Open `api_server.py` - show it ALSO calls `gateway.register_user()`
4. Say: "Same logic, different communication methods!"

This shows you understand:
- ✅ Software architecture
- ✅ Separation of concerns
- ✅ Code reusability
- ✅ Network programming

Much better than "I just have one big file!" 🎯
