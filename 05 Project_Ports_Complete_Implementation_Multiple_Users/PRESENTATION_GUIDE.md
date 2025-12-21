# Project Presentation Guide

## Quick Overview
**Project**: Secure Gateway Authentication & Key Exchange System  
**Purpose**: Implement a mutual authentication protocol between Users, Sensors, and a Gateway with session key establishment

---

## 1. CORE CLASSES & THEIR ROLES

### **System Architecture Overview**

```
┌─────────────────────────────────────────────────────────────┐
│                      YOUR PROJECT                            │
├─────────────────────────────────────────────────────────────┤
│                                                              │
│  ┌──────────────────┐         ┌──────────────────┐          │
│  │   Frontend       │  HTTP   │   api_server.py  │          │
│  │  (React/Vite)    │◄───────►│   (Flask API)    │          │
│  │  Port: 5173      │         │   Port: 5000     │          │
│  └──────────────────┘         └────────┬─────────┘          │
│         ▲                              │                     │
│         │                              ▼                     │
│         │                    ┌─────────────────┐            │
│         │                    │ gateway_server  │            │
│         │                    │ (TCP/UDP)       │            │
│         │                    │ Ports: 8000,9000│            │
│         │                    └────┬─────┬──────┘            │
│         │                         │     │                   │
│         │                    M2   │     │  M1, M3, M4       │
│         │                    ┌────▼─────▼────┐              │
│         │                    │               │              │
│    Message Logs         ┌───┤  Gateway      │              │
│    (M1-M4 Flow)         │   │  (Logic)      │              │
│                         │   │               │              │
│                         │   └───────────────┘              │
│                         │                                   │
│                    ┌────▼────────┐      ┌──────────────┐   │
│                    │ sensor_node │      │ user_client  │   │
│                    │ (CLI/UDP)   │      │ (CLI/UDP)    │   │
│                    │ Port: 9100+ │      │ Port: 9101+  │   │
│                    └─────────────┘      └──────────────┘   │
│                                                              │
│  ┌──────────────────────────────────────────────────────┐  │
│  │         Protocol Logic (Used by all above)            │  │
│  ├──────────────────────────────────────────────────────┤  │
│  │  Gateway Class  │  User Class  │  SensorNode Class   │  │
│  │  (gateway_logic)│ (user_logic) │  (sensor_logic)     │  │
│  └──────────────────────────────────────────────────────┘  │
│                                                              │
└─────────────────────────────────────────────────────────────┘
```

---

### 1.1 **Gateway Class** (`protocol/gateway_logic.py`)

**Purpose**: Central authentication authority that manages users and sensors

**Key Data Structures**:
```python
user_registration_list = {
    ID: {
        "k": key from user password,
        "b_i": random mask for DID,
        "DID": Device ID (masked user ID)
    }
}

sensor_registration_list = {
    SN: {
        "SID": Session ID (masked sensor name),
        "b_n": random mask for SID,
        "C": challenge value,
        "R": PUF response from sensor
    }
}
```

**Key Methods**:
- `register_user(ID, k)` → Returns DID
- `register_sensor(SN)` → Returns (SID, C)
- `receive_R_from_sensor(SN, R)` → Stores PUF response
- `receive_M1_from_user_and_generate_M_2_for_sensor_and_receive_M3_from_sensor_and_generate_M4_for_user()` → Main authentication flow

---

### 1.2 **User Class** (`protocol/user_logic.py`)

**Purpose**: Represents a user who wants to authenticate with a sensor

**Key Attributes**:
```python
user_id       # User identifier
hid           # Helper data for fuzzy extractor
CPW           # Hashed password credential
DID           # Device ID (from gateway)
r             # Random salt for password
SK            # Session key (after auth)
nodes         # List of bound sensor SIDs
```

**Key Methods**:
- `register(password, gateway)` → Register with gateway
  - Uses **Fuzzy Extractor**: `fuzzy_gen(password)` generates `k` and `hid`
  - Stores `CPW = h(k + user_id + r)` for password verification
  
- `authenticate(password, SID, udp_sock)` → Start authentication
  - Recovers `k` using `fuzzy_rep(hid, password)`
  - Brute-forces `r` (1 byte) to verify password
  - Sends **M1** to gateway
  
- `receive_M4(obj, password)` → Complete authentication
  - Verifies lambda (λ) parameter
  - Extracts new SID, SK, DID

---

### 1.3 **SensorNode Class** (`protocol/sensor_logic.py`)

**Purpose**: Represents a sensor device with Physical Unclonable Function (PUF)

**Key Attributes**:
```python
SN    # Sensor Name (unique identifier)
SID   # Session ID (changes after each auth)
SK    # Session key (shared with user after auth)
```

**Key Methods**:
- `PUF(C)` → Physical Unclonable Function
  - Returns `h(C + SN)` - unique response to challenge C
  - Simulates hardware security feature
  
- `receive_M2_from_gateway_and_generate_M3_for_gateway(M2)` → Process M2, return M3
  - Receives encrypted session key
  - Verifies beta (β) parameter
  - Updates SID and SK
  - Returns gamma (γ) for verification

---

### 1.4 **Helper Functions** (`protocol/common.py`)

```python
h(x)              # SHA-256 hash
h16(x)            # First 16 bytes of SHA-256 hash
xor_bytes(a, b)   # XOR two byte strings
```

---

## 2. AUTHENTICATION PROTOCOL FLOW (M1-M4)

### **Overview**: 
User wants to authenticate with a Sensor through the Gateway

### **Message M1: User → Gateway** (UDP)
```
User generates:
- b_i = random 16 bytes
- N = b_i ⊕ h₁₆(k)              [masked random value]
- α = h(b_i + k + DID + SID)    [authentication proof]

Sends: {N, α, DID, SID}
```

**Why?**
- User proves knowledge of `k` (derived from password)
- User doesn't send password or `k` directly
- Gateway can verify using stored `k`

---

### **Message M2: Gateway → Sensor** (TCP/UDP)
```
Gateway verifies α, then generates:
- SK = random 16 bytes          [new session key]
- SID_new = random ⊕ SN         [new session ID]
- SKn = (SK ⊕ mask) || (SID_new ⊕ mask)  [encrypted payload]
  where mask = h₁₆(R), R is sensor's PUF response
- β = h(SK + R + SID_old + SID_new)      [verification]

Sends: {SKn, β, C}
```

**Why?**
- Gateway generates session key SK
- Only the sensor can decrypt SKn (needs PUF response R)
- β ensures integrity and freshness

---

### **Message M3: Sensor → Gateway** (TCP/UDP)
```
Sensor:
1. Computes N = PUF(C)
2. Extracts SK and SID_new from SKn using mask = h₁₆(N)
3. Verifies β
4. Updates SID ← SID_new, SK ← SK
5. Generates γ = h(SID_new + SK)

Sends: {γ}
```

**Why?**
- Sensor proves it successfully decrypted and accepted the session key
- γ provides confirmation to gateway

---

### **Message M4: Gateway → User** (UDP)
```
Gateway verifies γ, then generates:
- DID_new = ID ⊕ b_i            [new device ID]
- mask = (h(k) * 2)[:48]        [48-byte mask]
- SKi = (SID_new || SK || DID_new) ⊕ mask
- λ = h(SK + DID_old + k + DID_new + SID_new)

Sends: {SKi, λ}
```

**Why?**
- User receives encrypted session key and new credentials
- λ proves gateway successfully authenticated sensor
- Only user can decrypt (needs `k` from password)

---

### **Final Step: User processes M4**
```
User:
1. Computes mask = (h(k) * 2)[:48]
2. Decrypts: SID_new || SK || DID_new = SKi ⊕ mask
3. Verifies λ
4. Updates: SID ← SID_new, DID ← DID_new, SK ← SK
```

**Result**: User and Sensor now share session key `SK` and updated identifiers

---

## 3. SECURITY FEATURES

### 3.1 **Fuzzy Extractor**
- Converts password into consistent key `k`
- `fuzzy_gen(password)` → returns `(k, hid)`
  - `k = h(password + hid)` where `hid` is random helper data
- `fuzzy_rep(hid, password)` → recovers same `k`
- **Why?** Allows password verification without storing the password

### 3.2 **Physical Unclonable Function (PUF)**
- Hardware-based security primitive
- `PUF(C) = h(C + SN)` (simulated in software)
- Different challenge → different response
- **Why?** Only the physical sensor can generate correct response `R`

### 3.3 **Dynamic Identifiers**
- SID and DID change after each authentication
- **Prevents tracking**: Even if attacker observes traffic, can't link sessions
- **Forward security**: Old SIDs/DIDs can't be used to attack future sessions

### 3.4 **Mutual Authentication**
- User authenticates to Gateway (via α)
- Sensor authenticates to Gateway (via β, γ)
- Gateway authenticates to User (via λ)
- **Result**: All parties verified before sharing session key

### 3.5 **No Password Storage**
- Gateway stores `k`, not password
- User stores `CPW = h(k + user_id + r)`
- Password only used to derive `k` during login

---

## 4. SYSTEM ARCHITECTURE

### 4.1 **Two Ways to Run the System**

#### **Option A: Integrated Mode (via Frontend)**
- Everything runs through `api_server.py`
- Frontend provides UI for testing
- Gateway runs in background threads
- Best for demonstration

#### **Option B: Standalone Mode (CLI)**
- Run `gateway_server.py` separately
- Run `sensor_node.py` for each sensor
- Run `user_client.py` for each user
- Best for understanding individual components

---

### 4.2 **Backend Components**

#### **API Server** (`api_server.py`)
**Purpose**: Web interface for the protocol - wraps everything in REST API

**Key Features**:
- Flask REST API on port 5000
- Starts gateway TCP/UDP listeners in background threads
- Manages in-memory user/sensor storage
- Provides message logging for visualization

**Endpoints**:
```
POST /sensor/register     - Register new sensor
POST /user/register       - Register new user  
POST /bind                - Bind user to sensor
POST /authenticate        - Run M1-M4 protocol
GET  /logs                - Get message logs
POST /logs/clear          - Clear message logs
GET  /users               - List all users
GET  /sensors             - List all sensors
GET  /sensor/status       - Get sensor status
```

**How it works**:
1. Frontend sends HTTP POST to `/authenticate`
2. API creates User and SensorProxy objects
3. Calls the full M1-M4 flow internally
4. Logs each message for frontend visualization
5. Returns success/failure to frontend

---

#### **Gateway Server** (`gateway_server.py`)
**Purpose**: Standalone gateway that listens for real TCP/UDP connections

**Key Components**:

1. **TCP Server (Port 8000)** - Secure Channel
   - Handles `register_user` messages
   - Handles `register_sensor` messages
   - Handles `sensor_R` (PUF response) messages
   - Uses length-prefixed JSON protocol

2. **UDP Server (Port 9000)** - Insecure Channel
   - Receives M1 from users
   - Receives M3 from sensors
   - Sends M4 to users

3. **SensorProxy Class**
   - Acts as intermediary between Gateway and physical Sensor
   - Sends M2 to sensor via UDP
   - Waits for M3 response (with 15s timeout)
   - Uses threading.Event for synchronization

4. **Mailbox System**
   - Stores M3 messages from sensors
   - Uses locks for thread-safety
   - Events allow blocking wait for M3

**Important Variables**:
```python
gateway = Gateway()                    # The Gateway logic instance
sensor_netinfo = {}                    # SN_bytes -> (IP, UDP_port)
mailbox = {}                           # SN_base64 -> M3 message
mailbox_events = {}                    # SN_base64 -> threading.Event
```

**TCP Protocol Format**:
```
[4 bytes: length][JSON payload]
```

---

#### **Sensor Node** (`sensor_node.py`)
**Purpose**: Standalone sensor that can run independently

**How to Run**:
```powershell
python backend/sensor_node.py --sn sensor-1 --udp-port 9100
```

**What it does**:

1. **Registration (TCP)**:
   ```python
   register_sensor_over_tcp(sensor_obj, listen_port)
   ```
   - Connects to gateway TCP port 8000
   - Sends sensor name (SN) and UDP port
   - Receives SID and C
   - Computes R = PUF(C)
   - Sends R back to gateway

2. **Authentication (UDP)**:
   ```python
   udp_listener(sensor_obj, listen_port)
   ```
   - Listens on specified UDP port (e.g., 9100)
   - Receives M2 from gateway
   - Processes M2: extracts SK and SID_new, verifies β
   - Updates internal state (SID, SK)
   - Sends M3 back to gateway

**Key Functions**:
- `pack_tcp_and_send(msg)` - Send/receive over TCP with length prefix
- `udp_send(addr, obj)` - Send JSON over UDP
- `udp_listener(sensor_obj, listen_port)` - Main loop waiting for M2

---

#### **User Client** (`user_client.py`)
**Purpose**: Standalone user client that can authenticate

**How to Run**:
```powershell
python backend/user_client.py
# Then enter: username, password, sensor ID
```

**What it does**:

1. **Registration (TCP)**:
   ```python
   GatewayStub().register_user(ID, k)
   ```
   - User enters username and password
   - Computes k using fuzzy_gen(password)
   - Sends to gateway over TCP
   - Receives DID

2. **Get Sensor SID**:
   - Queries API server for current sensor SID
   - Or allows manual paste of SID

3. **Authentication (UDP)**:
   ```python
   user.authenticate(password, SID, udp_sock)
   ```
   - Sends M1 to gateway UDP port 9000
   - Listens on UDP port 9101 for M4
   - When M4 arrives, processes it
   - Extracts SK, SID_new, DID_new

**Key Features**:
- Uses single UDP socket for send/receive (bound to port 9101)
- Background thread listens for M4
- Main thread sends M1 and keeps alive

---

#### **Network Layer**

**`insecure_channel.py`**:
- TCP and UDP communication functions
- `tcp_send(host, port, data)` - Send over TCP
- `udp_send(host, port, data)` - Send over UDP
- No encryption (simulates insecure channel for authentication)

**`secure_channel.py`**:
- Used for registration phase
- Encrypts communication between entities and gateway
- Simulates secure channel (in practice, would be TLS)

---

### 4.3 **How Components Communicate**

#### **In Integrated Mode (api_server.py)**:
```
Frontend (Browser)
    ↓ HTTP POST
API Server (Flask) ← Creates objects in memory
    ↓
Gateway.receive_M1_...() ← Calls directly
    ↓
SensorProxy ← UDP to real sensor OR in-memory sensor
    ↓
Returns M4 ← All in one request
    ↓
Frontend displays M1-M4 logs
```

#### **In Standalone Mode**:
```
User Client (user_client.py:9101)
    ↓ M1 (UDP)
Gateway Server (gateway_server.py:9000)
    ↓ M2 (UDP)
Sensor Node (sensor_node.py:9100)
    ↓ M3 (UDP)
Gateway Server
    ↓ M4 (UDP)
User Client ← Receives and processes
```

**Port Summary**:
- **8000 (TCP)**: Secure registration channel
- **9000 (UDP)**: Gateway authentication listener
- **9100+ (UDP)**: Sensor listeners (one port per sensor)
- **9101+ (UDP)**: User listeners (one port per user)
- **5000 (HTTP)**: API server for frontend

---

### 4.4 **Frontend** (React + Vite)
- User interface for testing the protocol  
- Real-time message flow visualization
- Shows M1-M4 messages as they happen
- Polls `/logs` endpoint every 500ms during authentication
- Displays registered users and sensors
- Interactive binding and authentication

---

## 5. COMPLETE WORKFLOW EXAMPLES

### 5.1 **Using Frontend (Integrated Mode)**

### **Step 1: Sensor Registration**
```
1. User inputs sensor ID: "sensor-1"
2. Frontend POSTs to /sensor/register
3. API server calls gateway.register_sensor(b"sensor-1")
4. Gateway generates:
   - SID = random ⊕ "sensor-1"
   - C = random challenge
5. Gateway stores in sensor_registration_list
6. Sensor object created in memory with SID and C
7. Sensor computes R = PUF(C) = h(C + "sensor-1")
8. Gateway stores R
9. Frontend displays SID in sensor list
```

### **Step 2: User Registration**
```
1. User inputs username="alice", password="secret123"
2. Frontend POSTs to /user/register
3. API creates User object
4. User.register() calls:
   - k, hid = fuzzy_gen("secret123")
   - k = h("secret123" + random_hid)
5. User calls gateway.register_user(b"alice", k)
6. Gateway generates:
   - DID = random ⊕ "alice"
7. User receives DID
8. User computes CPW = h(k + "alice" + r)
9. Frontend displays user in user list
```

### **Step 3: Binding**
```
1. User selects username="alice", sensorId="sensor-1"
2. Frontend POSTs to /bind
3. API looks up user's DID and sensor's SID
4. Adds SID to user.nodes list
5. Frontend shows SID in user's "Bound SIDs" field
6. User can now authenticate with this sensor
```

### **Step 4: Authentication**
```
1. User selects username="alice", password="secret123", sensorId="sensor-1"
2. Frontend POSTs to /authenticate
3. API clears old logs, starts polling logs every 500ms
4. User sends M1 → API → Gateway (logged)
5. Gateway processes M1, sends M2 → Sensor (logged)
6. Sensor processes M2, sends M3 → Gateway (logged)
7. Gateway processes M3, sends M4 → User (logged)
8. User processes M4 (logged)
9. Frontend displays all 4 messages in timeline with details
10. User and Sensor now share session key SK
11. Polling stops after 800ms
```

---

### 5.2 **Using Standalone Components (CLI Mode)**

**Terminal 1: Start Gateway**
```powershell
python backend/gateway_server.py
```
Output:
```
[TCP] Gateway secure server listening on 127.0.0.1:8000
[UDP] Gateway auth listener on 127.0.0.1:9000
```

**Terminal 2: Start Sensor**
```powershell
python backend/sensor_node.py --sn sensor-1 --udp-port 9100
```
Output:
```
[SENSOR] Registered. SID (base64): abc123...
[SENSOR] Listening for M2 on UDP 127.0.0.1:9100
```

**Terminal 3: Start User**
```powershell
python backend/user_client.py
```
Interactive prompts:
```
Enter username: alice
Enter password: secret123
Enter sensor ID to bind: sensor-1
[USER] Retrieved SID for sensor 'sensor-1'.
[USER] Registered locally. DID (hex): def456...
[USER] Listening for M4 on UDP 127.0.0.1:9101
[USER] Starting authentication with sensor...
```

**What Happens**:
1. User client sends M1 to gateway UDP:9000
2. Gateway logs: "Received M1 from user..."
3. Gateway sends M2 to sensor UDP:9100
4. Sensor logs: "Received M2, processing..."
5. Sensor sends M3 to gateway UDP:9000
6. Gateway logs: "Received M3 from sensor..."
7. Gateway sends M4 to user UDP:9101
8. User logs: "Received M4, authentication complete!"

---

### 5.3 **Hybrid Mode**
You can also mix both modes:
- Run `gateway_server.py` and `sensor_node.py` standalone
- Run `api_server.py` with frontend
- Frontend will communicate with standalone gateway
- Useful for debugging and testing real network communication

---

## 6. KEY POINTS FOR PRESENTATION

### **Architecture Explanation**

**"Why do you have two ways to run the system?"**
- **Standalone mode** (`gateway_server.py`, `sensor_node.py`, `user_client.py`):
  - Demonstrates real distributed system
  - Each component runs as separate process
  - Communication over real TCP/UDP sockets
  - Shows how protocol works over network
  - Good for understanding individual components
  
- **Integrated mode** (`api_server.py` + frontend):
  - Easier to demonstrate
  - Visual interface for testing
  - All components in one process
  - Message logging and visualization
  - Better for presentation/demo

**"How do they relate?"**
- Both use the **same protocol logic** (`protocol/` folder)
- Same `Gateway`, `User`, `SensorNode` classes
- Standalone mode = real network communication
- Integrated mode = in-memory objects + HTTP API wrapper
- You can even run them together (hybrid mode)

### **What makes this secure?**
1. ✅ **No passwords transmitted** - Only derived key `k` is used
2. ✅ **PUF prevents sensor cloning** - Can't fake R without physical device
3. ✅ **Dynamic identifiers** - SID/DID change each session
4. ✅ **Mutual authentication** - All parties verify each other
5. ✅ **Session key freshness** - New SK generated each time
6. ✅ **Protection against replay** - Old messages can't be reused (fresh nonces)

### **What are the main challenges?**
1. 🔐 **Key Management** - Secure storage of k, DID, SID
2. 🔐 **PUF Reliability** - In real hardware, PUF can have noise
3. 🔐 **Network Security** - UDP is unencrypted (should add TLS in production)

### **What would you improve?**
1. Use TLS for network communication
2. Implement proper PUF with error correction
3. Add certificate-based authentication for gateway
4. Implement key revocation mechanism
5. Add database persistence (currently in-memory)

---

## 7. DEMO TIPS

### **Choose Your Demo Style:**

**Option 1: Frontend Demo (Recommended for presentations)**
1. Start: `python backend/api_server.py`
2. Start: `cd frontend; npm run dev`
3. Open browser to `http://localhost:5173`
4. Walk through: Register sensor → Register user → Bind → Authenticate
5. **Show the message flow** - M1-M4 appear in real-time
6. Click "Show details" to expand message contents
7. Point out α, β, γ, λ in the details

**Option 2: CLI Demo (Good for deep technical discussion)**
1. Terminal 1: `python backend/gateway_server.py`
2. Terminal 2: `python backend/sensor_node.py --sn sensor-1 --udp-port 9100`
3. Terminal 3: `python backend/user_client.py`
4. Watch logs in all three terminals
5. Shows real distributed communication

**Option 3: Hybrid (Best of both worlds)**
1. Run standalone gateway and sensor
2. Use frontend for user authentication
3. Shows frontend can work with real components

### **Show the flow live:**
1. Open frontend in browser
2. Register a sensor → Show SID in logs
3. Register a user → Show DID in logs
4. Bind them → Show binding
5. Authenticate → Show M1-M4 messages appearing in real-time
6. Point out the details in each message (α, β, γ, λ)

### **Explain the code:**
- Open `gateway_logic.py` → Show authentication method
- Point out where α, β, γ, λ are computed
- Show how XOR is used for encryption/masking
- Explain why we use hash functions (one-way, collision-resistant)

### **Answer potential questions:**
- "Why not just use TLS?" → We're implementing our own protocol to understand the fundamentals
- "Is this production-ready?" → No, it's educational; real systems would use established protocols
- "What if attacker intercepts M1?" → They can't get `k` or password from N and α (hash security)
- "Can sensor impersonate user?" → No, sensor doesn't know user's `k` or DID

---

## 8. COMMON PITFALLS TO AVOID

❌ **Don't say** "It's just hashing"  
✅ **Do say** "We use SHA-256 for integrity and to derive keys from secrets"

❌ **Don't say** "PUF is fake here"  
✅ **Do say** "We simulate PUF, but in hardware it would use physical characteristics"

❌ **Don't say** "I just followed a tutorial"  
✅ **Do say** "I implemented a mutual authentication protocol with dynamic identifiers and session key exchange"

---

## 9. TECHNICAL TERMS TO KNOW

- **Mutual Authentication** - Both parties verify each other's identity
- **Session Key** - Temporary encryption key valid for one session
- **Nonce** - Number used once (e.g., random values b_i, b_n)
- **Hash Function** - One-way function (can't reverse h(x) to get x)
- **XOR Masking** - Symmetric encryption using XOR (a ⊕ b ⊕ b = a)
- **PUF** - Physical Unclonable Function (hardware fingerprint)
- **Fuzzy Extractor** - Converts biometric/password to stable key
- **Forward Secrecy** - Compromise of one session doesn't affect others

---

## 10. QUICK CHEAT SHEET

### **File Purpose Quick Reference**

| File | Purpose | When to Use |
|------|---------|-------------|
| `protocol/common.py` | Hash & XOR utilities | Always (imported by all) |
| `protocol/gateway_logic.py` | Gateway class (core logic) | Always (the brain) |
| `protocol/sensor_logic.py` | SensorNode class | Always (sensor behavior) |
| `protocol/user_logic.py` | User class | Always (user behavior) |
| `gateway_server.py` | Standalone gateway TCP/UDP server | CLI mode |
| `sensor_node.py` | Standalone sensor process | CLI mode |
| `user_client.py` | Standalone user client | CLI mode |
| `api_server.py` | Flask API wrapper | Frontend mode |
| `frontend/src/App.jsx` | React UI | Visual demo |

### **Message Flow**

| Message | Sender | Receiver | Contains | Verifies |
|---------|--------|----------|----------|----------|
| M1 | User | Gateway | N, α, DID, SID | α proves user knows k |
| M2 | Gateway | Sensor | SKn, β, C | β proves gateway authenticity |
| M3 | Sensor | Gateway | γ | γ proves sensor accepted SK |
| M4 | Gateway | User | SKi, λ | λ proves sensor authenticated |

### **Port Allocation**

| Port | Protocol | Purpose | Component |
|------|----------|---------|-----------|
| 5000 | HTTP | API endpoints | api_server.py |
| 8000 | TCP | Secure registration | gateway_server.py |
| 9000 | UDP | Authentication (M1, M3, M4) | gateway_server.py |
| 9100+ | UDP | Sensor listeners (M2) | sensor_node.py |
| 9101+ | UDP | User listeners (M4) | user_client.py |
| 5173 | HTTP | Frontend dev server | Vite (frontend) |

**After M4:**
- User has: SK, SID_new, DID_new
- Sensor has: SK, SID_new
- They can now communicate securely using SK

---

Good luck with your presentation! 🎓
