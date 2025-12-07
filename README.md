# Authentication Protocol with MITM Attack Demonstrations

This project demonstrates security vulnerabilities in an authentication protocol without forward secrecy, including MITM attack demonstrations.

---

## Setup

### 1. Create and Activate Virtual Environment (Optional but Recommended)

**Windows (PowerShell):**
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

**Linux/Mac:**
```bash
python -m venv .venv
source .venv/bin/activate
```

### 2. Install Dependencies

```bash
cd backend
pip install -r requirements.txt
```

---

## Usage

### Option 1: Normal Protocol Operation (No Attacks)

Run the protocol normally to see how it works without any attacks:

**Terminal 1 - Gateway Server:**
```bash
python gateway_server.py
```

**Terminal 2 - Sensor Node:**
```bash
python sensor_node.py
# Or with custom name: python sensor_node.py --sn "my-sensor-name"
# Default sensor name: "sensor-1"
```

**Terminal 3 - User Client:**
```bash
python user_client.py
```

**What happens:**
- Gateway, sensor, and user perform registration
- User authenticates with gateway and sensor
- Session key is established
- Normal protocol flow completes successfully

---

### Option 2: Web Interface (API Server)

Run the Flask API server with web interface:

```bash
python api_server.py
```

This starts:
- Flask API on http://127.0.0.1:5000
- Gateway TCP (8000) and UDP (9000) listeners in background threads

**API Endpoints:**
- POST `/sensor/register` - Register a sensor
- POST `/user/register` - Register a user
- POST `/bind` - Bind user to sensor
- POST `/authenticate` - Authenticate user with sensor
- GET `/logs` - View M1–M4 message flow
- POST `/logs/clear` - Clear logs

---

## MITM Attack Demonstrations

### Attack Demo 1: Active MITM Attacks (Which Succeed vs Fail)

Shows various attack attempts and how the protocol responds:

```bash
python active_mitm_attack.py
```

**What it demonstrates:**
- ✅ **M1 parameter modification** → BLOCKED (integrity protection works)
- ✅ **Alpha forgery** → BLOCKED (authentication works)
- ✅ **M4 session key replacement** → BLOCKED (verification works)
- ❌ **Passive interception** → SUCCEEDS (no forward secrecy)

**Expected output:**
```
📊 Results: 3/3 active attacks BLOCKED
✅ Protocol HAS protection against message manipulation
❌ Protocol LACKS protection against passive eavesdropping
```

**Key Finding:** The protocol can detect active message manipulation but cannot prevent passive eavesdropping.

---

### Attack Demo 2: Forward Secrecy Attack (Complete Break)

Demonstrates how compromising secret `k` breaks ALL past sessions:

```bash
python mitm_forward_secrecy_attack.py
```

**Attack Scenario:**
1. Attacker records 3 encrypted sessions (can't decrypt yet)
2. Time passes (weeks/months)
3. Attacker compromises user's secret `k` (password breach)
4. Attacker decrypts **ALL 3 past sessions** using `k`

**Expected output:**
```
🔓 Decrypted Session Keys:
   Session #1 (2025-12-04 10:01:00): 5b7498898b4c6c6db7f9a82cf9bee395
   Session #2 (2025-12-04 10:02:00): 4ac5554193d75f380338b0746d3d318a
   Session #3 (2025-12-04 10:03:00): 877962566b0c1bd171b0860a6a791cda

📊 Summary:
   • Sessions recorded: 3
   • Sessions decrypted: 3
   • Success rate: 100%
```

**Key Finding:** One password breach = ALL past communications exposed (no forward secrecy).

---

## What These Demonstrations Prove

### ✅ Protocol Strengths
- **Message integrity protection** (alpha/lambda verification)
- **Authentication** (prevents forgery)
- **Detects active message manipulation** (modified messages rejected)

### ❌ Protocol Weaknesses
- **No forward secrecy** - past sessions compromised if `k` is leaked
- **No protection against passive eavesdropping** - attacker can record traffic
- **Static secrets only** - no ephemeral keys used

### Why Forward Secrecy Matters

**Without forward secrecy (this protocol):**
- Attacker records encrypted traffic over time
- Waits for password breach (days/months/years later)
- Decrypts ALL previously recorded sessions
- One breach = complete communication history exposed

**With forward secrecy (ECDHE):**
- Each session uses unique ephemeral keys
- Ephemeral private keys deleted after session
- Even if password compromised later, past sessions remain secure
- Compromise only affects future sessions, not past ones

---

## Quick Reference

**Run all demonstrations:**
```bash
# Normal operation (3 terminals)
python gateway_server.py
python sensor_node.py
python user_client.py

# Attack demonstrations (single terminal each)
python active_mitm_attack.py
python mitm_forward_secrecy_attack.py
```

**Key Takeaway:** This protocol has integrity protection but lacks forward secrecy, making it vulnerable to long-term traffic analysis and retrospective decryption attacks after secret compromise.

---

## Project Structure

```
backend/
├── gateway_server.py           # Gateway server (TCP/UDP)
├── sensor_node.py              # Sensor node
├── user_client.py              # User client
├── api_server.py               # Flask API server
├── active_mitm_attack.py       # Active MITM attack demo
├── mitm_forward_secrecy_attack.py  # Forward secrecy attack demo
├── protocol/                   # Protocol implementation
│   ├── common.py              # Cryptographic utilities
│   ├── gateway_logic.py       # Gateway authentication logic
│   ├── sensor_logic.py        # Sensor authentication logic
│   └── user_logic.py          # User authentication logic
├── network/                    # Network communication
│   ├── insecure_channel.py    # UDP communication
│   └── secure_channel.py      # Secure channel helpers
└── requirements.txt           # Python dependencies
```
