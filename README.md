# MITM-Resistant Authentication Protocol with Forward Secrecy

A secure authentication protocol implementing **Authenticated ECDHE** (Elliptic Curve Diffie-Hellman Ephemeral) to provide both **forward secrecy** and **MITM resistance**.

## 🔐 Security Features

- **Forward Secrecy**: Session keys derived from ephemeral ECDH, protecting past sessions even if long-term keys are compromised
- **MITM Resistance**: Ephemeral keys cryptographically bound to authentication using shared secret k
- **Authenticated ECDHE**: Prevents attackers from replacing ephemeral keys during key exchange
- **Fuzzy Extractor**: Password-based authentication with error tolerance using BCH codes

## 📋 Prerequisites

- Python 3.8+
- Windows PowerShell

## 🚀 Quick Start

### 1. Setup Virtual Environment

```powershell
# Create and activate virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# Install dependencies
pip install -r requirements.txt
```

### 2. Normal Authentication Flow

Run the complete protocol with user registration and authentication:

```powershell
# Terminal 1: Start Gateway
python gateway_server.py

# Terminal 2: Start Sensor Node
python sensor_node.py

# Terminal 3: Register and Authenticate User
python user_client.py
```

**What happens:**
- Sensor registers with gateway (TCP)
- User registers with password (TCP)
- User authenticates using M1-M4 message flow (UDP)
- Session key established with forward secrecy

### 3. API Server (Optional)

For HTTP endpoints + frontend integration:

```powershell
python api_server.py
```

Starts:
- Flask API on http://127.0.0.1:5000
- Gateway TCP (8000) and UDP (9000) listeners

**Endpoints:**
- POST `/sensor/register` - Register sensor
- POST `/user/register` - Register user
- POST `/bind` - Bind user to sensor
- POST `/authenticate` - Authenticate user
- GET `/logs` - View M1-M4 message flow
- POST `/logs/clear` - Clear logs

## 🧪 Security Tests

### Test 1: Forward Secrecy Properties

Verify ephemeral keys, authentication binding, and key deletion:

```powershell
python test_forward_secrecy.py
```

**Tests:**
- ✓ Ephemeral keys generated for each session
- ✓ Alpha includes user's ephemeral key (authenticated)
- ✓ Lambda includes both ephemeral keys (authenticated)
- ✓ Session key derived from ECDH shared secret
- ✓ Ephemeral private keys deleted after use

### Test 2: MITM Attack Demonstration

Show that MITM attacks are detected and blocked:

```powershell
python test_mitm_attack.py
```

**Demonstrates:**
1. **MITM Attack Fails** 🔴
   - Attacker intercepts M1 and replaces user's ephemeral key
   - Gateway detects modification via alpha mismatch
   - Authentication rejected: "possible MITM attack detected"

2. **Normal Authentication Works** ✅
   - Without interference, protocol completes successfully
   - Session key established securely

**Why MITM Fails:**
- User computes: `alpha = h(... + user_ephemeral_key)`
- MITM replaces key in M1
- Gateway computes: `alpha' = h(... + mitm_ephemeral_key)`
- `alpha ≠ alpha'` → Authentication fails

## 📁 Project Structure

```
backend/
├── protocol/              # Core authentication protocol
│   ├── common.py         # Cryptographic primitives (ECDHE, hash, fuzzy extractor)
│   ├── user_logic.py     # User-side authentication logic
│   ├── gateway_logic.py  # Gateway-side verification logic
│   └── sensor_logic.py   # Sensor registration logic
├── network/              # Network communication
│   ├── secure_channel.py # Encrypted TCP/UDP channels
│   └── insecure_channel.py # Plaintext channels
├── user_client.py        # User client application
├── sensor_node.py        # Sensor node application
├── gateway_server.py     # Gateway server (standalone)
├── api_server.py         # Flask API + Gateway
├── test_forward_secrecy.py   # Forward secrecy tests
├── test_mitm_attack.py       # MITM attack demonstration
└── requirements.txt      # Python dependencies
```

## 🔑 Key Protocol Details

### Authentication Flow (M1-M4)

```
User                    Gateway                 Sensor
  |                        |                        |
  |--M1(DID,SID,alpha)---->|                        |
  |   [with ephemeral_pub] |                        |
  |                        |----M2(DID,SID,beta)--->|
  |                        |<---M3(gamma)-----------|
  |<--M4(lambda,DID,SID)---|                        |
  |   [with eph_pub_gw]    |                        |
```

### Authenticated ECDHE Implementation

1. **User generates ephemeral key**: `(eph_priv_user, eph_pub_user)`
2. **Alpha binds ephemeral key**: `alpha = h(b_i + k + DID + SID + eph_pub_user)`
3. **Gateway verifies**: Checks if `alpha' = alpha` using received `eph_pub_user`
4. **Gateway generates ephemeral key**: `(eph_priv_gw, eph_pub_gw)`
5. **Lambda binds both keys**: `lambda = h(SK_base + DID + k + DID_new + SID_new + eph_pub_user + eph_pub_gw)`
6. **Session key**: `SK = h(SK_base || ECDH(eph_priv_user, eph_pub_gw))[:16]`
7. **Cleanup**: Delete `eph_priv_user` and `eph_priv_gw`

## 🛡️ Security Guarantees

| Property | Status | Mechanism |
|----------|--------|-----------|
| Forward Secrecy | ✅ | Ephemeral ECDH keys deleted after session |
| MITM Resistance | ✅ | Ephemeral keys authenticated via alpha/lambda |
| Passive Eavesdropping Protection | ✅ | ECDH prevents deriving SK from eavesdropped messages |
| Key Compromise Resilience | ✅ | Past sessions safe even if long-term k compromised |
| Replay Attack Prevention | ✅ | Fresh ephemeral keys per session |

## 📝 Dependencies

See `requirements.txt`:
- `cryptography==41.0.7` - ECDHE, HKDF, SHA-256
- `bchlib` - BCH codes for fuzzy extractor
- `flask` - HTTP API (optional)
- `flask-cors` - CORS support (optional)

## 🎯 Demo for Friends

Run this single command to see the full security demonstration:

```powershell
python test_mitm_attack.py
```

Shows both:
1. MITM attack being detected and blocked
2. Normal authentication working correctly

For more detailed security analysis:

```powershell
python test_forward_secrecy.py
```
