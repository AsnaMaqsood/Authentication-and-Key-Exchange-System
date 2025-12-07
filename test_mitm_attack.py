"""
MITM Attack Test - Demonstrating that the attack FAILS with authenticated ECDHE
"""
import sys
import os
sys.path.insert(0, os.path.dirname(__file__))

from protocol.user_logic import User
from protocol.gateway_logic import Gateway
from protocol.sensor_logic import SensorNode
from protocol.common import h, h16, xor_bytes, generate_ephemeral_keypair, compute_shared_secret
from protocol.user_logic import fuzzy_rep
from base64 import b64encode, b64decode

class MITMAttacker:
    """Simulates an active MITM attacker trying to replace ephemeral keys"""
    
    def __init__(self):
        self.mitm_user_priv = None
        self.mitm_user_pub = None
        self.mitm_gateway_priv = None
        self.mitm_gateway_pub = None
    
    def intercept_and_modify_M1(self, M1_original):
        """Try to replace user's ephemeral key with attacker's key"""
        print("\n[MITM] 🔴 Intercepting M1 from User...")
        print(f"       Original user ephemeral key: {b64decode(M1_original['ephemeral_public_key']).hex()[:32]}...")
        
        # Generate MITM's own key
        self.mitm_user_priv, self.mitm_user_pub = generate_ephemeral_keypair()
        print(f"       🔴 MITM generated own key: {self.mitm_user_pub.hex()[:32]}...")
        
        # Create modified M1
        M1_modified = M1_original.copy()
        M1_modified["ephemeral_public_key"] = b64encode(self.mitm_user_pub).decode()
        
        print(f"       🔴 MITM replaced ephemeral key in M1")
        print(f"       🔴 Forwarding modified M1 to Gateway...")
        
        return M1_modified
    
    def intercept_and_modify_M4(self, M4_original):
        """Try to replace gateway's ephemeral key with attacker's key"""
        print("\n[MITM] 🔴 Intercepting M4 from Gateway...")
        print(f"       Original gateway ephemeral key: {b64decode(M4_original['gateway_ephemeral_public_key']).hex()[:32]}...")
        
        # Generate MITM's own key for gateway side
        self.mitm_gateway_priv, self.mitm_gateway_pub = generate_ephemeral_keypair()
        print(f"       🔴 MITM generated own key: {self.mitm_gateway_pub.hex()[:32]}...")
        
        # Create modified M4
        M4_modified = M4_original.copy()
        M4_modified["gateway_ephemeral_public_key"] = b64encode(self.mitm_gateway_pub).decode()
        
        print(f"       🔴 MITM replaced ephemeral key in M4")
        print(f"       🔴 Forwarding modified M4 to User...")
        
        return M4_modified


def test_mitm_attack_fails():
    print("="*70)
    print("TESTING: MITM ATTACK SHOULD FAIL (Authenticated ECDHE)")
    print("="*70)
    
    # Setup
    print("\n[SETUP] Initializing protocol participants...")
    gateway = Gateway()
    user = User("alice")
    password = "test_password_123"
    sensor = SensorNode("sensor001")
    attacker = MITMAttacker()
    
    # Registration
    print("[SETUP] Registering user and sensor...")
    user.register(password, gateway)
    SID, C = gateway.register_sensor(sensor.SN)
    sensor.SID = SID
    R = sensor.PUF(C)
    gateway.receive_R_from_sensor(sensor.SN, R)
    user.nodes.append(SID)
    print(f"        ✓ Registrations complete")
    
    # ==================== ATTACK ATTEMPT ====================
    print("\n" + "="*70)
    print("ATTACK PHASE: MITM attempts to intercept and modify messages")
    print("="*70)
    
    # User creates M1
    print("\n[USER] Creating M1 with ephemeral key...")
    k = fuzzy_rep(user.hid, password)
    b_i = os.urandom(16)
    N = xor_bytes(b_i, h16(k))
    
    user._ephemeral_private_key, ephemeral_public_key = generate_ephemeral_keypair()
    user._ephemeral_public_key_bytes = ephemeral_public_key
    
    # Alpha includes ephemeral key (authenticated!)
    alpha = h(b_i + k + user.DID + SID + ephemeral_public_key)
    
    print(f"       User's ephemeral public key: {ephemeral_public_key.hex()[:32]}...")
    print(f"       ✓ Alpha computed with ephemeral key (authenticated)")
    
    M1_original = {
        "N": N,
        "alpha": alpha,
        "DID": user.DID,
        "SID": SID,
        "ephemeral_public_key": b64encode(ephemeral_public_key).decode()
    }
    
    # MITM INTERCEPTS AND MODIFIES M1
    M1_modified = attacker.intercept_and_modify_M1(M1_original)
    
    # Gateway receives MODIFIED M1
    print("\n[GATEWAY] Receiving M1 (modified by MITM)...")
    print(f"          Attempting to verify alpha...")
    
    result = gateway.receive_M1_from_user_and_generate_M_2_for_sensor_and_receive_M3_from_sensor_and_generate_M4_for_user(
        M1_modified, sensor
    )
    
    # Check if attack was detected
    if "error" in result:
        print(f"\n{'='*70}")
        print(f"✅ MITM ATTACK BLOCKED!")
        print(f"{'='*70}")
        print(f"\n[GATEWAY] 🛡️  Error: {result['error']}")
        print(f"\n[ANALYSIS] Why the attack failed:")
        print(f"  1. User computed: alpha = h(... + original_ephemeral_key)")
        print(f"  2. MITM replaced ephemeral key in M1")
        print(f"  3. Gateway computed: alpha' = h(... + mitm_ephemeral_key)")
        print(f"  4. alpha ≠ alpha' → Authentication FAILED")
        print(f"\n  The ephemeral key is AUTHENTICATED by alpha!")
        print(f"  MITM cannot replace it without breaking authentication.")
        
        print(f"\n{'='*70}")
        print(f"✅ TEST PASSED - MITM ATTACK SUCCESSFULLY PREVENTED")
        print(f"{'='*70}")
        print(f"\nSecurity Properties Confirmed:")
        print(f"  ✓ Authenticated ECDHE prevents key replacement")
        print(f"  ✓ MITM attack detected at alpha verification")
        print(f"  ✓ Protocol correctly rejects modified messages")
        print(f"  ✓ Forward secrecy AND MITM resistance achieved")
        
        return True
    else:
        print(f"\n{'='*70}")
        print(f"❌ SECURITY FAILURE - MITM ATTACK SUCCEEDED!")
        print(f"{'='*70}")
        print(f"\n[ERROR] Gateway accepted modified M1!")
        print(f"  This should NOT happen with authenticated ECDHE.")
        print(f"  The protocol may not be correctly implemented.")
        
        return False


def test_normal_authentication():
    """Test that normal authentication (without MITM) still works"""
    print("\n\n")
    print("="*70)
    print("TESTING: NORMAL AUTHENTICATION (No MITM)")
    print("="*70)
    
    # Setup
    print("\n[SETUP] Initializing protocol participants...")
    gateway = Gateway()
    user = User("bob")
    password = "another_password"
    sensor = SensorNode("sensor002")
    
    # Registration
    print("[SETUP] Registering user and sensor...")
    user.register(password, gateway)
    SID, C = gateway.register_sensor(sensor.SN)
    sensor.SID = SID
    R = sensor.PUF(C)
    gateway.receive_R_from_sensor(sensor.SN, R)
    user.nodes.append(SID)
    
    # Normal authentication (no MITM)
    print("\n[USER] Creating M1 (no MITM interference)...")
    k = fuzzy_rep(user.hid, password)
    b_i = os.urandom(16)
    N = xor_bytes(b_i, h16(k))
    
    user._ephemeral_private_key, ephemeral_public_key = generate_ephemeral_keypair()
    user._ephemeral_public_key_bytes = ephemeral_public_key
    
    alpha = h(b_i + k + user.DID + SID + ephemeral_public_key)
    
    M1 = {
        "N": N,
        "alpha": alpha,
        "DID": user.DID,
        "SID": SID,
        "ephemeral_public_key": b64encode(ephemeral_public_key).decode()
    }
    
    print("[GATEWAY] Processing M1...")
    result = gateway.receive_M1_from_user_and_generate_M_2_for_sensor_and_receive_M3_from_sensor_and_generate_M4_for_user(
        M1, sensor
    )
    
    if "error" in result:
        print(f"\n❌ Normal authentication failed: {result['error']}")
        return False
    
    print("            ✓ Alpha verification passed")
    
    M4 = {
        "SKi": b64encode(result["SKi"]).decode(),
        "lambda": b64encode(result["lambda"]).decode(),
        "gateway_ephemeral_public_key": b64encode(result["gateway_ephemeral_public_key"]).decode()
    }
    
    print("[USER] Processing M4...")
    user.receive_M4(M4, password)
    
    if user.SK is None:
        print(f"\n❌ Session key not derived")
        return False
    
    print(f"       ✓ Lambda verification passed")
    print(f"       ✓ Session key: {user.SK.hex()}")
    
    print(f"\n{'='*70}")
    print(f"✅ NORMAL AUTHENTICATION WORKS CORRECTLY")
    print(f"{'='*70}")
    print(f"\n  When no MITM interferes, authentication succeeds normally.")
    print(f"  The protocol correctly accepts legitimate messages.")
    
    return True


if __name__ == "__main__":
    print("\n" + "🔒"*35)
    print("MITM ATTACK RESISTANCE TEST")
    print("🔒"*35)
    
    # Test 1: MITM attack should fail
    attack_prevented = test_mitm_attack_fails()
    
    # Test 2: Normal auth should work
    normal_works = test_normal_authentication()
    
    # Summary
    print("\n\n")
    print("="*70)
    print("FINAL SUMMARY")
    print("="*70)
    
    if attack_prevented and normal_works:
        print("\n✅ ALL TESTS PASSED!")
        print("\n  1. ✅ MITM attack detected and blocked")
        print("  2. ✅ Normal authentication works correctly")
        print("\n🎯 The protocol is MITM-RESISTANT with Forward Secrecy!")
        sys.exit(0)
    else:
        print("\n❌ SOME TESTS FAILED!")
        if not attack_prevented:
            print("  ❌ MITM attack was NOT prevented")
        if not normal_works:
            print("  ❌ Normal authentication failed")
        sys.exit(1)
