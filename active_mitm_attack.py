"""
Active MITM Attack Demonstration
Shows an attacker actively trying to manipulate messages and the protocol's response
"""
import sys
import os
sys.path.insert(0, os.path.dirname(__file__))

from protocol.user_logic import User, fuzzy_rep
from protocol.gateway_logic import Gateway
from protocol.sensor_logic import SensorNode
from protocol.common import h, h16, xor_bytes
from base64 import b64encode, b64decode


class ActiveMITMAttacker:
    """Active MITM attacker who tries to manipulate messages"""
    
    def __init__(self):
        self.attack_log = []
        
    def attempt_m1_modification(self, M1_original):
        """Try to modify M1 to inject false information"""
        print("\n" + "🔴"*35)
        print("MITM ATTACK ATTEMPT #1: Modify M1 Parameters")
        print("🔴"*35)
        
        print("\n[MITM] Intercepted M1 from User...")
        print(f"       Original DID: {M1_original['DID'].hex()[:32]}...")
        print(f"       Original SID: {M1_original['SID'].hex()[:32]}...")
        
        # Attempt 1: Try to change SID to target different sensor
        print("\n[MITM] 🔴 ATTACK: Changing SID to target different sensor...")
        M1_modified = M1_original.copy()
        M1_modified['SID'] = os.urandom(16)  # Replace with random SID
        
        print(f"       Modified SID: {M1_modified['SID'].hex()[:32]}...")
        print(f"       Keeping original alpha unchanged")
        print(f"       🔴 Goal: Make user authenticate to wrong sensor")
        
        self.attack_log.append({
            'attack': 'M1 SID modification',
            'description': 'Tried to change target sensor'
        })
        
        return M1_modified
    
    def attempt_m1_alpha_modification(self, M1_original):
        """Try to modify alpha to bypass authentication"""
        print("\n" + "🔴"*35)
        print("MITM ATTACK ATTEMPT #2: Forge Alpha Parameter")
        print("🔴"*35)
        
        print("\n[MITM] 🔴 ATTACK: Forging new alpha value...")
        M1_modified = M1_original.copy()
        M1_modified['alpha'] = os.urandom(32)  # Replace with random alpha
        
        print(f"       Original alpha: {M1_original['alpha'].hex()[:32]}...")
        print(f"       Forged alpha:   {M1_modified['alpha'].hex()[:32]}...")
        print(f"       🔴 Goal: Bypass authentication check")
        
        self.attack_log.append({
            'attack': 'Alpha forgery',
            'description': 'Tried to forge authentication parameter'
        })
        
        return M1_modified
    
    def attempt_m4_modification(self, M4_original):
        """Try to modify M4 to inject malicious session key"""
        print("\n" + "🔴"*35)
        print("MITM ATTACK ATTEMPT #3: Replace Session Key in M4")
        print("🔴"*35)
        
        print("\n[MITM] Intercepted M4 from Gateway...")
        print(f"       Original SKi: {M4_original['SKi'][:32]}...")
        
        print("\n[MITM] 🔴 ATTACK: Replacing session key with attacker-controlled value...")
        M4_modified = M4_original.copy()
        M4_modified['SKi'] = b64encode(os.urandom(48)).decode()  # Replace with random key
        
        print(f"       Modified SKi: {M4_modified['SKi'][:32]}...")
        print(f"       Keeping original lambda unchanged")
        print(f"       🔴 Goal: Force user to use attacker-known session key")
        
        self.attack_log.append({
            'attack': 'M4 session key replacement',
            'description': 'Tried to inject malicious session key'
        })
        
        return M4_modified


def test_mitm_attack_on_m1_sid():
    """Test MITM attack: modifying SID in M1"""
    print("\n" + "="*70)
    print("TEST 1: MITM Modifies SID in M1")
    print("="*70)
    
    # Setup
    gateway = Gateway()
    user = User("alice")
    password = "password123"
    sensor = SensorNode("sensor001")
    attacker = ActiveMITMAttacker()
    
    # Registration
    print("\n[Setup] Registering user and sensor...")
    user.register(password, gateway)
    SID, C = gateway.register_sensor(sensor.SN)
    sensor.SID = SID
    R = sensor.PUF(C)
    gateway.receive_R_from_sensor(sensor.SN, R)
    user.nodes.append(SID)
    
    # User creates M1
    print("\n[User] Creating M1...")
    k = fuzzy_rep(user.hid, password)
    b_i = os.urandom(16)
    N = xor_bytes(b_i, h16(k))
    alpha = h(b_i + k + user.DID + SID)
    user._pending_old_sid = SID
    
    M1_original = {
        "type": "M1",
        "N": N,
        "alpha": alpha,
        "DID": user.DID,
        "SID": SID
    }
    
    # MITM ATTACK: Modify SID
    M1_modified = attacker.attempt_m1_modification(M1_original)
    
    # Gateway receives modified M1
    print("\n[Gateway] Processing modified M1...")
    print("          Verifying: alpha' = h(b_i' || k || DID || SID_modified)")
    
    result = gateway.receive_M1_from_user_and_generate_M_2_for_sensor_and_receive_M3_from_sensor_and_generate_M4_for_user(
        M1_modified, sensor
    )
    
    print("\n" + "="*70)
    if "error" in result:
        print("✅ ATTACK BLOCKED!")
        print("="*70)
        print(f"\n[Gateway] Rejected: {result['error']}")
        print("\n[Analysis] Attack detected because:")
        print("  • User computed: alpha = h(... || SID_original)")
        print("  • MITM changed: SID → SID_modified")
        print("  • Gateway computed: alpha' = h(... || SID_modified)")
        print("  • alpha ≠ alpha' → Authentication FAILED")
        print("\n  The SID is protected by alpha hash!")
        return True
    else:
        print("❌ ATTACK SUCCEEDED!")
        print("="*70)
        print("\n[Gateway] Accepted modified M1")
        print("\n[Analysis] Attack succeeded because:")
        print("  • Gateway could not detect SID modification")
        print("  • Protocol weakness: insufficient integrity protection")
        return False


def test_mitm_attack_on_alpha():
    """Test MITM attack: forging alpha"""
    print("\n\n" + "="*70)
    print("TEST 2: MITM Forges Alpha Parameter")
    print("="*70)
    
    # Setup
    gateway = Gateway()
    user = User("bob")
    password = "password456"
    sensor = SensorNode("sensor002")
    attacker = ActiveMITMAttacker()
    
    # Registration
    print("\n[Setup] Registering user and sensor...")
    user.register(password, gateway)
    SID, C = gateway.register_sensor(sensor.SN)
    sensor.SID = SID
    R = sensor.PUF(C)
    gateway.receive_R_from_sensor(sensor.SN, R)
    user.nodes.append(SID)
    
    # User creates M1
    print("\n[User] Creating M1...")
    k = fuzzy_rep(user.hid, password)
    b_i = os.urandom(16)
    N = xor_bytes(b_i, h16(k))
    alpha = h(b_i + k + user.DID + SID)
    user._pending_old_sid = SID
    
    M1_original = {
        "type": "M1",
        "N": N,
        "alpha": alpha,
        "DID": user.DID,
        "SID": SID
    }
    
    # MITM ATTACK: Forge alpha
    M1_modified = attacker.attempt_m1_alpha_modification(M1_original)
    
    # Gateway receives modified M1
    print("\n[Gateway] Processing M1 with forged alpha...")
    print("          Verifying: alpha' = h(b_i' || k || DID || SID)")
    
    result = gateway.receive_M1_from_user_and_generate_M_2_for_sensor_and_receive_M3_from_sensor_and_generate_M4_for_user(
        M1_modified, sensor
    )
    
    print("\n" + "="*70)
    if "error" in result:
        print("✅ ATTACK BLOCKED!")
        print("="*70)
        print(f"\n[Gateway] Rejected: {result['error']}")
        print("\n[Analysis] Attack detected because:")
        print("  • Gateway recomputed: alpha' = h(b_i' || k || DID || SID)")
        print("  • Forged alpha ≠ computed alpha'")
        print("  • Cannot forge alpha without knowing k (password-derived key)")
        print("\n  Alpha provides authentication - forgery impossible!")
        return True
    else:
        print("❌ ATTACK SUCCEEDED!")
        print("="*70)
        print("\n[Gateway] Accepted forged alpha (this shouldn't happen!)")
        return False


def test_mitm_attack_on_m4():
    """Test MITM attack: modifying session key in M4"""
    print("\n\n" + "="*70)
    print("TEST 3: MITM Replaces Session Key in M4")
    print("="*70)
    
    # Setup
    gateway = Gateway()
    user = User("charlie")
    password = "password789"
    sensor = SensorNode("sensor003")
    attacker = ActiveMITMAttacker()
    
    # Registration
    print("\n[Setup] Registering user and sensor...")
    user.register(password, gateway)
    SID, C = gateway.register_sensor(sensor.SN)
    sensor.SID = SID
    R = sensor.PUF(C)
    gateway.receive_R_from_sensor(sensor.SN, R)
    user.nodes.append(SID)
    
    # User creates M1
    print("\n[User] Creating M1...")
    k = fuzzy_rep(user.hid, password)
    b_i = os.urandom(16)
    N = xor_bytes(b_i, h16(k))
    alpha = h(b_i + k + user.DID + SID)
    user._pending_old_sid = SID
    
    M1 = {
        "type": "M1",
        "N": N,
        "alpha": alpha,
        "DID": user.DID,
        "SID": SID
    }
    
    # Gateway processes M1 normally
    print("\n[Gateway] Processing M1...")
    result = gateway.receive_M1_from_user_and_generate_M_2_for_sensor_and_receive_M3_from_sensor_and_generate_M4_for_user(
        M1, sensor
    )
    
    M4_original = {
        "SKi": b64encode(result["SKi"]).decode(),
        "lambda": b64encode(result["lambda"]).decode()
    }
    
    # MITM ATTACK: Modify session key in M4
    M4_modified = attacker.attempt_m4_modification(M4_original)
    
    # User receives modified M4
    print("\n[User] Processing modified M4...")
    print("       Verifying: lambda' = h(SK || DID || k || DID_new || SID_new)")
    
    try:
        user.receive_M4(M4_modified, password)
        
        if user.SK is None:
            print("\n" + "="*70)
            print("✅ ATTACK BLOCKED!")
            print("="*70)
            print("\n[User] Rejected modified M4")
            print("\n[Analysis] Attack detected because:")
            print("  • Lambda verification failed")
            print("  • User couldn't derive correct session key")
            return True
        else:
            print("\n" + "="*70)
            print("❌ ATTACK SUCCEEDED!")
            print("="*70)
            print(f"\n[User] Accepted modified M4 - Session key: {user.SK.hex()}")
            print("\n[Analysis] Attack succeeded because:")
            print("  • User accepted modified session key")
            print("  • Protocol couldn't detect M4 modification")
            return False
            
    except Exception as e:
        print("\n" + "="*70)
        print("✅ ATTACK BLOCKED!")
        print("="*70)
        print(f"\n[User] Rejected: Error processing M4 - {str(e)}")
        print("\n[Analysis] Attack detected due to integrity check failure")
        return True


def test_passive_interception_succeeds():
    """Show that passive interception (without modification) succeeds"""
    print("\n\n" + "="*70)
    print("TEST 4: Passive MITM (No Modification) - BASELINE")
    print("="*70)
    
    print("\n[Scenario] MITM just observes without modifying...")
    
    # Setup
    gateway = Gateway()
    user = User("dave")
    password = "password_abc"
    sensor = SensorNode("sensor004")
    
    # Registration
    print("\n[Setup] Registering user and sensor...")
    user.register(password, gateway)
    SID, C = gateway.register_sensor(sensor.SN)
    sensor.SID = SID
    R = sensor.PUF(C)
    gateway.receive_R_from_sensor(sensor.SN, R)
    user.nodes.append(SID)
    
    # Normal authentication
    print("\n[User] Creating M1...")
    k = fuzzy_rep(user.hid, password)
    b_i = os.urandom(16)
    N = xor_bytes(b_i, h16(k))
    alpha = h(b_i + k + user.DID + SID)
    user._pending_old_sid = SID
    
    M1 = {
        "type": "M1",
        "N": N,
        "alpha": alpha,
        "DID": user.DID,
        "SID": SID
    }
    
    print("\n[MITM] 👁️  Observing M1 (not modifying)...")
    print("       Can see: N, alpha, DID, SID")
    
    print("\n[Gateway] Processing M1...")
    result = gateway.receive_M1_from_user_and_generate_M_2_for_sensor_and_receive_M3_from_sensor_and_generate_M4_for_user(
        M1, sensor
    )
    
    M4 = {
        "SKi": b64encode(result["SKi"]).decode(),
        "lambda": b64encode(result["lambda"]).decode()
    }
    
    print("\n[MITM] 👁️  Observing M4 (not modifying)...")
    print("       Can see: SKi (masked session key), lambda")
    
    print("\n[User] Processing M4...")
    user.receive_M4(M4, password)
    
    print("\n" + "="*70)
    print("⚠️  PASSIVE INTERCEPTION SUCCEEDS")
    print("="*70)
    print(f"\n[Result] Authentication completed successfully")
    print(f"         Session key: {user.SK.hex()}")
    print("\n[Analysis] Passive attack succeeds because:")
    print("  • MITM can observe all messages")
    print("  • No modification, so no detection")
    print("  • Protocol has no anti-eavesdropping protection")
    print("  • Lack of forward secrecy means future compromise dangerous")
    
    return True


if __name__ == "__main__":
    print("\n" + "🔴"*35)
    print("ACTIVE MITM ATTACK DEMONSTRATION")
    print("Testing Protocol's Resistance to Message Manipulation")
    print("🔴"*35)
    
    results = {
        'M1 SID modification': test_mitm_attack_on_m1_sid(),
        'Alpha forgery': test_mitm_attack_on_alpha(),
        'M4 session key replacement': test_mitm_attack_on_m4(),
        'Passive interception': test_passive_interception_succeeds()
    }
    
    # Summary
    print("\n\n" + "="*70)
    print("FINAL SUMMARY - ACTIVE MITM ATTACK RESULTS")
    print("="*70)
    
    attacks_blocked = sum(1 for k, v in results.items() if v and k != 'Passive interception')
    total_active_attacks = len(results) - 1
    
    print(f"\n📊 Results: {attacks_blocked}/{total_active_attacks} active attacks BLOCKED\n")
    
    for attack, blocked in results.items():
        status = "✅ BLOCKED" if blocked and attack != 'Passive interception' else "❌ SUCCEEDED" if attack != 'Passive interception' else "⚠️  SUCCEEDED (expected)"
        print(f"  {attack:.<50} {status}")
    
    print("\n" + "="*70)
    print("KEY FINDINGS")
    print("="*70)
    
    print("\n✅ Protocol HAS protection against:")
    print("   • M1 parameter modification (SID protected by alpha)")
    print("   • Alpha forgery (requires knowing secret k)")
    print("   • M4 modification (lambda verification)")
    
    print("\n❌ Protocol LACKS protection against:")
    print("   • Passive eavesdropping (no forward secrecy)")
    print("   • Traffic analysis (all messages visible)")
    print("   • Future compromise (static secrets used)")
    
    print("\n🎯 Conclusion:")
    print("   The protocol CAN detect active message manipulation")
    print("   BUT cannot prevent passive interception")
    print("   AND lacks forward secrecy for long-term security")
    
    print("\n")
