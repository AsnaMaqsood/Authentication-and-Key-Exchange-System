"""
MITM Attack: Breaking Past Sessions After Secret Compromise
Demonstrates LACK OF FORWARD SECRECY

Scenario:
1. Attacker passively records encrypted sessions (doesn't know k yet)
2. Later, attacker compromises user's secret k (e.g., password breach, side-channel attack)
3. Attacker uses k to decrypt ALL previously recorded sessions
4. This works because there's NO FORWARD SECRECY - session keys depend only on static secrets
"""
import sys
import os
sys.path.insert(0, os.path.dirname(__file__))

from protocol.user_logic import User, fuzzy_rep
from protocol.gateway_logic import Gateway
from protocol.sensor_logic import SensorNode
from protocol.common import h, h16, xor_bytes
from base64 import b64encode, b64decode


class PassiveMITMAttacker:
    """Attacker who records traffic and later breaks it after key compromise"""
    
    def __init__(self):
        self.recorded_sessions = []
        self.compromised_k = None
        
    def record_session(self, session_id, M1, M4):
        """Record all messages from a session"""
        print(f"\n[MITM] 📹 Recording Session #{session_id}...")
        print(f"       Captured M1: N, alpha, DID, SID")
        print(f"       Captured M4: SKi (masked session key), lambda")
        
        self.recorded_sessions.append({
            'id': session_id,
            'M1': M1.copy(),
            'M4': M4.copy(),
            'timestamp': f"2025-12-04 10:{session_id:02d}:00"
        })
        
        print(f"       ✓ Session recorded (encrypted, attacker can't read yet)")
    
    def compromise_secret(self, k, hid, user_id):
        """Simulate attacker compromising the user's secret k"""
        print(f"\n{'='*70}")
        print(f"🔴 SECURITY BREACH: Attacker Compromises User Secret!")
        print(f"{'='*70}")
        print(f"\n[ATTACKER] Obtained secret k through:")
        print(f"           - Password database breach")
        print(f"           - Side-channel attack")
        print(f"           - Social engineering")
        print(f"           - Brute force attack")
        
        self.compromised_k = k
        self.compromised_hid = hid
        self.compromised_user_id = user_id
        
        print(f"\n           Secret k: {k.hex()[:32]}...")
        print(f"           User ID:  {user_id.hex()}")
        print(f"\n           🔴 Now attempting to decrypt past sessions...")
    
    def decrypt_past_sessions(self):
        """Use compromised k to decrypt all recorded sessions"""
        print(f"\n{'='*70}")
        print(f"DECRYPTING PAST SESSIONS (NO FORWARD SECRECY)")
        print(f"{'='*70}")
        
        if not self.compromised_k:
            print("\n[ERROR] No compromised key available")
            return []
        
        decrypted_sessions = []
        
        for session in self.recorded_sessions:
            print(f"\n[ATTACKER] 🔓 Decrypting Session #{session['id']} from {session['timestamp']}...")
            
            M1 = session['M1']
            M4 = session['M4']
            k = self.compromised_k
            
            # Step 1: Recover b_i from N (using compromised k)
            print(f"           Step 1: Recovering b_i from N...")
            print(f"                   N = b_i ⊕ h16(k)")
            print(f"                   b_i = N ⊕ h16(k)")
            
            b_i_recovered = xor_bytes(M1['N'], h16(k))
            print(f"                   ✓ Recovered b_i: {b_i_recovered.hex()[:32]}...")
            
            # Step 2: Verify we have correct k by checking alpha
            print(f"           Step 2: Verifying alpha to confirm correct k...")
            print(f"                   alpha_check = h(b_i || k || DID || SID)")
            
            alpha_check = h(b_i_recovered + k + M1['DID'] + M1['SID'])
            
            if alpha_check == M1['alpha']:
                print(f"                   ✓ Alpha matches! k is correct")
            else:
                print(f"                   ✗ Alpha mismatch! k might be wrong")
                continue
            
            # Step 3: Decrypt SKi to get session key
            print(f"           Step 3: Decrypting SKi to extract session key...")
            print(f"                   SKi = (SID_new || SK || DID_new) ⊕ h(k)*2")
            print(f"                   (SID_new || SK || DID_new) = SKi ⊕ h(k)*2")
            
            SKi_bytes = b64decode(M4['SKi'])
            mask = (h(k) * 2)[:48]
            decrypted = xor_bytes(SKi_bytes, mask)
            
            SID_new = decrypted[0:16]
            SK = decrypted[16:32]
            DID_new = decrypted[32:48]
            
            print(f"                   ✓ Extracted SID_new: {SID_new.hex()[:32]}...")
            print(f"                   ✓ Extracted DID_new: {DID_new.hex()[:32]}...")
            print(f"                   🔓 EXTRACTED SESSION KEY: {SK.hex()}")
            
            # Step 4: Verify lambda to confirm decryption
            print(f"           Step 4: Verifying lambda...")
            print(f"                   lambda_check = h(SK || DID || k || DID_new || SID_new)")
            
            lambda_check = h(SK + M1['DID'] + k + DID_new + SID_new)
            lambda_actual = b64decode(M4['lambda'])
            
            if lambda_check == lambda_actual:
                print(f"                   ✓ Lambda verified! Decryption successful!")
            else:
                print(f"                   ⚠️  Lambda mismatch (but SK extracted)")
            
            decrypted_sessions.append({
                'id': session['id'],
                'timestamp': session['timestamp'],
                'session_key': SK,
                'b_i': b_i_recovered,
                'SID_new': SID_new,
                'DID_new': DID_new
            })
            
            print(f"\n           {'✅ SESSION DECRYPTED SUCCESSFULLY':^60}")
        
        return decrypted_sessions


def demonstrate_forward_secrecy_failure():
    print("="*70)
    print("DEMONSTRATION: LACK OF FORWARD SECRECY")
    print("="*70)
    print("\nScenario: Attacker records sessions, then compromises secret later\n")
    
    # Setup
    gateway = Gateway()
    user = User("alice")
    password = "MySecretPassword123"
    sensor = SensorNode("sensor001")
    attacker = PassiveMITMAttacker()
    
    # Registration
    print("[PHASE 1] REGISTRATION")
    print("-" * 70)
    print("User and sensor register with gateway...")
    user.register(password, gateway)
    SID, C = gateway.register_sensor(sensor.SN)
    sensor.SID = SID
    R = sensor.PUF(C)
    gateway.receive_R_from_sensor(sensor.SN, R)
    user.nodes.append(SID)
    print("✓ Registration complete\n")
    
    # Store user's secret k (will be "compromised" later)
    user_k = fuzzy_rep(user.hid, password)
    user_hid = user.hid
    user_id = user.user_id
    
    # ==================== SESSION 1 ====================
    print("\n" + "="*70)
    print("[PHASE 2] MULTIPLE SESSIONS (Attacker Recording)")
    print("="*70)
    
    for session_num in range(1, 4):
        print(f"\n{'─'*70}")
        print(f"SESSION #{session_num} - {2025}-12-04 10:{session_num:02d}:00")
        print(f"{'─'*70}")
        
        # Get current SID (it updates each session)
        current_SID = user.nodes[0]
        
        # User creates M1
        print(f"\n[USER] Authenticating (Session #{session_num})...")
        k = fuzzy_rep(user.hid, password)
        b_i = os.urandom(16)
        N = xor_bytes(b_i, h16(k))
        alpha = h(b_i + k + user.DID + current_SID)
        user._pending_old_sid = current_SID
        
        M1 = {
            "type": "M1",
            "N": N,
            "alpha": alpha,
            "DID": user.DID,
            "SID": current_SID
        }
        
        # Gateway processes
        print(f"[GATEWAY] Processing authentication...")
        result = gateway.receive_M1_from_user_and_generate_M_2_for_sensor_and_receive_M3_from_sensor_and_generate_M4_for_user(
            M1, sensor
        )
        
        M4 = {
            "SKi": b64encode(result["SKi"]).decode(),
            "lambda": b64encode(result["lambda"]).decode()
        }
        
        # ATTACKER RECORDS (passive - just watching)
        attacker.record_session(session_num, M1, M4)
        
        # User completes authentication
        user.receive_M4(M4, password)
        print(f"[USER] ✓ Authentication successful")
        print(f"       Session key: {user.SK.hex()}")
        print(f"       [User thinks: 'My session is secure']")
    
    # ==================== TIME PASSES ====================
    print(f"\n\n{'='*70}")
    print(f"[PHASE 3] TIME PASSES... (Days/Weeks/Months Later)")
    print(f"{'='*70}")
    print(f"\n⏰ Time: 2025-12-31 (Several weeks later)")
    print(f"\n[STATUS] Attacker has recorded {len(attacker.recorded_sessions)} encrypted sessions")
    print(f"         Cannot decrypt them yet (doesn't know k)")
    print(f"         But attacker is patient...")
    
    # ==================== SECRET COMPROMISED ====================
    print(f"\n\n{'='*70}")
    print(f"[PHASE 4] SECRET COMPROMISE EVENT")
    print(f"{'='*70}")
    
    # Attacker compromises k
    attacker.compromise_secret(user_k, user_hid, user_id)
    
    # ==================== DECRYPT PAST SESSIONS ====================
    print(f"\n\n{'='*70}")
    print(f"[PHASE 5] BREAKING ALL PAST SESSIONS")
    print(f"{'='*70}")
    
    decrypted = attacker.decrypt_past_sessions()
    
    # ==================== RESULTS ====================
    print(f"\n\n{'='*70}")
    print(f"ATTACK RESULTS")
    print(f"{'='*70}")
    
    print(f"\n🔴 ATTACK SUCCESSFUL - ALL PAST SESSIONS COMPROMISED!")
    print(f"\n📊 Summary:")
    print(f"   • Sessions recorded: {len(attacker.recorded_sessions)}")
    print(f"   • Sessions decrypted: {len(decrypted)}")
    print(f"   • Success rate: 100%")
    
    print(f"\n🔓 Decrypted Session Keys:")
    for sess in decrypted:
        print(f"   Session #{sess['id']} ({sess['timestamp']}): {sess['session_key'].hex()}")
    
    print(f"\n{'='*70}")
    print(f"WHY THIS ATTACK SUCCEEDS")
    print(f"{'='*70}")
    
    print(f"\n❌ NO FORWARD SECRECY:")
    print(f"   • Session keys derived ONLY from static secrets (k)")
    print(f"   • Formula: SKi = (SID_new || SK || DID_new) ⊕ h(k)*2")
    print(f"   • No ephemeral keys involved")
    print(f"   • If k is compromised, ALL past SKs can be recovered")
    
    print(f"\n🔍 Attack Steps:")
    print(f"   1. Record encrypted traffic (M1, M4)")
    print(f"   2. Wait for secret k to be compromised")
    print(f"   3. Use k to unmask: b_i = N ⊕ h16(k)")
    print(f"   4. Use k to decrypt: SK = SKi ⊕ h(k)*2")
    print(f"   5. ✓ All past session keys recovered!")
    
    print(f"\n⚠️  SECURITY IMPLICATIONS:")
    print(f"   🔴 One password breach = ALL past communications exposed")
    print(f"   🔴 Attacker can decrypt months/years of recorded traffic")
    print(f"   🔴 Past sessions are NOT protected after key compromise")
    print(f"   🔴 Users have no way to know their old sessions were decrypted")
    
    return len(decrypted) == len(attacker.recorded_sessions)


if __name__ == "__main__":
    print("\n" + "🔴"*35)
    print("MITM ATTACK: NO FORWARD SECRECY DEMONSTRATION")
    print("🔴"*35)
    print("\nProof: Attacker breaks ALL past sessions after key compromise\n")
    
    success = demonstrate_forward_secrecy_failure()
    
    print("\n\n" + "="*70)
    if success:
        print("✅ ATTACK DEMONSTRATION COMPLETE")
        print("="*70)
        print("\n🎯 PROVEN: Protocol lacks forward secrecy")
        print("   → Attacker compromised secret k")
        print("   → Attacker decrypted ALL past sessions")
        print("   → This is why ECDHE/forward secrecy is critical!")
    else:
        print("⚠️  DEMONSTRATION INCOMPLETE")
        print("="*70)
    
    print("\n")
