# gateway_logic.py
# This file contains your Gateway class exactly as you provided it.
# No logic changes.

import os
import hashlib
from base64 import b64decode, b64encode
from protocol.common import generate_ephemeral_keypair, compute_shared_secret

def h(x):
    return hashlib.sha256(x).digest()

def h16(x):
    return h(x)[:16]

def xor_bytes(a, b):
    assert len(a) == len(b), f"XOR length mismatch: {len(a)} vs {len(b)}"
    return bytes(x ^ y for x, y in zip(a, b))

class Gateway:
    def __init__(self):
        """
        Two registration lists:
        1. user_registration_list: {
                ID: {
                    "k": k,
                    "b_i": b_i,
                    "DID": DID
                }
            }
        2. sensor_registration_list: {
                SN: {
                    "SID": SID,
                    "b_n": b_n,
                    "C": C,
                    "R": R
                }
            }
        """
        self.user_registration_list = {}
        self.sensor_registration_list = {}
        
    # USER REGISTRATION #
    def check_user_registration(self, ID: bytes)->bool:
        """
        Returns true if user already registered,
        else false
        """
        return ID in self.user_registration_list
    
    def calculate_DID(self, ID:bytes)->(bytes, bytes):
        """
        Generates:
        b_i = random 16 bytes number
        DID = b_i XOR ID
        """
        b_i = os.urandom(16)
        padded_ID = ID.ljust(16, b'\x00')
        DID = xor_bytes(b_i, padded_ID)
        return DID, b_i
    
    def register_user(self, ID: bytes, k: bytes)->bytes:
        """
        Step 1: Check if user is already registered
        Step 2: If not, generate DID and b, else retrieve existing DID
        Step 3: Store {ID, k, b, DID} in user_registration_list
        Step 4: Return DID to user
        """
        # Step 1 and Step 2
        if self.check_user_registration(ID):
            return self.user_registration_list[ID]["DID"]
        else:
            DID, b_i = self.calculate_DID(ID)
            # Step 3
            self.user_registration_list[ID] = {
                "k": k,
                "b_i": b_i,
                "DID": DID
            }
        # Step 4
        return DID

    # SENSOR REGISTRATION #
    def check_sensor_registration(self, sensor_id):
        return sensor_id in self.sensor_registration_list
    
    def generate_SID_and_C(self, SN):
        """
        Generates:
        b_n = random 16 bytes number
        SID = b_n XOR SN
        C = random 16 bytes number
        """
        b_n = os.urandom(16)
        padded_SN = SN.ljust(16, b'\x00')
        SID = xor_bytes(b_n, padded_SN)
        C = os.urandom(16)
        return SID, C, b_n
        
    
    def register_sensor(self,SN):
        """
        Step 1: Check if sensor is already registered
        Step 2: If not, generate SID and C, else retrieve existing SID and C
        Step 3: Store {SN, SID, C} in sensor_registration_list
        Step 4: Send SID and C to sensor over secure channel
        """
        # Step 1 and Step 2
        if self.check_sensor_registration(SN):
            return self.sensor_registration_list[SN]["SID"], self.sensor_registration_list[SN]["C"]
        else:
            SID, C, b_n = self.generate_SID_and_C(SN)
            # Step 3
            self.sensor_registration_list[SN] = {
                "SID": SID,
                "b_n": b_n,
                "C": C,
                "R": None
            }
        # Step 4
        return SID, C
    
    
    def receive_R_from_sensor(self, SN, R):
        self.sensor_registration_list[SN]["R"] = R
        
        
    def get_registered_sensors(self):
        """
        Returns list of (SN, SID) pairs for all registered sensors.
        """
        sensors = []
        for SN, data in self.sensor_registration_list.items():
            sensors.append((SN, data["SID"]))
        return sensors

    ##### AUTHENTICATION AND KEY EXCHANGE ############### 
        
    def receive_M1_from_user_and_generate_M_2_for_sensor_and_receive_M3_from_sensor_and_generate_M4_for_user(self, M1, sensor):
        """
        Receive M1 from user and generate M2 for sensor:
        M1={N, alpha, DID, SID}
        Step 1: Identify user using DID
        Step 2: Verify alpha
        Step 3: Generate new SID for sensor
        Step 4: Generate SKn for sensor
        Step 5: Generate verification parameter beta
        Step 6: Send M2={SKn, beta, C} to sensor
        """
        # Step 1:
        matched_user_ID = None
        matched_user_entry = None
        for ID, data in self.user_registration_list.items():
            if data["DID"] == M1["DID"]:
                matched_user_ID = ID
                matched_user_entry = data
                break
        if matched_user_ID is None:
            return {"error": "User not registered. Authentication failed."}
        
        k = matched_user_entry["k"]
        
        # Extract user's ephemeral public key for ECDHE
        user_ephemeral_public_key = b64decode(M1["ephemeral_public_key"]) if "ephemeral_public_key" in M1 else None
        
        # Generate gateway's ephemeral keypair for forward secrecy
        gateway_ephemeral_private_key, gateway_ephemeral_public_key = generate_ephemeral_keypair()
        
        # Step 2:
        b_i_new_prime = xor_bytes(M1["N"], h16(k))

        # MITM-resistant: Verify alpha includes user's ephemeral key (authenticated ECDHE)
        alpha_prime = h(b_i_new_prime + k + M1["DID"] + M1["SID"] + user_ephemeral_public_key)
        if alpha_prime != M1["alpha"]:
            return {"error": "Authentication failed - possible MITM attack detected!"}
        self.user_registration_list[matched_user_ID]["b_i"] = b_i_new_prime
        
        # Step 3:
        matched_SN = None
        matched_sensor_entry = None
        for SN, sensor_data in self.sensor_registration_list.items():
            if sensor_data["SID"] == M1["SID"]:
                matched_SN = SN
                matched_sensor_entry = sensor_data
                break
        if matched_SN is None:
            return {"error": "Sensor not registered. Authentication failed."}           
        b_n_new = os.urandom(16)
        padded_SN = matched_SN.ljust(16, b'\x00')
        SID_new = xor_bytes(padded_SN, b_n_new)
        
        # Save updated SID
        self.sensor_registration_list[matched_SN]["SID"] = SID_new
        self.sensor_registration_list[matched_SN]["b_n"] = b_n_new
        
        # Step 4:
        SK_base = os.urandom(16)

        # Compute ECDHE shared secret for forward secrecy
        if user_ephemeral_public_key:
            dh_shared_secret = compute_shared_secret(gateway_ephemeral_private_key, user_ephemeral_public_key)
            # Derive final SK combining base SK and DH shared secret
            SK = h(SK_base + dh_shared_secret)[:16]
        else:
            # Fallback if no ECDHE (backward compatibility)
            SK = SK_base

        # Proper SKn construction (use SK_base for protocol compatibility)
        mask = h16(matched_sensor_entry["R"])
        SK_part = xor_bytes(SK_base, mask)
        SID_part = xor_bytes(SID_new, mask)
        SKn = SK_part + SID_part


        # Step 5:
        beta = h(SK_base + matched_sensor_entry["R"] + M1["SID"] + SID_new)
        
        # Step 6:
        M2 = {
            "SKn": SKn,
            "beta": beta,
            "C": matched_sensor_entry["C"]
        }
        M3 = sensor.receive_M2_from_gateway_and_generate_M3_for_gateway(M2)
        if "error" in M3:
            return M3
        """
        Receive M3 from sensor and generate M4 for user:
        M3={gamma}
        Step 1: Verify gamma
        Step 2: Generate DID_new for user
        Step 3: Generate SKi for user
        Step 4: Generate verification parameter lambda
        Step 5: Return M4={SKi, lambda}
        """
        
        # Step 1:
        gamma_prime = h(SID_new + SK_base)
        if gamma_prime != M3["gamma"]:
            return {"error": "Authentication failed at gateway."}        
        # Step 2:
        ##############################    DIFFFFFFF   #######################################

        padded_ID = matched_user_ID.ljust(16, b'\x00')
        DID_new = xor_bytes(padded_ID, self.user_registration_list[matched_user_ID]["b_i"])
        ##############################    DIFFFFFFF   #######################################

        self.user_registration_list[matched_user_ID]["DID"] = DID_new
        
        # Step 3:
        ##############################    DIFFFFFFF   #######################################

        mask = (h(k) * 2)[:48]      # Expand 32-byte hash to 48 bytes
        SKi = xor_bytes(SID_new + SK_base + DID_new, mask)
        ##############################    DIFFFFFFF   #######################################


        
        # Step 4: MITM-resistant - Include both ephemeral keys in lambda (authenticated ECDHE)
        lam = h(SK_base + M1["DID"] + k + DID_new + SID_new + 
                user_ephemeral_public_key + gateway_ephemeral_public_key)
        
        # Step 5:
        M4 = { 
            "SKi": SKi,
            "lambda": lam,
            "gateway_ephemeral_public_key": gateway_ephemeral_public_key  # ECDHE
        }
        return M4
