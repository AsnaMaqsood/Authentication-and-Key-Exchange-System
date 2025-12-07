import os
import json
from base64 import b64encode, b64decode
from protocol.common import h, h16, xor_bytes, generate_ephemeral_keypair, compute_shared_secret
from network.insecure_channel import udp_send
import hashlib

TCP_GATEWAY = ("127.0.0.1", 8000)
UDP_GATEWAY = ("127.0.0.1", 9000)
UDP_USER    = ("127.0.0.1", 9001)

def fuzzy_gen(password):
    hid = os.urandom(16)
    k = h(password.encode() + hid)
    return k, hid

def fuzzy_rep(hid, password):
    return h(password.encode() + hid)

class User:
    def __init__(self, user_id):
        self.user_id = user_id.encode()
        self.hid = None
        self.CPW = None
        self.DID = None
        self.r   = None
        self.nodes = []
        self.SK = None
        self._pending_old_sid = None
        self._ephemeral_private_key = None  # For ECDHE forward secrecy

    # ---------------------- REGISTRATION (TCP) ---------------------
    def register(self, password:str, gateway):
        k, hid = fuzzy_gen(password)
        self.hid = hid

        # The provided gateway stub returns bytes DID directly
        self.DID = gateway.register_user(self.user_id, k)

        self.r = os.urandom(1)
        self.CPW = h(k + self.user_id + self.r)

    # -------------------- AUTHENTICATION ---------------------------
    def authenticate(self, password, SID, udp_sock=None):
        
        k = fuzzy_rep(self.hid, password)

        # Recover r via brute-force
        for i in range(256):
            r_prime = i.to_bytes(1, "big")
            if h(k + self.user_id + r_prime) == self.CPW:
                break
            if i == 255:
                print("Password incorrect")
                return

        print("Password correct.")

        b_i = os.urandom(16)
        N = xor_bytes(b_i, h16(k))

        # Generate ephemeral ECDHE keypair for forward secrecy
        self._ephemeral_private_key, ephemeral_public_key = generate_ephemeral_keypair()
        
        # Store ephemeral public key for lambda verification
        self._ephemeral_public_key_bytes = ephemeral_public_key
        
        # MITM-resistant: Include ephemeral public key in alpha (authenticated ECDHE)
        alpha = h(b_i + k + self.DID + SID + ephemeral_public_key)

        # Keep track of which SID we're authenticating with to update later
        self._pending_old_sid = SID

        # Gateway expects base64 over UDP
        M1 = {
            "type": "M1",
            "N": b64encode(N).decode(),
            "alpha": b64encode(alpha).decode(),
            "DID": b64encode(self.DID).decode(),
            "SID": b64encode(SID).decode(),
            "ephemeral_public_key": b64encode(ephemeral_public_key).decode(),  # ECDHE
            "return_port": UDP_USER[1]
        }

        if udp_sock is not None:
            udp_sock.sendto(json.dumps(M1).encode(), UDP_GATEWAY)
        else:
            # Fallback to generic sender
            from network.insecure_channel import udp_send
            udp_send(UDP_GATEWAY[0], UDP_GATEWAY[1], M1)

    def receive_M4(self, obj, password):
        k = fuzzy_rep(self.hid, password)

        # Gateway sends base64 values
        SKi = b64decode(obj["SKi"])  # 48 bytes masked
        lam = b64decode(obj["lambda"])  # 32 bytes
        gateway_ephemeral_public_key = b64decode(obj["gateway_ephemeral_public_key"])  # ECDHE

        mask = (h(k) * 2)[:48]
        temp = xor_bytes(SKi, mask)

        SID_new = temp[0:16]
        SK_base = temp[16:32]  # Base SK from protocol
        DID_new = temp[32:]

        # Compute ECDHE shared secret for forward secrecy
        dh_shared_secret = compute_shared_secret(self._ephemeral_private_key, gateway_ephemeral_public_key)
        
        # Derive final session key combining protocol SK and DH shared secret
        SK = h(SK_base + dh_shared_secret)[:16]
        
        # MITM-resistant: Verify lambda includes both ephemeral keys (authenticated ECDHE)
        lam_chk = h(SK_base + self.DID + k + DID_new + SID_new + 
                    self._ephemeral_public_key_bytes + gateway_ephemeral_public_key)
        if lam_chk != lam:
            print("Error: λ mismatch - possible MITM attack detected!")
            return
        
        # Delete ephemeral private key (forward secrecy)
        self._ephemeral_private_key = None
        self._ephemeral_public_key_bytes = None

        self.SK = SK
        self.DID = DID_new

        # Replace stored SID using the pending one if available
        if self._pending_old_sid is not None:
            for i, sid in enumerate(self.nodes):
                if sid == self._pending_old_sid:
                    self.nodes[i] = SID_new
                    break
            self._pending_old_sid = None

        print("Authentication successful.")
