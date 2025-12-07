import os
from protocol.common import h, h16, xor_bytes


class SensorNode:
    def __init__(self, sn):
        self.SN = sn.encode() if isinstance(sn, str) else sn
        self.SID = None
        self.SK = None

    def PUF(self, C):
        return h(C + self.SN)

    def receive_M2_from_gateway_and_generate_M3_for_gateway(self, M2):
        """
        Expected by gateway flow and sensor_node wrapper.
        Input M2 contains raw bytes for keys: SKn (32), beta (32), C (16).
        Returns dict {"gamma": bytes} on success, else {"error": str}.
        """
        try:
            SKn = M2["SKn"]
            beta = M2["beta"]
            C = M2["C"]

            N = self.PUF(C)
            mask = h16(N)
            SK_p = xor_bytes(SKn[:16], mask)
            SID_new = xor_bytes(SKn[16:], mask)

            if self.SID is None:
                return {"error": "Sensor SID not initialized"}

            beta_chk = h(SK_p + N + self.SID + SID_new)
            if beta_chk != beta:
                return {"error": "beta mismatch at sensor"}

            self.SK = SK_p
            self.SID = SID_new

            gamma = h(SID_new + SK_p)
            return {"gamma": gamma}
        except Exception as e:
            return {"error": f"sensor exception: {e}"}
