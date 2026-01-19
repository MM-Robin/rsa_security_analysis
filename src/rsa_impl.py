from email import message
from rsa import RSA  # Import the RSA interface


class RSAImpl(RSA):
    def __init__(self, p: int, q: int):
        self.p = p
        self.q = q
        self.e = 65537 # Common choice for e
        self.anomalies = []


    def compute_n(self) -> int:
        return self.p * self.q

    def compute_phi(self) -> int:
        return (self.p - 1) * (self.q - 1)

    def compute_d(self) -> int:
        return pow(self.e, -1, self.compute_phi())

    def choose_e(self) -> int:
        """
        Required by RSA abstract base class.
        Returns the public exponent used by this implementation.
        """
        return self.e
    
    def log_anomaly(self, msg: str):
        self.anomalies.append(msg)


    def constant_time_pow(self, base: int, exponent: int, modulus: int) -> int:
        """
        Reduces timing variance but does NOT guarantee true constant-time
        execution in Python. Used for educational and anomaly-detection purposes.
        """        
        result = 1
        while exponent > 0:
            if exponent & 1:
                result = (result * base) % modulus
            base = (base * base) % modulus
            exponent >>= 1
        return result

    def encrypt(self, message: int) -> int:
        return pow(message, self.e, self.compute_n())


    def decrypt(self, encrypted_msg: int, d: int) -> int:
        try:
            decrypted = pow(encrypted_msg, d, self.compute_n())
            re_encrypted = pow(decrypted, self.e, self.compute_n())
        except Exception:
            self.log_anomaly("Decryption computation failure")
            raise
        if re_encrypted != encrypted_msg:
            self.log_anomaly("Decryption integrity mismatch")
            raise ValueError("Fault detected during decryption")

        return decrypted


    def signing(self, message: int, d: int) -> int:
        # Signing the message using private key (d, n)
        return pow(message, d, self.compute_n())

    def verifying(self, signature: int, e: int) -> int:
        # Verifying the signature using public key (e, n)
        return pow(signature, e, self.compute_n())
