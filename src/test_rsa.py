import math
from rsa_impl import RSAImpl

# Large primes
p = 176795623043874759118192399760658602667051615980463989860849252964180450776090092501006437030326755460540271749394736228087951471254364051610784744681471205314076938138547609082085180321894333485426774388855644613160909534887885043321256280453775325673352743993214230338768224250350100936682178281382047145853
q = 107287096382970588718749904116983573161997065832995219643614599324194190675061520389154724055980580785800840974743373849116149830642298883639187467814481366596348832154059826527444778393402412369122761389088674214456251321220369599509108282812266236484681116254388813096053749152605765601602480992682947850837

rsa = RSAImpl(p, q)

print("=== Basic RSA correctness test ===")

# Message
message = 98765432123456789 % rsa.compute_n()
assert math.gcd(message, rsa.compute_n()) == 1

# Signature message
m_signature = 111111111111111111111111111111111111111111111111111111111111111111111111

# Key generation
d = rsa.compute_d()

# Encryption / Decryption
encrypted = rsa.encrypt(message)
decrypted = rsa.decrypt(encrypted, d)

assert decrypted == (message % rsa.compute_n()), "Decryption failed!"
print("Encryption / Decryption OK")

# Signing / Verification
signature = rsa.signing(m_signature, d)
verified = rsa.verifying(signature, rsa.e)

assert verified == m_signature, "Signature verification failed!"
print("Signing / Verification OK")

print("Basic RSA tests passed.")

print("\n=== Fraud Test 1: Tampered ciphertext ===")

tampered_cipher = encrypted + 1  # simulate manipulation

try:
    rsa.decrypt(tampered_cipher, d)
except ValueError:
    print("Tampering detected successfully")

print("Logged anomalies:", rsa.anomalies)

print("\n=== Fraud Test 2: Repeated abnormal attempts ===")

for i in range(3):
    try:
        rsa.decrypt(encrypted + 100 + i, d)
    except ValueError:
        pass

print("All recorded anomalies:")
for a in rsa.anomalies:
    print("-", a)

print("\n=== Fraud Test 3: Wrong private key ===")

fake_d = d + 99999

try:
    rsa.decrypt(encrypted, fake_d)
except ValueError:
    print("Wrong key usage detected")

print("\n=== Fraud Test 4: Simulated fault injection ===")

try:
    # simulate corrupted internal state
    rsa.e = rsa.e + 2
    rsa.decrypt(encrypted, d)
except ValueError:
    print("Fault injection detected")

print("Anomalies after fault injection:")
for a in rsa.anomalies:
    print("-", a)
    
print("\nAll tests completed.")