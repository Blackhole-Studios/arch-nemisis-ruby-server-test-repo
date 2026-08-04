import sympy
import random
import math

BITS = 25 # p and q size, giving ~48-bit n

def generate_keypair():
    # Generate two different 128-bit primes
    p = sympy.randprime(2**(BITS-1), 2**BITS)
    q = sympy.randprime(2**(BITS-1), 2**BITS)

    while p == q:
        q = sympy.randprime(2**(BITS-1), 2**BITS)

    n = p * q
    phi = (p - 1) * (q - 1)

    # Common RSA public exponent
    e = 65537

    # Make sure e works
    if math.gcd(e, phi) != 1:
        return generate_keypair()

    # Private exponent
    d = pow(e, -1, phi)

    public_key = {
        "n": n,
        "e": e
    }

    private_key = {
        "n": n,
        "d": d
    }

    return public_key, private_key


public, private = generate_keypair()

print("PUBLIC KEY")
print("n =", public["n"])
print("e =", public["e"])

print("\nPRIVATE KEY")
print("n =", private["n"])
print("d =", private["d"])
print(2*public["n"])
if 2*public["n"] < 9007199254740992:
    print("\n2 * n is less than 94 M, which should work.") 