# nb.py
import secrets
from Crypto.Util import number as _nb
from Crypto.Cipher import AES
long_to_bytes  = _nb.long_to_bytes
bytes_to_long  = _nb.bytes_to_long
getStrongPrime = _nb.getStrongPrime  

def isPrime(n, rounds=40):
    """Deterministic for typical lab sizes if rounds is high."""
    if n < 2:
        return False
    small = [2,3,5,7,11,13,17,19,23,29]
    for p in small:
        if n == p:
            return True
        if n % p == 0:
            return n == p
    # Miller-Rabin
    d = n - 1
    s = 0
    while d % 2 == 0:
        s += 1
        d //= 2
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for __ in range(s - 1):
            x = (x * x) % n
            if x == n - 1:
                break
        else:
            return False
    return True

def getPrime(k):
    """Generate a k-bit prime."""
    while True:
        cand = secrets.randbits(k) | (1 << (k-1)) | 1
        if isPrime(cand):
            return cand

# Simple AES-ECB PRF on {0,1}^k where k multiple of 8
def aes_prf_bytes(key16, data_bytes):
    """Return AES-ECB(key16, data_bytes) of length 16 bytes (data_bytes must be 16B)."""
    cipher = AES.new(key16, AES.MODE_ECB)
    return cipher.encrypt(data_bytes)
