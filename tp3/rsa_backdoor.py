# rsa_backdoor.py
# Backdoored RSA key generations + attacks (Supplement / Part 3)
import secrets
import nb
from Crypto.Cipher import AES





def _prev_prime_leq(x: int) -> int:
    if x % 2 == 0:
        x -= 1
    while x >= 3 and not nb.isPrime(x):
        x -= 2
    return x

def _next_prime_geq(x: int) -> int:
    if x <= 2:
        return 2
    if x % 2 == 0:
        x += 1
    while not nb.isPrime(x):
        x += 2
    return x

def _rand_kbit_int(k: int) -> int:
    x = secrets.randbits(k)
    x |= (1 << (k - 1))  # set top bit
    x |= 1               # odd
    return x

def _rand_kbit_prime(k: int) -> int:
    while True:
        cand = _rand_kbit_int(k)
        if nb.isPrime(cand):
            return cand

def _egcd(a: int, b: int):
    if b == 0:
        return (a, 1, 0)
    g, x1, y1 = _egcd(b, a % b)
    return (g, y1, x1 - (a // b) * y1)

def _invmod(a: int, m: int) -> int:
    g, x, _ = _egcd(a, m)
    if g != 1:
        raise ValueError("No inverse")
    return x % m

def _neighbors(r1_base: int, span: int = 1<<16):
    start = max(1, r1_base - span)
    end   = r1_base + span
    return range(start, end + 1)





def backdoorGeneration1(N_att: int, e_att: int, k: int):
    while True:
        p = _rand_kbit_prime(k)
        if p < N_att:
            break

    r1 = pow(p, e_att, N_att)

    r2 = secrets.randbits(k)
    R  = (r1 << k) | r2
    q0 = R // p
    if q0 < 3:
        q0 = 3
    q  = _prev_prime_leq(q0)
    if q < (1 << (k - 1)):
        q = _next_prime_geq(R // p)

    N = p * q
    phi = (p - 1) * (q - 1)
    e   = 0x10001
    if phi % 2 == 0 and e % 2 == 0:
        e = 3
    while True:
        try:
            d = _invmod(e, phi)
            break
        except ValueError:
            e = _next_prime_geq(e + 2)

    return {
        "p": p, "q": q, "N": N, "e": e, "d": d,
        "r1": r1, "r2": r2
    }

def attack2(N: int, k: int, d_att: int, N_att: int):
    hi = N >> k
    lo = N & ((1 << k) - 1)
    def try_base(base):
        for cand_r1 in _neighbors(base, span=1 << 16):
            p = pow(cand_r1, d_att, N_att)
            if p > 1 and N % p == 0:
                return True, p
        p = pow(base + 1, d_att, N_att)
        if p > 1 and N % p == 0:
            return True, p
        return False, None

    ok, p = try_base(hi)
    if ok:
        return ok, p
    ok, p = try_base(lo)
    if ok:
        return ok, p

    return False, None





_FIXED_AES_KEY = b"KKKKKKKKKKKKKKKK"

def _aes_prf_16(key: bytes, x_int: int) -> int:
    """AES-ECB PRF on 16 bytes: r = AES_K( long_to_bytes(x,16) ) -> int."""
    cipher = AES.new(key, AES.MODE_ECB)
    bx = nb.long_to_bytes(x_int, 16)
    return nb.bytes_to_long(cipher.encrypt(bx))

def _aes_inv_16(key: bytes, r_int: int) -> int:
    """Inverse of _aes_prf_16 for 16-byte block (we only use AES-ECB)."""
    cipher = AES.new(key, AES.MODE_ECB)
    br = nb.long_to_bytes(r_int, 16)
    return nb.bytes_to_long(cipher.decrypt(br))

def backdoorGeneration3(N_att: int, e_att: int, k: int, AES_key_16: bytes = _FIXED_AES_KEY):
    while True:
        p = _rand_kbit_prime(k)
        r = _aes_prf_16(AES_key_16, p)
        if r < N_att:
            break
    r1 = pow(r, e_att, N_att)

    r2 = secrets.randbits(k)
    R  = (r1 << k) | r2
    q0 = R // p
    if q0 < 3:
        q0 = 3
    q  = _prev_prime_leq(q0)
    if q < (1 << (k - 1)):
        q = _next_prime_geq(R // p)

    N = p * q

    phi = (p - 1) * (q - 1)
    e   = 0x10001
    if phi % 2 == 0 and e % 2 == 0:
        e = 3
    while True:
        try:
            d = _invmod(e, phi)
            break
        except ValueError:
            e = _next_prime_geq(e + 2)

    return {
        "p": p, "q": q, "N": N, "e": e, "d": d,
        "r": r, "r1": r1, "r2": r2, "AES_key": AES_key_16
    }



_FIXED_AES_KEY = b"KKKKKKKKKKKKKKKK"

def attack3(N: int, k: int, d_att: int, N_att: int, AES_key_16: bytes = _FIXED_AES_KEY):
    base_r1 = N >> k
    cipher = AES.new(AES_key_16, AES.MODE_ECB)

    for cand_r1 in _neighbors(base_r1, span=1<<16):
        r = pow(cand_r1, d_att, N_att)
        p_bytes = cipher.decrypt(nb.long_to_bytes(r, 16))  # AES^{-1}(r)
        p = nb.bytes_to_long(p_bytes)
        if p > 1 and N % p == 0:
            return True, p

    r = pow(base_r1 + 1, d_att, N_att)
    p = nb.bytes_to_long(cipher.decrypt(nb.long_to_bytes(r, 16)))
    if p > 1 and N % p == 0:
        return True, p

    return False, None

