# ecdsa_raw.py
from groupe import Group

def ecdsa_sign_raw(group, z, sk, k=None):
    """
    ECDSA sign using a precomputed integer hash z (mod N).
    Works for both ECConZp and ECC_F2^n groups.
    """
    if group.l not in ("ECConZp", "ECC_F2^n"):
        raise ValueError("ecdsa_sign_raw: group must be EC.")
    if group.g is None:
        raise ValueError("ecdsa_sign_raw: generator missing")
    N = group.N
    if not (1 <= sk < N):
        raise ValueError("ecdsa_sign_raw: invalid private key")
    z = z % N

    mulN = Group("ZpMultiplicative", 1, N - 1, N)
    import secrets
    while True:
        k_used = (secrets.randbelow(N - 1) + 1) if k is None else (int(k) % N or 1)
        K = group.exp(group.g, k_used)
        if K == [0,0]:
            continue
        t = K[0] % N
        if t == 0:
            continue
        k_inv = mulN.exp(k_used, -1)
        s = (k_inv * (z + (sk * t) % N)) % N
        if s == 0:
            continue
        return (t, s)

def ecdsa_verify_raw(group, z, sig, Q):
    """
    ECDSA verify with precomputed integer hash z (mod N).
    """
    if group.l not in ("ECConZp", "ECC_F2^n") or group.g is None:
        return False
    try:
        t, s = sig
    except Exception:
        return False
    N = group.N
    if not (1 <= t < N and 1 <= s < N):
        return False
    z = z % N
    mulN = Group("ZpMultiplicative", 1, N - 1, N)
    try:
        s_inv = mulN.exp(s, -1)  # Modular inverse of s
    except ValueError:
        return False  
    u1 = (z * s_inv) % N
    u2 = (t * s_inv) % N
  
    R = group.law(group.exp(group.g, u1), group.exp(Q, u2))
    if R == [0, 0]:  
        return False
    
    R_x_mod_N = R[0] % N
    return R_x_mod_N == t  