# cert_lab3.py
import hashlib
from groupe import Group, SubGroup

def _read_len(buf, i):
    first = buf[i]
    i += 1
    if first < 0x80:
        return first, i, 1
    nbytes = first & 0x7F
    val = 0
    for _ in range(nbytes):
        val = (val << 8) | buf[i]
        i += 1
    return val, i, 1 + nbytes

def parse_x509_top(buf):

    i = 0
    assert buf[i] == 0x30, "Top-level must be SEQUENCE"
    i += 1
    L, j, hdr_len = _read_len(buf, i)
    seq_start = 0
    return (L, seq_start, 1 + hdr_len), j  

def extract_tbs_certificate(buf):
    (Ltop, _, _), i = parse_x509_top(buf)
    start = i - 0  
    assert buf[i] == 0x30 or buf[i] == 0xA0 or True 
    tbs_tag = buf[i]; assert tbs_tag == 0x30, "TBSCertificate must be SEQUENCE"
    i2 = i + 1
    Ltbs, j2, len_bytes = _read_len(buf, i2)
    tbs_start = i              
    tbs_end   = j2 + Ltbs      
    return tbs_start, tbs_end
def find_signature_algo_and_value(buf):
    (_, _, _), i = parse_x509_top(buf)
    assert buf[i] == 0x30
    i += 1
    Ltbs, after_len, _ = _read_len(buf, i)
    i = after_len + Ltbs  
    assert buf[i] == 0x30
    i += 1
    Lalg, alg_after_len, _ = _read_len(buf, i) 
    j = alg_after_len
    assert buf[j] == 0x06
    j += 1
    loid, j2, _ = _read_len(buf, j)
    oid_bytes = bytes(buf[j2:j2+loid])

    i = alg_after_len + Lalg

    assert buf[i] == 0x03
    i += 1
    Lbit, bit_after_len, _ = _read_len(buf, i)
 
    unused = buf[bit_after_len]
    j = bit_after_len + 1
    assert unused == 0


    assert buf[j] == 0x30
    j += 1
    Lsigseq, k, _ = _read_len(buf, j)

    assert buf[k] == 0x02
    k += 1
    Lr, k2, _ = _read_len(buf, k)
    r_bytes = bytes(buf[k2:k2+Lr])
    k = k2 + Lr

    assert buf[k] == 0x02
    k += 1
    Ls, k2, _ = _read_len(buf, k)
    s_bytes = bytes(buf[k2:k2+Ls])

    def _int_from_der(b):
        while len(b) > 0 and b[0] == 0:
            b = b[1:]
        out = 0
        for v in b:
            out = (out << 8) | v
        return out

    r = _int_from_der(r_bytes)
    s = _int_from_der(s_bytes)
    return oid_bytes, r, s

P384 = {
    "p":  int("fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff", 16),
    "a":  int("fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000fffffffc", 16),
    "b":  int("b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef", 16),
    "gx": int("aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7", 16),
    "gy": int("3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f", 16),
    "n":  int("ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973", 16),
    "h":  1,
}


def ecdsa_verify_raw(group, z, sig, Q):
    try:
        t, s = sig
    except Exception:
        return False

    N = group.N
    if not (isinstance(t, int) and isinstance(s, int)):
        return False
    if not (1 <= t < N and 1 <= s < N):
        return False

    # s^{-1} mod N
    mulN = Group("ZpMultiplicative", 1, N - 1, N)
    try:
        s_inv = mulN.exp(s, -1)
    except Exception:
        return False

    u1 = (z * s_inv) % N
    u2 = (t * s_inv) % N

    U1 = group.exp(group.g, u1)
    U2 = group.exp(Q, u2)
    R  = group.law(U1, U2)
    if not isinstance(R, list) or len(R) != 2:
        return False
    if R == [0, 0]:
        return False

    return (R[0] % N) == t


def make_p384_group():
    return SubGroup(
        l="ECConZp",
        e=[0, 0],
        N=P384["n"],
        p=P384["p"],
        g=[P384["gx"], P384["gy"]],
        A=P384["a"],
        B=P384["b"],
    )

def sha384_int(m_bytes, N):
    return int.from_bytes(hashlib.sha384(m_bytes).digest(), "big") % N

def testLab3_part1(path_der, expected_sha384_hex=None, ca_pubkey_xy=None):
    """
    - Read DER
    - Extract TBSCertificate bytes and compute SHA-384
    - Parse signature r,s and the signatureAlgorithm OID
    - If ca_pubkey_xy is given (Qx,Qy on P-384), verify ECDSA with SHA-384.
    Returns dict with info.
    """
    with open(path_der, "rb") as f:
        buf = f.read()
    bb = list(buf)

    tbs_start, tbs_end = extract_tbs_certificate(bb)
    tbs = buf[tbs_start:tbs_end]
    group = make_p384_group()
    z = sha384_int(tbs, group.N)
    oid_bytes, r, s = find_signature_algo_and_value(bb)

    info = {
        "tbs_len": len(tbs),
        "sha384": hashlib.sha384(tbs).hexdigest(),
        "oid_hex": oid_bytes.hex(), 
        "r": hex(r),
        "s": hex(s),
    }

    if expected_sha384_hex is not None:
        info["sha384_matches"] = (info["sha384"].startswith(expected_sha384_hex.lower()))

    if ca_pubkey_xy is not None:
        Q = [ca_pubkey_xy[0], ca_pubkey_xy[1]]
        ok = ecdsa_verify_raw(group, z, (r, s), Q)
        info["ecdsa_ok"] = bool(ok)

    return info
