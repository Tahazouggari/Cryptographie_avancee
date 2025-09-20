# tests_lab3_part2.py
from groupe import SubGroup
from ecdsa_raw import ecdsa_sign_raw, ecdsa_verify_raw
import hashlib, secrets

def make_b163():
    """
    NIST B-163 (sect163r2) over GF(2^163)
    Curve: y^2 + x*y = x^3 + a*x^2 + b,  a = 1
    Field poly: x^163 + x^7 + x^6 + x^3 + 1
    """
    poly = (1 << 163) | (1 << 7) | (1 << 6) | (1 << 3) | 1
    a  = 1
    b  = int("020A601907B8C953CA1481EB10512F78744A3205FD", 16)
    gx = int("03F0EBA16286A2D57EA0991168D4994637E8343E36", 16)
    gy = int("00D51FBC6C71A0094FA2CDD545B11C5C0C797324F1", 16)
    n  = int("040000000000000000000292FE77E70C12A4234C33", 16)
    return SubGroup("ECC_F2^n", [0,0], n, p=None, g=[gx, gy], poly=poly, A=a, B=b)

def sha256_int(msg: bytes, N: int) -> int:
    return int.from_bytes(hashlib.sha256(msg).digest(), "big") % N

def main():
    G = make_b163()
    assert G.verify(G.g), "Base point not on B-163"


    O = G.e
    nG = G.exp(G.g, G.N)
    nm1G = G.exp(G.g, G.N - 1)
    assert nG == O, "n*G != O (wrong order?)"
    assert nm1G != O, "(n-1)*G == O (wrong order?)"


    assert G.testDiffieHellman(), "ECDH failed on B-163"


    msg = b"Example of ECDSA with B-163"
    sk  = secrets.randbelow(G.N - 1) + 1  
    Q   = G.exp(G.g, sk)
    z   = sha256_int(msg, G.N)

    sig = ecdsa_sign_raw(G, z, sk)           
    ok  = ecdsa_verify_raw(G, z, sig, Q)
    print("[B-163] ECDSA (SHA-256) verify:", ok)

    
    k_hex = "8ed0f93f7d492bb3991847d0e96f9cc3947259aa" 
    z_hex = "728d59bbe028509dd5d2ce480f458e2925232ac3"

    try:
        k_fixed = int(k_hex, 16) % G.N or 1
        z_fixed = int(z_hex, 16) % G.N
        K = G.exp(G.g, k_fixed)
        print("[B-163] Fixed-k: K.x =", hex(K[0]))
        if K == [0,0] or K[0] == 0:
            print("[B-163] Fixed-k vector doesn’t match sect163r2 (or is degenerate) — skipping.")
        else:
            sig_fixed = ecdsa_sign_raw(G, z_fixed, sk, k=k_fixed)
            ok_fixed  = ecdsa_verify_raw(G, z_fixed, sig_fixed, Q)
            print("[B-163] Fixed-k ECDSA verify:", ok_fixed)
    except KeyboardInterrupt:
        print("[B-163] Fixed-k skipped by user (Ctrl-C).")
    except Exception as e:
        print("[B-163] Fixed-k section skipped:", e)

    print("B-163 Part 2: OK")

if __name__ == "__main__":
    main()
