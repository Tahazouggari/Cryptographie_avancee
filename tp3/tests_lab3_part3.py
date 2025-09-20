# tests_lab3_part3.py
from groupe import SubGroup
import secrets

def make_x25519():

    p = (1 << 255) - 19
    A = 486662
 
    Gx = 9
    Gy = int("20ae19a1b8a086b4e01edd2c7748d14c923d4d7e6d7c61b229e9c5a27eced3d9", 16)
   
    N = (1 << 252) + int("14def9dea2f79cd65812631a5cf5d3ed", 16)
    return SubGroup("X25519", [0, 1], N, p=p, g=[Gx, Gy], A=A)

def euler_is_square(p, a):
    # Euler criterion over prime field
    if a % p == 0:  
        return True
    return pow(a, (p - 1) // 2, p) == 1

def main():
    G = make_x25519()
    p = G.p


    assert G.verify(G.g), "G not on X25519"
    invG = [G.g[0], (-G.g[1]) % p]
    assert G.law(G.g, invG) == G.e, "Inverse check failed: G + (-G) != O"
    print("[X25519] G and -G OK")


    assert G.testDiffieHellman(), "Generic DH failed on X25519"
    print("[X25519] testDiffieHellman OK (generic)")


    a_raw = secrets.randbits(255)
    b_raw = secrets.randbits(255)
    sa = G.clamp_scalar_25519(a_raw)
    sb = G.clamp_scalar_25519(b_raw)


    A = G.exp(G.g, sa)
    B = G.exp(G.g, sb)

    rhsA = (pow(A[0], 3, p) + (G.A * pow(A[0], 2, p)) + A[0]) % p
    rhsB = (pow(B[0], 3, p) + (G.A * pow(B[0], 2, p)) + B[0]) % p
    assert euler_is_square(p, rhsA), "Alice public x not on curve (Euler)"
    assert euler_is_square(p, rhsB), "Bob public x not on curve (Euler)"
    print("[X25519] Euler criterion OK for public x-coordinates")

    A_pub = G.reverse_bytes_25519(A[0])
    B_pub = G.reverse_bytes_25519(B[0])
    print("[X25519] A_pub (LE x):", hex(A_pub))
    print("[X25519] B_pub (LE x):", hex(B_pub))

    Sa = G.exp(B, sa)
    Sb = G.exp(A, sb)
    Sa_key = G.reverse_bytes_25519(Sa[0])
    Sb_key = G.reverse_bytes_25519(Sb[0])
    print("[X25519] Shared keys (LE):", hex(Sa_key), hex(Sb_key))
    assert Sa_key == Sb_key, "Shared key mismatch"
    print("X25519 Part 3: OK")

if __name__ == "__main__":
    main()
