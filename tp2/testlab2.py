from groupe import Group 
from groupe import SubGroup  
from lab1_utils import affiche
import random
def test_partie1_lab2():
    with open("google.der", "rb") as f:
        PK = f.read()
    Pkx = int.from_bytes(PK[0xbf:0xdf], byteorder='big')  # 32 bytes
    Pky = int.from_bytes(PK[0xdf:0xff], byteorder='big')  # 32 bytes

    print("X =", hex(Pkx))
    print("Y =", hex(Pky))
    p = 2**256 - 2**224 + 2**192 + 2**96 - 1
    A = (-3) % p
    B = int("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b", 16)
    N = int("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16)
    P256 = SubGroup(
        l="ECConZp",
        e=[0, 0],
        N=N,
        p=p,
        g=None,
        A=A,
        B=B
    )
    print("Google key on P-256 ?", P256.verify([Pkx, Pky]))  # True attendu si tout est correct
    
def testLab2_part1():
    # Paramètres P-256 (FIPS 186-4)
    p = 2**256 - 2**224 + 2**192 + 2**96 - 1
    A = (-3) % p
    B = int("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b", 16)
    N = int("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16)
    Gx = int("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296", 16)
    Gy = int("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5", 16)

    P256 = SubGroup(
        l="ECConZp",
        e=[0, 0],
        N=N,
        p=p,
        g=[Gx, Gy],
        A=A,
        B=B
    )

    # Sanity checks
    assert P256.verify([Gx, Gy]), "G n'appartient pas à P-256 !"
    assert P256.law([Gx, Gy], [0, 0]) == [Gx, Gy], "G + O doit être G"

    # Test Diffie-Hellman (utilise exp + law EC)
    ok = P256.testDiffieHellman()
    print("testDiffieHellman on P-256:", ok)
    return ok
def testLab2_part2():
 
    p  = 2**256 - 2**224 + 2**192 + 2**96 - 1
    A  = (-3) % p
    B  = int("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b", 16)
    N  = int("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16)
    Gx = int("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296", 16)
    Gy = int("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5", 16)
    P256 = SubGroup(l="ECConZp", e=[0,0], N=N, p=p, g=[Gx, Gy], A=A, B=B)

    msg = "Example of ECDSA with P-256"
    h_hex = "a41a41a12a799548211c410c65d8133afde34d28bdd542e4b680cf2899c8a8c4"
    sk_hex = "c477f9f65c22cce20657faa5b2d1d8122336f851a508a1ed04e479c34985bf96"
    k_hex  = "7a1a7e52797fc8caaa435d2a4dace39158504bf204fbe19f14dbb427faee50ae"
    t_exp  = "2b42f576d07f4165ff65d1f3b1500f81e44c316f1f0b3ef57325b69aca46104f"
    s_exp  = "dc42c2122d6392cd3e3a993a89502a8198c1886fe69d262c4b329bdb6b63faf1"

    sk = int(sk_hex, 16)
    k  = int(k_hex, 16)
    Q = P256.exp([Gx, Gy], sk)
    t, s = P256.ecdsa_sign(msg, sk, k=k)
    
    print("t =", hex(t))
    print("s =", hex(s))
    print("t OK ?", hex(t) == "0x"+t_exp)
    print("s OK ?", hex(s) == "0x"+s_exp)

   
    ok = P256.ecdsa_verif(msg, (t, s), Q)
    print("verify =", ok)

   
    h = int(h_hex, 16) % N
    mulN = Group("ZpMultiplicative", 1, N - 1, N)
    s_inv = mulN.exp(s, -1)
    t1 = (h * s_inv) % N
    t2 = (t * s_inv) % N
    Q1 = P256.exp([Gx, Gy], t1)
    Q2 = P256.exp(Q, t2)
    print("t1 =", hex(t1))
    print("t2 =", hex(t2))
    print("Q1.x =", hex(Q1[0]))
    print("Q2.x =", hex(Q2[0]))

    # Valeurs attendues (énoncé)
    t1_exp = "b807bf3281dd13849958f444fd9aea808d074c2c48ee8382f6c47a435389a17e"
    t2_exp = "1777f73443a4d68c23d1fc4cb5f8b7f2554578ee87f04c253df44efd181c184c"
    Q1x_exp = "9e2c4384537e1872fb420057aac0f0afd3b44128eb8ad091a58a0adc342989f8"
    Q2x_exp = "f825bc60b347d1b3bde9f2c8d92ca3d55cd2f5e325c7d7cc50ed0452c68d82fe"

    print("t1 OK ?",  hex(t1)    == "0x"+t1_exp)
    print("t2 OK ?",  hex(t2)    == "0x"+t2_exp)
    print("Q1.x OK ?",hex(Q1[0]) == "0x"+Q1x_exp)
    print("Q2.x OK ?",hex(Q2[0]) == "0x"+Q2x_exp)


if __name__ == "__main__":
    test_partie1_lab2()
    testLab2_part1()
    testLab2_part2()
    
