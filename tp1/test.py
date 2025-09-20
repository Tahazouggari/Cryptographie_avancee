# test_lab1_part1.py
from groupe import Group 
from groupe import SubGroup  
from lab1_utils import affiche
import random

def testLab1_part1():
    # --- Partie initiale (tests avec p=23) ---
    g_add = Group("ZpAdditive", 0, 23, 23)
    val1 = g_add.exp(5, 7)
    print(f"In Z23 additive: {val1} (attendu 12)")

    g_mul = Group("ZpMultiplicative", 1, 22, 23)
    val2 = g_mul.exp(5, 7)
    print(f"In (Z23)* multiplicative: {val2} (attendu 17)")

    inv1 = g_add.exp(5, -1)
    print(f"Inverse of 5 in Z23 additive == {inv1} (attendu 18)")

    inv2 = g_mul.exp(5, -1)
    print(f"Inverse of 5 in (Z23)* multiplicative == {inv2} (attendu 14)")

    #(p = 809, g = 3) -
    print("\n=== Tests avec p=809, g=3 ===")

    g_add809 = SubGroup("ZpAdditive", 0, 809, 809, 3)
    i1 = random.randint(0, 809)  
    h1 = g_add809.exp(3, i1)     
    i1_rec = g_add809.DLbyTrialMultiplication(h1)
    print(f"[Additif Z809] i choisi = {i1}, h = {h1}, i retrouvé = {i1_rec}")

    g_mul809 = SubGroup("ZpMultiplicative", 1, 808, 809, 3)
    i2 = random.randint(0, 808) 
    h2 = g_mul809.exp(3, i2)
    i2_rec = g_mul809.DLbyTrialMultiplication(h2)
    print(f"[(Z809)* multiplicatif] i choisi = {i2}, h = {h2}, i retrouvé = {i2_rec}")

def testLab1_part2():
    # test de testDiffieHellman
    g=SubGroup("ZpAdditive", 0, 23, 23, 5)
    print(f"Le test Diffie-Hellman : {g.testDiffieHellman()}")

    #test de diffieHellman 
    print(f"DiffieHellman = {g.DiffieHellman(5,6,2,7,12)}")

     # ==== F256 défini par x^8 + x^4 + x^3 + x + 1 ====
    poly = 0x11B

    # Groupe multiplicatif (F256)* : e = 1, N = 255, p = 2, poly = 0x11B
    F256_mul = Group("F2^n", e=1, N=255, p=2, poly=poly)

    # 1) Vérifier 45 × 72 = 198
    a, b = 45, 72
    prod = F256_mul.law(a, b)
    print(f"45 × 72 in F256 = {prod} (expected 198)")
    print(f"45 = {affiche(45)}")
    print(f"72 = {affiche(72)}")
    print(f"198 = {affiche(198)}")
    print(f"computed = {affiche(prod)}\n")

    # 2) g = α + 1 (3) est un générateur (primitive) dans (F256)*
    g = 0x03
    SG = SubGroup("F2^n", e=1, N=255, p=2, g=g, poly=poly)

    # DL test : choisir i ∈ [1, 255], h = g^i, puis retrouver i
    i = random.randint(1, 255)
    h = SG.exp(g, i)
    i_rec = SG.DLbyTrialMultiplication(h)
    print(f"DL in (F256)* with g=α+1: i={i}, h={h} ({affiche(h)}), i_rec={i_rec}, ok={i_rec == i}")

    # 3) Diffie-Hellman dans (F256)*
    ok_dh = SG.testDiffieHellman()
    print(f"Diffie-Hellman test on (F256)* with g=α+1: {ok_dh}")

def test_partie5_computeDL_simple():
    poly = (1 << 8) | (1 << 4) | (1 << 3) | (1 << 1) | 1
    g = 3 
    SG = SubGroup("F2^n", e=1, N=255, p=2, g=g, poly=poly)
    i = random.randint(1, 255)
    h = SG.exp(g, i)
    i_rec = SG.ComputeDL(100, h)
    print(f"[Partie5] i={i}, h={h}, i_rec={i_rec}, ok={i == i_rec}")

if __name__ == "__main__":
    testLab1_part1()
    testLab1_part2()
    test_partie5_computeDL_simple()
    
