# tests_lab3.py
import nb
from rsa_backdoor import backdoorGeneration1, attack2, backdoorGeneration3, attack3
import cert_lab3 as C


def test_certificate(path_der):
    info = C.testLab3_part1(
        path_der,
        expected_sha384_hex="01c61c9f693846678ce029fa62663bae"
    )
    print("[CERT] TBS len:", info["tbs_len"])
    print("[CERT] OID:", info["oid_hex"], "(expect 2a8648ce3d040303 for ecdsa-with-SHA384)")
    print("[CERT] SHA-384:", info["sha384"][:64], "...")
    print("[CERT] r:", info["r"][:18], "..., s:", info["s"][:18], "...")
    if "ecdsa_ok" in info:
        print("[CERT] ECDSA verify with CA key:", info["ecdsa_ok"])


def _diag_topbits(label, N, k, e_att, N_att, true_p_hex):
    true_p  = int(true_p_hex, 16)
    r1_true = pow(true_p, e_att, N_att)

    hi = N >> k
    lo = N & ((1 << k) - 1)

    d_hi = int(hi) - int(r1_true)
    d_lo = int(lo) - int(r1_true)

    print(f"[{label}/DIAG] r1_true =", hex(r1_true))
    print(f"[{label}/DIAG] hi(N>>k) =", hex(hi), " delta =", d_hi)
    print(f"[{label}/DIAG] lo(N&mask)=", hex(lo), " delta =", d_lo)



def test_attack_vectors():
    # Attacker parameters from the assignment
    k     = 128
    Patt  = 0xd16aae70e26101f1
    Qatt  = 0xa95d0f6887fdc0df
    Natt  = 0x8a8b8d84a74298d7cfc668eaf62270ef
    eatt  = 0x442165b9174609bdc4aaf5a7dbc1b21b
    datt  = 0x61117b50aa37371dd96cb600cb84d33  

    N1 = 0x52ea4507837aa36599b03ae2f6b2eccf0babddce8ab0e6efd87c240a1f59305b
    ok1, p1 = attack2(N1, k, datt, Natt)
    print("[Attack2/First] OK:", ok1, "p:", hex(p1) if ok1 else None)
    if not ok1:
        _diag_topbits("Attack2/First", N1, k, eatt, Natt,
                      "0x8179b0c42e8e7b383c3b18b3d7f7bd43")
    N2 = 0x46ad24c657c55b0f6a5576d311203f11ce878b74f2f609208c68c40b2730e579
    ok2, p2 = attack2(N2, k, datt, Natt)
    print("[Attack2/Second] OK:", ok2, "p:", hex(p2) if ok2 else None)
    if not ok2:
        _diag_topbits("Attack2/Second", N2, k, eatt, Natt,
                      "0x81a48990e7a1c6655af016f2c4e7f46d")

    AES_key = b"KKKKKKKKKKKKKKKK"  
    N3 = 0x4ce3f46514de5001d6bdeb36f2f5587238e000e663f0e977443efa6b78c4f877
    ok3, p3 = attack3(N3, k, datt, Natt, AES_key)
    print("[Attack3/Third] OK:", ok3, "p:", hex(p3) if ok3 else None)

def main():
 
    test_attack_vectors()

if __name__ == "__main__":
    main()
