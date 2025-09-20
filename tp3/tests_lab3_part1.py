# tests_lab3_part1.py

import cert_lab3 as C

def main():

    ca_Qx_hex = (
        "d9f19e4687f8217160a826eba3fab9eada1db912a7d426d95114b1617c7596bf"
        "220b391fd5bed10a46aa2d3c4a09842e"
    )
    ca_Qy_hex = (
        "be409555e91940376675ed324e770449f8707bc318e7cef77110feac74d800d4"
        "ed6d1c731633109c3ab2ea6c62f4bdb8"
    )

    ca_Qx = int(ca_Qx_hex, 16)
    ca_Qy = int(ca_Qy_hex, 16)

    expected_sha384_prefix = "01c61c9f693846678ce029fa62663bae"

    try:
        info = C.testLab3_part1(
            "wikipedia.der",
            expected_sha384_hex=expected_sha384_prefix,
            ca_pubkey_xy=(ca_Qx, ca_Qy)
        )
    except IOError as e:
        print("[ERROR] Could not open wikipedia.der:", e)
        return
    except Exception as e:
        print("[ERROR] testLab3_part1 failed:", e)
        return
    print("[CERT] TBS len: " + str(info.get("tbs_len")))
    print("[CERT] OID: " + str(info.get("oid_hex")))
    print("[CERT] SHA-384: " + str(info.get("sha384")))
    print("[CERT] r: " + str(info.get("r")))
    print("[CERT] s: " + str(info.get("s")))
    if "sha384_matches" in info:
        print("[CERT] SHA-384 prefix matches expected: " + str(info["sha384_matches"]))

if __name__ == "__main__":
    main()
