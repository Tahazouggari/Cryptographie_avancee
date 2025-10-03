#!/usr/bin/env python3
import sys, os
import numpy as np
from sbox_aes import sbox 


HW = np.unpackbits(np.arange(256, dtype=np.uint8)[:, None], axis=1).sum(axis=1).astype(np.uint8)

def corr_vec_vs_matrix(v, M):
    v = v.astype(np.float64)
    M = M.astype(np.float64)
    v -= v.mean()
    M -= M.mean(axis=0)
    num = (v[:, None] * M).sum(axis=0)
    den = np.sqrt((v * v).sum() * (M * M).sum(axis=0))
    r = np.divide(num, den, out=np.zeros_like(num), where=den != 0)
    return r

def attack_byte(traces, Pj):
    maxcorr = np.zeros(256, dtype=np.float64)
    for k in range(256):
        hw = HW[np.take(sbox, np.bitwise_xor(Pj, k))]
        maxcorr[k] = np.abs(corr_vec_vs_matrix(hw, traces)).max()
    return int(np.argmax(maxcorr)), maxcorr

def recover_key(traces, plains):
    N, T = traces.shape
    if plains.shape != (N, 16):
        raise ValueError("plaintext.npy must be shape (N,16) with same N as traces")
    key = np.zeros(16, dtype=np.uint8)
    for i in range(16):
        k, _ = attack_byte(traces, plains[:, i].astype(np.uint8))
        key[i] = k
        print(f"[CPA] byte {i:02d}: 0x{k:02x}")
    return key

def main():
    traces_path = sys.argv[1] if len(sys.argv) > 1 else "traces.npy"
    plains_path = sys.argv[2] if len(sys.argv) > 2 else "plaintext.npy"
    if not os.path.isfile(traces_path) or not os.path.isfile(plains_path):
        print("Usage: python3 CPAattack.py [traces.npy] [plaintext.npy]")
        sys.exit(1)

    traces = np.load(traces_path)         # shape (N, T)
    plains = np.load(plains_path)         # shape (N, 16) uint8
    print(f"Loaded traces {traces.shape}, plaintext {plains.shape}")

    key = recover_key(traces, plains)
    print("\nRecovered key bytes:", [f"0x{b:02x}" for b in key])
    print("Recovered key (hex):", "".join(f"{b:02x}" for b in key))

if __name__ == "__main__":
    main()
