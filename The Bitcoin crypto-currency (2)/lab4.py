from json import load
import struct
import hashlib
import json
import binascii

from json import load
import requests, hashlib
from hashlib import new as hashlib_new


def reverseBytes(data):
    data = bytearray(data)
    data.reverse()
    return data

def _flip_endian(hexstr: str) -> str:
    return bytes.fromhex(hexstr)[::-1].hex()

def _sha256d(b: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()




def recoverData(filename):
    with open(filename, "r", encoding="utf-8") as f:
        data = load(f)

    data = data["data"]
    block_id = list(data.keys())[0]

    rawblock = data[block_id]["raw_block"]

    header_hex = rawblock[:160]   # 80 bytes
    nb_tx      = rawblock[160:162]  # "02"


    tx1_raw = rawblock[162:162+268]

    tx2_raw = rawblock[162+268:]

    return block_id, header_hex, [tx1_raw, tx2_raw]

import struct

def recoverDataFromHeader(header_hex):
    header_bytes = bytes.fromhex(header_hex)
    if len(header_bytes) != 80:
        raise ValueError("Header must be 80 bytes")

    blockVersion    = struct.unpack("<I", header_bytes[0:4])[0]
    idPreviousBlock = header_bytes[4:36][::-1].hex()
    merkleRoot      = header_bytes[36:68][::-1].hex()
    timestamp       = struct.unpack("<I", header_bytes[68:72])[0]
    bits            = header_bytes[72:76].hex()
    nonce           = struct.unpack("<I", header_bytes[76:80])[0]

    return (blockVersion, idPreviousBlock, merkleRoot, timestamp, bits, nonce)



def checkIdBlock(block_id, header_hex):
    """Vérifie que SHA256d(header) == block_id (avec inversion d’octets)."""
    header_bytes = bytes.fromhex(header_hex)
    h = hashlib.sha256(header_bytes).digest()
    h2 = hashlib.sha256(h).digest()
    hash_hex = reverseBytes(h2).hex()
    return hash_hex == block_id


def checkMerkleTree_57043(merkle_root, txid1, txid2):
  
    
    tx1_le = bytes.fromhex(_flip_endian(txid1))
    tx2_le = bytes.fromhex(_flip_endian(txid2))
    h = _sha256d(tx1_le + tx2_le)

    calc_merkle = reverseBytes(h).hex()

    return merkle_root == calc_merkle



def printRawBlockParts(filename):
    with open(filename, "r", encoding="utf-8") as f:
        data = json.load(f)

    block_id = list(data["data"].keys())[0]
    decoded  = data["data"][block_id]["decoded_raw_block"]

    raw_block = data["data"][block_id]["raw_block"]

    header = raw_block[:160]   # 80 octets = 160 caractères hex
    nb_tx  = raw_block[160:162]  # 1 octet = "02"
    
    txs = decoded["tx"]
    tx1 = txs[0]
    tx2 = txs[1]

    print("Header       :", header)
    print("Nb tx        :", nb_tx)
    print("Tx1 (mining) :", tx1)
    print("Tx2 (pizza)  :", tx2)

 
    rebuilt = header + nb_tx + tx1 + tx2
    print("Reconstruction OK ?", rebuilt == raw_block)
    


def checkIdTransaction(txid: str, raw_tx: str) -> bool:
    
    raw_bytes = bytes.fromhex(raw_tx)
    h = hashlib.sha256(raw_bytes).digest()
    h2 = hashlib.sha256(h).digest()
    calc_txid = reverseBytes(h2).hex()  # conversion en big endian

    return calc_txid == txid




# paramètres secp256k1
p  = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
a  = 0
b  = 7
Gx = 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798
Gy = 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8
n  = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

# outils math
def fetch_sigscript(txid):
    url = "https://api.blockchair.com/bitcoin/raw/transaction/" + txid
    r = requests.get(url)
    tx_data = r.json()["data"][txid]["decoded_raw_transaction"]
    return tx_data["vin"][0]["scriptSig"]["hex"]


def inv_mod(k, p):
    return pow(k, -1, p)

def ec_add(P, Q):
    if P is None: return Q
    if Q is None: return P
    (x1, y1), (x2, y2) = P, Q
    if x1 == x2 and (y1 + y2) % p == 0:
        return None
    if P == Q:
        l = (3*x1*x1) * inv_mod(2*y1, p) % p
    else:
        l = (y2 - y1) * inv_mod(x2 - x1, p) % p
    x3 = (l*l - x1 - x2) % p
    y3 = (l*(x1 - x3) - y1) % p
    return (x3, y3)

def ec_mul(k, P):
    R = None
    while k > 0:
        if k & 1: R = ec_add(R, P)
        P = ec_add(P, P)
        k >>= 1
    return R

def sha256d(b: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()



# fonction test 

def checkHeader():
    block_id, header, txs = recoverData("block_57043.json")
    print("Block identifier:", block_id)

    blockVersion, prev, merkle, ts, bits, nonce = recoverDataFromHeader(header)

    print("Block version:", blockVersion)
    print("Previous block:", prev)
    print("Merkle root:", merkle)
    print("Timestamp:", ts)
    print("Bits:", bits)
    print("Nonce:", nonce)

    

    is_valid_id = checkIdBlock(block_id, header)
    print("Block ID matches header hash (SHA256d)?", is_valid_id)
    
    
    

    tx1 = "bd9075d78e65a98fb054cb33cf0ecf14e3e7f8b3150231df8680919a79ac8fe5"
    tx2 = "a1075db55d416d3ca199f55b6084e2115b9345e16c5cf302fc80e9d5fbf5d48d"
    
    print("merkel root is ? " ,checkMerkleTree_57043(merkle,tx1,tx2))
    
    printRawBlockParts("block_57043.json")
    
    txid = "cca7507897abc89628f450e8b1e0c6fca4ec3f7b34cccf55f3f531c659ff4d79"
    sigscript = fetch_sigscript(txid)
    print("Sigscript length:", len(sigscript)//2, "bytes")
    print("Sigscript:", sigscript)
    
    print("Block identifier:", block_id)
    print("Header (80 bytes):", header)
    sigscript = fetch_sigscript(txid)
    print("Sigscript length:", len(sigscript)//2, "bytes")
    print("Sigscript:", sigscript)


    return block_id, header, txs


if __name__ == "__main__":
    checkHeader()
