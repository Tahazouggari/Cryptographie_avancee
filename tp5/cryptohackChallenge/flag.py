import numpy as np
import glob, sys

def load_traces(path):
    try:
        return np.load(path, allow_pickle=True)
    except:
        data = open(path).read()
        return np.array(eval(data))

def int_to_text(v):
    try:
        b = v.to_bytes((v.bit_length()+7)//8, 'big')
        s = b.lstrip(b'\x00').decode("utf-8")
        return s
    except:
        return None

def recover(traces):
    # moyenne de toutes les traces
    mean_trace = traces.mean(axis=0)
    # seuil 
    thresh = mean_trace.mean()
    bits = (mean_trace >= thresh).astype(int)

    # essayer normal et inversé
    for order in ["msb","lsb"]:
        if order == "lsb":
            bits = bits[::-1]
        bitstr = ''.join(str(b) for b in bits).lstrip("0")
        if bitstr == "":
            continue
        priv = int(bitstr, 2)
        text = int_to_text(priv)
        if text:
            print("Possible:", text)
            if "crypto{" in text:
                print("FLAG trouvé:", text)
                sys.exit(0)

if __name__ == "__main__":
    files = glob.glob("collected*") + glob.glob("traces*")
    if not files:
        print("Pas de fichier trouvé.")
        sys.exit(1)
    f = files[0]
    print("[*] Fichier:", f)
    traces = load_traces(f)
    traces = np.array(traces)
    print("[*] shape:", traces.shape)
    recover(traces)
    print("Pas trouvé de flag.")
