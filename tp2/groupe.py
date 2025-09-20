import random
import math
import hashlib
import secrets

class Group(object):
    def __init__(self, l, e, N, p, poly=None, A=None,B=None):
        self.l = l
        self.e = e
        self.N = N
        self.p = p
        self.poly=poly
        self.A=A
        self.B=B
        if self.checkParameters() != True:
            raise Exception("Problem with parameters")

    def checkParameters(self):
        if (self.l == "F2^n" and self.e == 1 and self.poly is not None):
            return True
        if (self.l == "ZpAdditive" and self.e == 0) or (self.l == "ZpMultiplicative" and self.e == 1):
            return True
        #Lab 2
        if self.l == "ECConZp":
            if self.A is None or self.B is None or self.p is None:
                return False
            if not (isinstance(self.e, list) and self.e == [0, 0]):
                return False
            disc = (4 * pow(self.A % self.p, 3, self.p) + 27 * pow(self.B % self.p, 2, self.p)) % self.p
            return disc != 0

        return False

    def law(self, g1, g2):
        if self.l == "ZpAdditive":
            return (g1 + g2) % self.p
        if self.l == "ZpMultiplicative":
            return (g1 * g2) % self.p
        if self.l == "F2^n":
            p = 0
            a = g1 & ((1 << 8) - 1)
            b = g2 & ((1 << 8) - 1)
            while b != 0:
                if (b & 1):
                    p ^= a
                b >>= 1
                a <<= 1
                if a & (1 << 8):       
                    a ^= self.poly
            return p & ((1 << 8) - 1)
        if self.l == "ECConZp":
            p=self.p
            if g1 == [0, 0]:
                return g2
            if g2 == [0, 0]:
                return g1

            x1, y1 = g1
            x2, y2 = g2
  
            if (x1 - x2) % p == 0 and (y1 + y2) % p == 0:
                return [0, 0]

            mul = Group("ZpMultiplicative", 1, p - 1, p)

            if x1 == x2 and y1 == y2:
                if y1 % p == 0:
                    return [0, 0]  # tangente verticale
                num = (3 * (x1 * x1 % p) + self.A) % p
                den = (2 * y1) % p
                inv = mul.exp(den, -1)   
                m = (num * inv) % p
            else:
                dx = (x2 - x1) % p
                dy = (y2 - y1) % p
                if dx == 0:
                    return [0, 0]        # droite verticale
                inv = mul.exp(dx, -1)   
                m = (dy * inv) % p

            x3 = (m * m - x1 - x2) % p
            y3 = (m * (x1 - x3) - y1) % p
            return [x3, y3]

        return None


    def exp(self, g, k):
        if k == 0:
            return self.e
        if k == -1:
            if self.l == "ZpAdditive":
                return (-g) % self.p
            elif self.l == "ZpMultiplicative":
                return self.exp(g, self.N - 1)

        h0 = self.e
        h1 = g
        t = k.bit_length() - 1
        for i in range(t, -1, -1):
            ki = (k >> i) & 1
            if ki == 0:
                h1 = self.law(h0, h1)
                h0 = self.law(h0, h0)
            else:
                h0 = self.law(h0, h1)
                h1 = self.law(h1, h1)
        return h0
    # Lab 2
    def ecdsa_sign(self, m, sk, k=None):
        
        if self.l != "ECConZp":
            raise ValueError("ecdsa_sign: groupe non elliptique (ECConZp).")
        if self.g is None:
            raise ValueError("ecdsa_sign: générateur P manquant.")
        N = self.N
        if not (1 <= sk < N):
            raise ValueError("ecdsa_sign: clé privée hors domaine.")

        if isinstance(m, str):
            m = m.encode("utf-8")
        if not isinstance(m, (bytes, bytearray)):
            raise TypeError("ecdsa_sign: m doit être str ou bytes.")
        z = int.from_bytes(hashlib.sha256(m).digest(), "big") % N

        mulN = Group("ZpMultiplicative", 1, N - 1, N)

        while True:
            if k is None:
                k_used = secrets.randbelow(N - 1) + 1
            else:
                k_used = int(k) % N
                if k_used == 0:
                    k_used = 1
            K = self.exp(self.g, k_used)
            if K == [0, 0]:
                if k is not None:
                    raise RuntimeError("k fourni invalide (K = O).")
                continue

            t = K[0] % N
            if t == 0:
                if k is not None:
                    raise RuntimeError("k fourni invalide (t == 0).")
                continue

            k_inv = mulN.exp(k_used, -1)
            s = (k_inv * (z + (sk * t) % N)) % N
            if s == 0:
                if k is not None:
                    raise RuntimeError("k fourni invalide (s == 0).")
                continue

            return (t, s)

    def ecdsa_verif(self, m, sig, Q):
        
        if self.l != "ECConZp" or self.g is None:
            return False

        try:
            t, s = sig
        except Exception:
            return False

        N = self.N
        if not (isinstance(t, int) and isinstance(s, int)):
            return False
        if not (1 <= t < N and 1 <= s < N):
            return False

        if isinstance(m, str):
            m = m.encode("utf-8")
        if not isinstance(m, (bytes, bytearray)):
            return False
        z = int.from_bytes(hashlib.sha256(m).digest(), "big") % N

        mulN = Group("ZpMultiplicative", 1, N - 1, N)
        s_inv = mulN.exp(s, -1)

        u1 = (z * s_inv) % N
        u2 = (t * s_inv) % N
        U1 = self.exp(self.g, u1)   
        U2 = self.exp(Q,    u2)     
        R  = self.law(U1, U2)

        if R == [0, 0]:
            return False
        return (R[0] % N) == t

         
        
   
        


class SubGroup(Group):
    def __init__(self, l, e, N, p, g, poly=None,A=None,B=None):
        Group.__init__(self, l, e, N, p, poly,A=A,B=B)
        self.g = g
        
    def DLbyTrialMultiplication(self,h):
        h = h % self.p
        cur = self.e
        if cur == h:
            return 0
        for i in range(1, self.N):
            cur = self.law(cur, self.g)  
            if cur == h:
                return i
            
    def testDiffieHellman(self):
        a=random.randint(0,self.N)
        b=random.randint(0,self.N)
        A=self.exp(self.g,a)
        B=self.exp(self.g,b)
        if self.exp(A,b)==self.exp(B,a):
            return True
        return False
    def DiffieHellman(self,a,b,A,B,K):
        if A==self.exp(self.g,a) and K==self.exp(A,b)==self.exp(B,a):
            return True
        return False

    def DLbyBabyStepGiantStep(self, h):
        if self.l == "F2^n":
            h = h & ((1 << 8) - 1)

        N = self.N
        g = self.g

        m = int(math.ceil(math.sqrt(N)))

        table = {}
        value = self.e  
        i = 0
        while i < m:
            table[value] = i
            value = self.law(value, g) 
            i = i + 1
        exp_for_inv = (N - (m % N)) % N
        step = self.exp(g, exp_for_inv)
        gamma = h
        j = 0
        while j <= m:
            if gamma in table:
                i0 = table[gamma]
                candidate = j * m + i0
                if candidate < N:
                    return candidate
            gamma = self.law(gamma, step) 
            j = j + 1
        raise ValueError("DL non trouvé (peut-être h n'est pas dans <g>)")

    def ComputeDL(self, tau, h):
        if self.N <= tau:
            return self.DLbyTrialMultiplication(h)
        else:
            return self.DLbyBabyStepGiantStep(h)
    # THE LAB 2 
    
    def verify(self, p):
        if (self.l!="ECConZp"):
            return False
        if p==[0,0]:
            return True
        if not isinstance(p, list) or len(p) != 2:
            return False
        x, y = p
        if not (0 <= x < self.p and 0 <= y < self.p):
            return False
        lhs = (y * y) % self.p
        rhs = (pow(x, 3, self.p) + (self.A * x) % self.p + self.B) % self.p
        return lhs == rhs
        