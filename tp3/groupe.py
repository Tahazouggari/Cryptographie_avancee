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
  
        if self.l == "ECConZp":
            if self.A is None or self.B is None or self.p is None:
                return False
            if not (isinstance(self.e, list) and self.e == [0, 0]):
                return False
            disc = (4 * pow(self.A % self.p, 3, self.p) + 27 * pow(self.B % self.p, 2, self.p)) % self.p
            return disc != 0
        if self.l == "ECC_F2^n":
            if self.A is None or self.B is None or self.poly is None:
                return False
            if not (isinstance(self.e, list) and self.e == [0, 0]):
                return False
            return True
        if self.l == "X25519":
            if self.A is None or self.p is None:
                return False
            if not (isinstance(self.e, list) and self.e == [0, 1]):
                return False
        return True



    def law(self, g1, g2):
        if self.l == "ZpAdditive":
            return (g1 + g2) % self.p
        if self.l == "ZpMultiplicative":
            return (g1 * g2) % self.p
        if self.l == "F2^n":
            # (your existing 8-bit example)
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
            ...
        if self.l == "ECC_F2^n":
            return self._ec_bin_add(g1, g2)
        if self.l == "X25519":
            p = self.p
            A = self.A
            O = [0, 1]
            if g1 == O: return g2
            if g2 == O: return g1

            x1, y1 = g1
            x2, y2 = g2

            if x1 == x2 and (y1 + y2) % p == 0:
                return O

            mul = Group("ZpMultiplicative", 1, p - 1, p)

            if x1 == x2 and y1 == y2:
        
                if y1 % p == 0:
                    return O
                num = (3 * pow(x1, 2, p) + (2 * A * x1) + 1) % p
                den = (2 * y1) % p
                lam = (num * mul.exp(den, -1)) % p
                x3 = (pow(lam, 2, p) - A - 2 * x1) % p
                y3 = (-y1 + lam * (x1 - x3)) % p
                return [x3, y3]
            else:
         
                dx = (x2 - x1) % p
                if dx == 0:
                    return O
                lam = ((y2 - y1) % p) * mul.exp(dx, -1) % p
                x3 = (pow(lam, 2, p) - A - x1 - x2) % p
                y3 = (-y1 + lam * (x1 - x3)) % p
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
    
    def verify(self, P):
        if self.l == "ECConZp":
            if P == [0,0]:
                return True
            x, y = P
            if not (0 <= x < self.p and 0 <= y < self.p):
                return False
            lhs = (y * y) % self.p
            rhs = (pow(x, 3, self.p) + (self.A * x) % self.p + self.B) % self.p
            return lhs == rhs
        if self.l == "ECC_F2^n":
            if P == [0,0]:
                return True
            x, y = P
      
            left  = self._gf2_add(self._gf2_sq(y), self._gf2_mul(x, y))
            right = self._gf2_add(self._gf2_add(self._gf2_mul(self._gf2_sq(x), x),
                                                self._gf2_mul(self.A, self._gf2_sq(x))),
                                self.B)
            return self._gf2_reduce(left) == self._gf2_reduce(right)
    
        if self.l == "X25519":
            if p := self.p is None:  
                return False
            if P == [0, 1]:
                return True
            if not (isinstance(P, list) and len(P) == 2):
                return False
            x, y = P
            if not (0 <= x < self.p and 0 <= y < self.p):
                return False
            left  = (y * y) % self.p
            right = (pow(x, 3, self.p) + (self.A * pow(x, 2, self.p)) + x) % self.p
            return left == right

        return False


    def ecdsa_verify_raw(group, z, sig, Q):
        """
        ECDSA verify with an already-hashed integer 'z' (mod N).
        Uses the same group law/exp as your ECConZp.
        """
        if group.l != "ECConZp" or group.g is None:
            return False
        try:
            t, s = sig
        except Exception:
            return False
        N = group.N
        if not (isinstance(t, int) and isinstance(s, int)):
            return False
        if not (1 <= t < N and 1 <= s < N):
            return False

        mulN = Group("ZpMultiplicative", 1, N - 1, N)
        s_inv = mulN.exp(s, -1)
        u1 = (z * s_inv) % N
        u2 = (t * s_inv) % N
        U1 = group.exp(group.g, u1)
        U2 = group.exp(Q,       u2)
        R  = group.law(U1, U2)
        if R == [0, 0]:
            return False
        return (R[0] % N) == t

    def _gf2_deg(self, x: int) -> int:
        return x.bit_length() - 1

    def _gf2_reduce(self, x: int) -> int:
        """Reduce polynomial x modulo self.poly."""
        if x == 0:
            return 0
        deg_poly = self._gf2_deg(self.poly)         
        while self._gf2_deg(x) >= deg_poly:
            shift = self._gf2_deg(x) - deg_poly
            x ^= (self.poly << shift)
        return x

    def _gf2_add(self, a: int, b: int) -> int:
        return a ^ b


    def _gf2_mul(self, a: int, b: int) -> int:
        """Multiply in GF(2^m) using shift-and-add with on-the-fly reduction."""
        if a == 0 or b == 0:
            return 0
        res = 0
        aa = a
        bb = b
        deg_poly = self._gf2_deg(self.poly)
        while bb:
            if bb & 1:
                res ^= aa
            bb >>= 1
            aa <<= 1
        
            if self._gf2_deg(aa) >= deg_poly:
                aa ^= (self.poly << (self._gf2_deg(aa) - deg_poly))
        return self._gf2_reduce(res)

    def _gf2_sq(self, a: int) -> int:
        """Square in GF(2^m): insert zeros between bits, then reduce."""
        if a == 0:
            return 0
        x = a
        res = 0
        i = 0
        while x:
            if x & 1:
                res |= (1 << (2 * i))
            x >>= 1
            i += 1
        return self._gf2_reduce(res)


    def _gf2_inv(self, a: int) -> int:
        """Inverse in GF(2^m) using extended Euclidean algorithm over GF(2)."""
        if a == 0:
            raise ZeroDivisionError("GF(2^m) inverse of 0")
        u = a
        v = self.poly
        g1 = 1
        g2 = 0
        while u != 1:
            du = self._gf2_deg(u)
            dv = self._gf2_deg(v)
            j = du - dv
            if j < 0:
                u, v = v, u
                g1, g2 = g2, g1
                j = -j
            u ^= (v << j)
            g1 ^= (g2 << j)
        return self._gf2_reduce(g1)


    def _ec_bin_add(self, P, Q):
        O = [0, 0]
        if P == O:
            return Q
        if Q == O:
            return P

        x1, y1 = P
        x2, y2 = Q

  
        if x1 == x2:
            if y1 == y2:
         
                if x1 == 0:
                    return O
                lam = self._gf2_add(x1, self._gf2_mul(y1, self._gf2_inv(x1)))
                x3 = self._gf2_add(self._gf2_sq(lam), self._gf2_add(lam, self.A))
                y3 = self._gf2_add(self._gf2_sq(x1), self._gf2_mul(self._gf2_add(lam, 1), x3))
                return [self._gf2_reduce(x3), self._gf2_reduce(y3)]
            else:
                # Distinct points with same x => point at infinity
                return O

        # Generic addition (x1 != x2)
        num = self._gf2_add(y1, y2)
        den = self._gf2_add(x1, x2)
        lam = self._gf2_mul(num, self._gf2_inv(den))

        x3 = self._gf2_add(
            self._gf2_add(self._gf2_add(self._gf2_sq(lam), lam), self._gf2_add(x1, x2)),
            self.A
        )
        y3 = self._gf2_add(self._gf2_mul(lam, self._gf2_add(x1, x3)), self._gf2_add(x3, y1))
        return [self._gf2_reduce(x3), self._gf2_reduce(y3)]

   

    def reverse_bytes_25519(self, x: int) -> int:
        b = x.to_bytes(32, "big")
        return int.from_bytes(b[::-1], "big")

    def clamp_scalar_25519(self, x: int) -> int:
        rx = self.reverse_bytes_25519(x)
        rx &= ((1 << 255) - 8)
        rx |= (1 << 254)
        return rx


            

    