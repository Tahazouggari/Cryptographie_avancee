import random
import math
class Group(object):
    def __init__(self, l, e, N, p, poly=None):
        self.l = l
        self.e = e
        self.N = N
        self.p = p
        self.poly=poly
        if self.checkParameters() != True:
            raise Exception("Problem with parameters")

    def checkParameters(self):
        if (self.l == "F2^n" and self.e == 1 and self.poly is not None):
            return True
        if (self.l == "ZpAdditive" and self.e == 0) or (self.l == "ZpMultiplicative" and self.e == 1):
            return True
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


class SubGroup(Group):
    def __init__(self, l, e, N, p, g, poly=None):
        Group.__init__(self, l, e, N, p, poly)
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
