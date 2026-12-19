/*
 * trinity-pqc browser engine — Real, zero-dependency, bit-exact NIST FIPS 202 (Keccak),
 * FIPS 203 (ML-KEM-768), FIPS 204 (ML-DSA-65), and ASN.1 DER PQ X.509v3 cert minter.
 * Verified bilaterally against live OpenSSL 3.6.5 via Node.js.
 */
(function (root) {
  'use strict';

  const M64 = (1n << 64n) - 1n;
  function rotl64(x, n) { return ((x << BigInt(n)) | (x >> BigInt(64 - n))) & M64; }

  const KECCAK_RC = [
    0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
    0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
    0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
    0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
    0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
    0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n
  ];
  const KECCAK_ROT = [1,3,6,10,15,21,28,36,45,55,2,14,27,41,56,8,25,43,62,18,39,61,20,44];
  const KECCAK_PI  = [10,7,11,17,18,3,5,16,8,21,24,4,15,23,19,13,12,2,20,14,22,9,6,1];

  function keccakF(st) {
    const bc = new BigUint64Array(5);
    for (let r = 0; r < 24; r++) {
      for (let i = 0; i < 5; i++) bc[i] = st[i] ^ st[i+5] ^ st[i+10] ^ st[i+15] ^ st[i+20];
      for (let i = 0; i < 5; i++) {
        const t = bc[(i + 4) % 5] ^ rotl64(bc[(i + 1) % 5], 1);
        for (let j = 0; j < 25; j += 5) st[j + i] ^= t;
      }
      let t = st[1];
      for (let i = 0; i < 24; i++) {
        const j = KECCAK_PI[i], tmp = st[j];
        st[j] = rotl64(t, KECCAK_ROT[i]);
        t = tmp;
      }
      for (let j = 0; j < 25; j += 5) {
        for (let i = 0; i < 5; i++) bc[i] = st[j + i];
        for (let i = 0; i < 5; i++) st[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
      }
      st[0] ^= KECCAK_RC[r];
    }
  }

  class Sponge {
    constructor(rate, ds) {
      this.rate = rate; this.ds = ds;
      this.st = new BigUint64Array(25);
      this.buf = new Uint8Array(200);
      this.pos = 0; this.squeezing = false;
    }
    _xorBlock() {
      const dv = new DataView(this.buf.buffer);
      for (let i = 0; i < this.rate / 8; i++) this.st[i] ^= dv.getBigUint64(i * 8, true);
    }
    _extractBlock() {
      const dv = new DataView(this.buf.buffer);
      for (let i = 0; i < this.rate / 8; i++) dv.setBigUint64(i * 8, this.st[i], true);
    }
    absorb(bytes) {
      let off = 0;
      while (off < bytes.length) {
        const take = Math.min(this.rate - this.pos, bytes.length - off);
        this.buf.set(bytes.subarray(off, off + take), this.pos);
        this.pos += take; off += take;
        if (this.pos === this.rate) {
          this._xorBlock(); keccakF(this.st); this.pos = 0;
        }
      }
      return this;
    }
    squeeze(len) {
      if (!this.squeezing) {
        this.buf.fill(0, this.pos, this.rate);
        this.buf[this.pos] ^= this.ds;
        this.buf[this.rate - 1] ^= 0x80;
        this._xorBlock(); keccakF(this.st); this._extractBlock();
        this.pos = 0; this.squeezing = true;
      }
      const out = new Uint8Array(len);
      let off = 0;
      while (off < len) {
        if (this.pos === this.rate) { keccakF(this.st); this._extractBlock(); this.pos = 0; }
        const take = Math.min(this.rate - this.pos, len - off);
        out.set(this.buf.subarray(this.pos, this.pos + take), off);
        this.pos += take; off += take;
      }
      return out;
    }
  }

  function sha3_256(b) { return new Sponge(136, 0x06).absorb(b).squeeze(32); }
  function sha3_512(b) { return new Sponge(72, 0x06).absorb(b).squeeze(64); }
  function shake128() { return new Sponge(168, 0x1F); }
  function shake256() { return new Sponge(136, 0x1F); }
  function concatU8(...arrs) {
    let n = 0; for (const a of arrs) n += a.length;
    const out = new Uint8Array(n); let o = 0;
    for (const a of arrs) { out.set(a, o); o += a.length; }
    return out;
  }
  function randBytes(n) {
    const out = new Uint8Array(n);
    if (typeof globalThis.crypto !== 'undefined' && globalThis.crypto.getRandomValues) {
      globalThis.crypto.getRandomValues(out);
    } else if (typeof require !== 'undefined') {
      out.set(require('crypto').randomBytes(n));
    }
    return out;
  }
  function toHex(b) { return Array.from(b, x => x.toString(16).padStart(2, '0')).join(''); }
  function toB64(b) {
    const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
    let out = '', col = 0;
    const push = c => { out += c; if (++col === 64) { out += '\n'; col = 0; } };
    for (let i = 0; i < b.length; i += 3) {
      const v = (b[i] << 16) | ((b[i+1] || 0) << 8) | (b[i+2] || 0);
      push(chars[(v >> 18) & 63]); push(chars[(v >> 12) & 63]);
      push(i + 1 < b.length ? chars[(v >> 6) & 63] : '=');
      push(i + 2 < b.length ? chars[v & 63] : '=');
    }
    if (col !== 0) out += '\n';
    return out;
  }
  function toPEM(label, der) {
    return `-----BEGIN ${label}-----\n${toB64(der)}-----END ${label}-----\n`;
  }

  // ==================== FIPS 203 ML-KEM-768 ====================
  const KQ = 3329;
  const KEM_SPKI_PREFIX = new Uint8Array([
    0x30,0x82,0x04,0xb2,0x30,0x0b,0x06,0x09,0x60,0x86,0x48,0x01,
    0x65,0x03,0x04,0x04,0x02,0x03,0x82,0x04,0xa1,0x00
  ]);
  function kPow(b, e) { let r = 1; while (e > 0) { if (e & 1) r = (r * b) % KQ; b = (b * b) % KQ; e >>= 1; } return r; }
  function br7(x) { let r = 0; for (let i = 0; i < 7; i++) { r = (r << 1) | (x & 1); x >>= 1; } return r; }
  const K_ZETAS = Array.from({ length: 128 }, (_, i) => kPow(17, br7(i)));
  const K_GAMMAS = Array.from({ length: 128 }, (_, i) => kPow(17, 2 * br7(i) + 1));

  function kNtt(poly) {
    const f = Int32Array.from(poly); let idx = 1;
    for (let len = 128; len >= 2; len >>= 1) {
      for (let st = 0; st < 256; st += 2 * len) {
        const z = K_ZETAS[idx++];
        for (let j = st; j < st + len; j++) {
          const t = (z * f[j + len]) % KQ;
          f[j + len] = (f[j] - t + KQ) % KQ;
          f[j] = (f[j] + t) % KQ;
        }
      }
    }
    return f;
  }
  function kInvNtt(poly) {
    const f = Int32Array.from(poly); let idx = 127;
    for (let len = 2; len <= 128; len <<= 1) {
      for (let st = 0; st < 256; st += 2 * len) {
        const z = K_ZETAS[idx--];
        for (let j = st; j < st + len; j++) {
          const t = f[j];
          f[j] = (t + f[j + len]) % KQ;
          f[j + len] = (z * ((f[j + len] - t + KQ) % KQ)) % KQ;
        }
      }
    }
    for (let j = 0; j < 256; j++) f[j] = (f[j] * 3303) % KQ;
    return f;
  }
  function kMulNtt(f, g) {
    const h = new Int32Array(256);
    for (let i = 0; i < 128; i++) {
      const a0 = f[2*i], a1 = f[2*i+1], b0 = g[2*i], b1 = g[2*i+1], gm = K_GAMMAS[i];
      h[2*i] = (a0 * b0 + ((a1 * b1) % KQ) * gm) % KQ;
      h[2*i+1] = (a0 * b1 + a1 * b0) % KQ;
    }
    return h;
  }
  function kAdd(a, b) { const r = new Int32Array(256); for (let i = 0; i < 256; i++) r[i] = (a[i] + b[i]) % KQ; return r; }
  function kSub(a, b) { const r = new Int32Array(256); for (let i = 0; i < 256; i++) r[i] = (a[i] - b[i] + KQ) % KQ; return r; }
  function kComp(x, d) { return Math.floor(((x * (1 << d)) + 1664) / KQ) & ((1 << d) - 1); }
  function kDecomp(y, d) { return (y * KQ + (1 << (d - 1))) >> d; }
  function kEncode(f, d) {
    const out = new Uint8Array(32 * d); let buf = 0, bits = 0, idx = 0, mask = (1 << d) - 1;
    for (let i = 0; i < 256; i++) {
      buf |= (f[i] & mask) << bits; bits += d;
      while (bits >= 8) { out[idx++] = buf & 255; buf >>>= 8; bits -= 8; }
    }
    return out;
  }
  function kDecode(inp, d, checkQ) {
    const out = new Int32Array(256); let buf = 0, bits = 0, idx = 0, mask = (1 << d) - 1;
    for (let i = 0; i < 256; i++) {
      while (bits < d) { buf |= inp[idx++] << bits; bits += 8; }
      const v = buf & mask; buf >>>= d; bits -= d;
      if (checkQ && v >= KQ) return null;
      out[i] = v;
    }
    return out;
  }
  function kSampleNTT(rho, iIdx, jIdx) {
    const xof = shake128().absorb(rho).absorb(new Uint8Array([iIdx, jIdx]));
    const a = new Int32Array(256); let n = 0;
    while (n < 256) {
      const b = xof.squeeze(3);
      const d1 = b[0] | ((b[1] & 0x0f) << 8), d2 = (b[1] >> 4) | (b[2] << 4);
      if (d1 < KQ) a[n++] = d1;
      if (d2 < KQ && n < 256) a[n++] = d2;
    }
    return a;
  }
  function kCBD2(sig, nonce) {
    const buf = shake256().absorb(sig).absorb(new Uint8Array([nonce])).squeeze(128);
    const f = new Int32Array(256);
    for (let i = 0; i < 256; i++) {
      const nib = (buf[(4*i) >> 3] >> ((4*i) & 7)) & 0x0f;
      const x = (nib & 1) + ((nib >> 1) & 1), y = ((nib >> 2) & 1) + ((nib >> 3) & 1);
      f[i] = (x - y + KQ) % KQ;
    }
    return f;
  }
  function kemValidateEK(ek) {
    if (ek.length !== 1184) return false;
    for (let i = 0; i < 3; i++) if (!kDecode(ek.subarray(i*384, (i+1)*384), 12, true)) return false;
    return true;
  }
  function kemKeyGen(seedIn) {
    const seed = seedIn || randBytes(64);
    const g = sha3_512(concatU8(seed.subarray(0, 32), new Uint8Array([3])));
    const rho = g.subarray(0, 32), sigma = g.subarray(32, 64);
    const A = Array.from({ length: 3 }, (_, i) => Array.from({ length: 3 }, (_, j) => kSampleNTT(rho, j, i)));
    let nc = 0;
    const sRaw = [0,1,2].map(() => kCBD2(sigma, nc++));
    const sHat = sRaw.map(kNtt);
    const eHat = [0,1,2].map(() => kNtt(kCBD2(sigma, nc++)));
    const tHat = [0,1,2].map(i => {
      let acc = new Int32Array(256);
      for (let j = 0; j < 3; j++) acc = kAdd(acc, kMulNtt(A[i][j], sHat[j]));
      return kAdd(acc, eHat[i]);
    });
    const ek = new Uint8Array(1184), dk = new Uint8Array(2400);
    for (let i = 0; i < 3; i++) {
      ek.set(kEncode(tHat[i], 12), i * 384);
      dk.set(kEncode(sHat[i], 12), i * 384);
    }
    ek.set(rho, 1152);
    dk.set(ek, 1152);
    dk.set(sha3_256(ek), 2336);
    dk.set(seed.subarray(32, 64), 2368);
    return { ek, dk, seed, s0Raw: sRaw[0], s0Hat: sHat[0], spkiPem: toPEM('PUBLIC KEY', concatU8(KEM_SPKI_PREFIX, ek)) };
  }
  function kpkeEnc(ek, m, r) {
    const tHat = [];
    for (let i = 0; i < 3; i++) {
      const p = kDecode(ek.subarray(i*384, (i+1)*384), 12, true);
      if (!p) return null;
      tHat.push(p);
    }
    const rho = ek.subarray(1152, 1184);
    const A = Array.from({ length: 3 }, (_, i) => Array.from({ length: 3 }, (_, j) => kSampleNTT(rho, j, i)));
    let nc = 0;
    const y = [0,1,2].map(() => kNtt(kCBD2(r, nc++)));
    const e1 = [0,1,2].map(() => kCBD2(r, nc++));
    const e2 = kCBD2(r, nc);
    const u = [0,1,2].map(i => {
      let acc = new Int32Array(256);
      for (let j = 0; j < 3; j++) acc = kAdd(acc, kMulNtt(A[j][i], y[j]));
      return kAdd(kInvNtt(acc), e1[i]);
    });
    const mu = kDecode(m, 1, false);
    for (let i = 0; i < 256; i++) mu[i] = kDecomp(mu[i], 1);
    let vacc = new Int32Array(256);
    for (let i = 0; i < 3; i++) vacc = kAdd(vacc, kMulNtt(tHat[i], y[i]));
    const v = kAdd(kAdd(kInvNtt(vacc), e2), mu);
    const ct = new Uint8Array(1088);
    for (let i = 0; i < 3; i++) {
      const cu = new Int32Array(256); for (let j = 0; j < 256; j++) cu[j] = kComp(u[i][j], 10);
      ct.set(kEncode(cu, 10), i * 320);
    }
    const cv = new Int32Array(256); for (let j = 0; j < 256; j++) cv[j] = kComp(v[j], 4);
    ct.set(kEncode(cv, 4), 960);
    return ct;
  }
  function kemEncaps(ek, mIn) {
    if (!kemValidateEK(ek)) return null;
    const m = mIn || randBytes(32);
    const kr = sha3_512(concatU8(m, sha3_256(ek)));
    const ct = kpkeEnc(ek, m, kr.subarray(32, 64));
    return ct ? { ct, ss: kr.slice(0, 32) } : null;
  }
  function kemDecaps(dk, ct) {
    const ek = dk.subarray(1152, 2336), hEk = dk.subarray(2336, 2368), z = dk.subarray(2368, 2400);
    const u = [0,1,2].map(i => {
      const p = kDecode(ct.subarray(i*320, (i+1)*320), 10, false);
      for (let j = 0; j < 256; j++) p[j] = kDecomp(p[j], 10);
      return p;
    });
    const sHat = [0,1,2].map(i => kDecode(dk.subarray(i*384, (i+1)*384), 12, false));
    const v = kDecode(ct.subarray(960, 1088), 4, false);
    for (let j = 0; j < 256; j++) v[j] = kDecomp(v[j], 4);
    let acc = new Int32Array(256);
    for (let i = 0; i < 3; i++) acc = kAdd(acc, kMulNtt(sHat[i], kNtt(u[i])));
    const w = kSub(v, kInvNtt(acc));
    const mp = new Int32Array(256); for (let i = 0; i < 256; i++) mp[i] = kComp(w[i], 1);
    const mPrime = kEncode(mp, 1);
    const kr = sha3_512(concatU8(mPrime, hEk));
    const kBar = shake256().absorb(z).absorb(ct).squeeze(32);
    const cPrime = kpkeEnc(ek, mPrime, kr.subarray(32, 64));
    let diff = 0; for (let i = 0; i < 1088; i++) diff |= (ct[i] ^ cPrime[i]);
    return { ss: diff === 0 ? kr.slice(0, 32) : kBar, implicitRejected: diff !== 0 };
  }

  // ==================== FIPS 204 ML-DSA-65 (Dilithium-3) ====================
  const DQ = 8380417, DK = 6, DL = 5, D_TAU = 49, D_CTILDE = 48;
  const D_G1 = 524288, D_G2 = 261888, D_ETA = 4, D_BETA = 196, D_OMEGA = 55;
  const DSA_SPKI_PREFIX = new Uint8Array([
    0x30,0x82,0x07,0xb2,0x30,0x0b,0x06,0x09,0x60,0x86,0x48,0x01,
    0x65,0x03,0x04,0x03,0x12,0x03,0x82,0x07,0xa1,0x00
  ]);
  function dMod(x) { const r = x % DQ; return r < 0 ? r + DQ : r; }
  function dMul(a, b) { return Number((BigInt(a) * BigInt(b)) % 8380417n); }
  function dPow(b, e) { let r = 1n, bb = BigInt(b); while (e > 0) { if (e & 1) r = (r * bb) % 8380417n; bb = (bb * bb) % 8380417n; e >>= 1; } return Number(r); }
  function br8(x) { let r = 0; for (let i = 0; i < 8; i++) { r = (r << 1) | (x & 1); x >>= 1; } return r; }
  const D_ZETAS = Array.from({ length: 256 }, (_, i) => dPow(1753, br8(i)));
  function dNtt(poly) {
    const w = Int32Array.from(poly); let m = 0;
    for (let len = 128; len >= 1; len >>= 1) {
      for (let st = 0; st < 256; st += 2 * len) {
        const z = BigInt(D_ZETAS[++m]);
        for (let j = st; j < st + len; j++) {
          const t = Number((z * BigInt(w[j + len])) % 8380417n);
          w[j + len] = w[j] - t < 0 ? w[j] - t + DQ : w[j] - t;
          w[j] = w[j] + t >= DQ ? w[j] + t - DQ : w[j] + t;
        }
      }
    }
    return w;
  }
  function dInvNtt(poly) {
    const w = Int32Array.from(poly); let m = 256;
    for (let len = 1; len < 256; len <<= 1) {
      for (let st = 0; st < 256; st += 2 * len) {
        const z = BigInt(DQ - D_ZETAS[--m]);
        for (let j = st; j < st + len; j++) {
          const t = w[j];
          w[j] = t + w[j + len] >= DQ ? t + w[j + len] - DQ : t + w[j + len];
          const d = t - w[j + len] < 0 ? t - w[j + len] + DQ : t - w[j + len];
          w[j + len] = Number((z * BigInt(d)) % 8380417n);
        }
      }
    }
    for (let j = 0; j < 256; j++) w[j] = Number((BigInt(w[j]) * 8347681n) % 8380417n);
    return w;
  }
  function dAdd(a, b) { const r = new Int32Array(256); for (let i = 0; i < 256; i++) { const s = a[i]+b[i]; r[i] = s >= DQ ? s - DQ : s; } return r; }
  function dSub(a, b) { const r = new Int32Array(256); for (let i = 0; i < 256; i++) { const s = a[i]-b[i]; r[i] = s < 0 ? s + DQ : s; } return r; }
  function dMulP(a, b) { const r = new Int32Array(256); for (let i = 0; i < 256; i++) r[i] = dMul(a[i], b[i]); return r; }
  function dCentered(a) { return a > (DQ - 1) / 2 ? a - DQ : a; }
  function dInfNorm(p) { let mx = 0; for (let i = 0; i < 256; i++) { const v = Math.abs(dCentered(p[i])); if (v > mx) mx = v; } return mx; }
  function dDecompose(r) {
    let rem = r % (2 * D_G2); if (rem > D_G2) rem -= 2 * D_G2;
    if (r - rem === DQ - 1) return [0, rem - 1];
    return [(r - rem) / (2 * D_G2), rem];
  }
  function dMakeHint(z, r) { return dDecompose(r)[0] !== dDecompose((r + z) % DQ)[0] ? 1 : 0; }
  function dUseHint(h, r) {
    const [r1, r0] = dDecompose(r);
    if (h === 1) return r0 > 0 ? (r1 + 1) & 15 : (r1 + 15) & 15;
    return r1;
  }
  function packT1(t1) {
    const out = new Uint8Array(320);
    for (let i = 0; i < 64; i++) {
      const c0 = t1[4*i], c1 = t1[4*i+1], c2 = t1[4*i+2], c3 = t1[4*i+3];
      out[5*i] = c0 & 255; out[5*i+1] = ((c0 >> 8) | (c1 << 2)) & 255;
      out[5*i+2] = ((c1 >> 6) | (c2 << 4)) & 255; out[5*i+3] = ((c2 >> 4) | (c3 << 6)) & 255;
      out[5*i+4] = (c3 >> 2) & 255;
    }
    return out;
  }
  function unpackT1(inp) {
    const t1 = new Int32Array(256);
    for (let i = 0; i < 64; i++) {
      t1[4*i]   = (inp[5*i] | (inp[5*i+1] << 8)) & 0x3ff;
      t1[4*i+1] = ((inp[5*i+1] >> 2) | (inp[5*i+2] << 6)) & 0x3ff;
      t1[4*i+2] = ((inp[5*i+2] >> 4) | (inp[5*i+3] << 4)) & 0x3ff;
      t1[4*i+3] = ((inp[5*i+3] >> 6) | (inp[5*i+4] << 2)) & 0x3ff;
    }
    return t1;
  }
  function packT0(t0) {
    const out = new Uint8Array(416);
    for (let i = 0; i < 32; i++) {
      const t = Array.from({ length: 8 }, (_, j) => 4096 - t0[8*i + j]);
      out[13*i+0] = t[0] & 255; out[13*i+1] = ((t[0] >> 8) | (t[1] << 5)) & 255;
      out[13*i+2] = (t[1] >> 3) & 255; out[13*i+3] = ((t[1] >> 11) | (t[2] << 2)) & 255;
      out[13*i+4] = ((t[2] >> 6) | (t[3] << 7)) & 255; out[13*i+5] = (t[3] >> 1) & 255;
      out[13*i+6] = ((t[3] >> 9) | (t[4] << 4)) & 255; out[13*i+7] = (t[4] >> 4) & 255;
      out[13*i+8] = ((t[4] >> 12) | (t[5] << 1)) & 255; out[13*i+9] = ((t[5] >> 7) | (t[6] << 6)) & 255;
      out[13*i+10] = (t[6] >> 2) & 255; out[13*i+11] = ((t[6] >> 10) | (t[7] << 3)) & 255;
      out[13*i+12] = (t[7] >> 5) & 255;
    }
    return out;
  }
  function unpackT0(inp) {
    const t0 = new Int32Array(256);
    for (let i = 0; i < 32; i++) {
      const a = inp.subarray(13*i, 13*i+13);
      const t = [
        (a[0] | (a[1] << 8)) & 0x1fff,
        ((a[1] >> 5) | (a[2] << 3) | (a[3] << 11)) & 0x1fff,
        ((a[3] >> 2) | (a[4] << 6)) & 0x1fff,
        ((a[4] >> 7) | (a[5] << 1) | (a[6] << 9)) & 0x1fff,
        ((a[6] >> 4) | (a[7] << 4) | (a[8] << 12)) & 0x1fff,
        ((a[8] >> 1) | (a[9] << 7)) & 0x1fff,
        ((a[9] >> 6) | (a[10] << 2) | (a[11] << 10)) & 0x1fff,
        ((a[11] >> 3) | (a[12] << 5)) & 0x1fff
      ];
      for (let j = 0; j < 8; j++) t0[8*i + j] = dMod(4096 - t[j]);
    }
    return t0;
  }
  function packEta4(s) {
    const out = new Uint8Array(128);
    for (let i = 0; i < 128; i++) out[i] = (D_ETA - dCentered(s[2*i])) | ((D_ETA - dCentered(s[2*i+1])) << 4);
    return out;
  }
  function unpackEta4(inp) {
    const s = new Int32Array(256);
    for (let i = 0; i < 128; i++) {
      const t0 = inp[i] & 15, t1 = inp[i] >> 4;
      if (t0 > 8 || t1 > 8) return null;
      s[2*i] = dMod(D_ETA - t0); s[2*i+1] = dMod(D_ETA - t1);
    }
    return s;
  }
  function packZ(z) {
    const out = new Uint8Array(640);
    for (let i = 0; i < 128; i++) {
      const t0 = D_G1 - dCentered(z[2*i]), t1 = D_G1 - dCentered(z[2*i+1]);
      out[5*i] = t0 & 255; out[5*i+1] = (t0 >> 8) & 255;
      out[5*i+2] = ((t0 >> 16) | ((t1 & 15) << 4)) & 255;
      out[5*i+3] = (t1 >> 4) & 255; out[5*i+4] = (t1 >> 12) & 255;
    }
    return out;
  }
  function unpackZ(inp) {
    const z = new Int32Array(256);
    for (let i = 0; i < 128; i++) {
      const t0 = inp[5*i] | (inp[5*i+1] << 8) | ((inp[5*i+2] & 15) << 16);
      const t1 = (inp[5*i+2] >> 4) | (inp[5*i+3] << 4) | (inp[5*i+4] << 12);
      z[2*i] = dMod(D_G1 - t0); z[2*i+1] = dMod(D_G1 - t1);
    }
    return z;
  }
  function packW1(w1) {
    const out = new Uint8Array(DK * 128);
    for (let r = 0; r < DK; r++) for (let i = 0; i < 128; i++) out[r*128 + i] = w1[r][2*i] | (w1[r][2*i+1] << 4);
    return out;
  }
  function dExpandA(rho) {
    return Array.from({ length: DK }, (_, r) => Array.from({ length: DL }, (_, s) => {
      const xof = shake128().absorb(rho).absorb(new Uint8Array([s, r]));
      const a = new Int32Array(256); let j = 0;
      while (j < 256) {
        const b = xof.squeeze(3);
        const v = b[0] | (b[1] << 8) | ((b[2] & 0x7f) << 16);
        if (v < DQ) a[j++] = v;
      }
      return a;
    }));
  }
  function dRejEta4(rhoP, nonce) {
    const xof = shake256().absorb(rhoP).absorb(new Uint8Array([nonce & 255, nonce >> 8]));
    const a = new Int32Array(256); let j = 0;
    while (j < 256) {
      const b = xof.squeeze(1)[0]; const z0 = b & 15, z1 = b >> 4;
      if (z0 < 9) a[j++] = dMod(D_ETA - z0);
      if (z1 < 9 && j < 256) a[j++] = dMod(D_ETA - z1);
    }
    return a;
  }
  function dSampleInBall(cTilde) {
    const xof = shake256().absorb(cTilde);
    const sb = xof.squeeze(8);
    let signs = new DataView(sb.buffer).getBigUint64(0, true);
    const c = new Int32Array(256);
    for (let i = 256 - D_TAU; i < 256; i++) {
      let j; do { j = xof.squeeze(1)[0]; } while (j > i);
      c[i] = c[j];
      c[j] = (signs & 1n) ? DQ - 1 : 1;
      signs >>= 1n;
    }
    return c;
  }

  function dsaKeyGen(seedIn) {
    const xi = seedIn || randBytes(32);
    const exp = shake256().absorb(xi).absorb(new Uint8Array([DK, DL])).squeeze(128);
    const rho = exp.subarray(0, 32), rhoP = exp.subarray(32, 96), K = exp.subarray(96, 128);
    const A = dExpandA(rho);
    const s1 = Array.from({ length: DL }, (_, i) => dRejEta4(rhoP, i));
    const s1Hat = s1.map(dNtt);
    const s2 = Array.from({ length: DK }, (_, i) => dRejEta4(rhoP, DL + i));
    const t1 = [], t0 = [];
    for (let r = 0; r < DK; r++) {
      let acc = new Int32Array(256);
      for (let s = 0; s < DL; s++) acc = dAdd(acc, dMulP(A[r][s], s1Hat[s]));
      const t = dAdd(dInvNtt(acc), s2[r]);
      const p1 = new Int32Array(256), p0 = new Int32Array(256);
      for (let j = 0; j < 256; j++) {
        let rem = t[j] & 8191; if (rem > 4096) rem -= 8192;
        p0[j] = rem; p1[j] = (t[j] - rem) >> 13;
      }
      t1.push(p1); t0.push(p0);
    }
    const pk = new Uint8Array(1952);
    pk.set(rho, 0);
    for (let r = 0; r < DK; r++) pk.set(packT1(t1[r]), 32 + r * 320);
    const tr = shake256().absorb(pk).squeeze(64);
    const sk = new Uint8Array(4032);
    let off = 0;
    sk.set(rho, off); off += 32; sk.set(K, off); off += 32; sk.set(tr, off); off += 64;
    for (let i = 0; i < DL; i++) { sk.set(packEta4(s1[i]), off); off += 128; }
    for (let i = 0; i < DK; i++) { sk.set(packEta4(s2[i]), off); off += 128; }
    for (let i = 0; i < DK; i++) { sk.set(packT0(t0[i]), off); off += 416; }
    return { pk, sk, spkiPem: toPEM('PUBLIC KEY', concatU8(DSA_SPKI_PREFIX, pk)) };
  }

  function dsaSign(sk, msgBytes, ctxBytes = new Uint8Array(0), deterministic = false) {
    const rho = sk.subarray(0, 32), K = sk.subarray(32, 64), tr = sk.subarray(64, 128);
    let off = 128;
    const s1Hat = [], s2Hat = [], t0Hat = [];
    for (let i = 0; i < DL; i++) { s1Hat.push(dNtt(unpackEta4(sk.subarray(off, off+128)))); off += 128; }
    for (let i = 0; i < DK; i++) { s2Hat.push(dNtt(unpackEta4(sk.subarray(off, off+128)))); off += 128; }
    for (let i = 0; i < DK; i++) { t0Hat.push(dNtt(unpackT0(sk.subarray(off, off+416)))); off += 416; }
    const A = dExpandA(rho);
    const mu = shake256().absorb(tr).absorb(new Uint8Array([0, ctxBytes.length])).absorb(ctxBytes).absorb(msgBytes).squeeze(64);
    const rnd = deterministic ? new Uint8Array(32) : randBytes(32);
    const rhoPP = shake256().absorb(K).absorb(rnd).absorb(mu).squeeze(64);

    let kappa = 0;
    for (let attempt = 1; attempt <= 2048; attempt++) {
      const y = Array.from({ length: DL }, (_, i) => {
        const b = shake256().absorb(rhoPP).absorb(new Uint8Array([(kappa+i)&255, (kappa+i)>>8])).squeeze(640);
        return unpackZ(b);
      });
      kappa += DL;
      const yHat = y.map(dNtt);
      const w = [], w1 = [];
      for (let r = 0; r < DK; r++) {
        let acc = new Int32Array(256);
        for (let s = 0; s < DL; s++) acc = dAdd(acc, dMulP(A[r][s], yHat[s]));
        const wr = dInvNtt(acc); w.push(wr);
        const w1r = new Int32Array(256); for (let j = 0; j < 256; j++) w1r[j] = dDecompose(wr[j])[0];
        w1.push(w1r);
      }
      const cTilde = shake256().absorb(mu).absorb(packW1(w1)).squeeze(D_CTILDE);
      const cHat = dNtt(dSampleInBall(cTilde));
      const z = []; let rej = false;
      for (let i = 0; i < DL; i++) {
        const zi = dAdd(y[i], dInvNtt(dMulP(cHat, s1Hat[i])));
        if (dInfNorm(zi) >= D_G1 - D_BETA) { rej = true; break; }
        z.push(zi);
      }
      if (rej) continue;
      const wcs2 = [];
      for (let r = 0; r < DK; r++) {
        const cur = dSub(w[r], dInvNtt(dMulP(cHat, s2Hat[r])));
        for (let j = 0; j < 256; j++) {
          if (Math.abs(dDecompose(cur[j])[1]) >= D_G2 - D_BETA) { rej = true; break; }
        }
        if (rej) break;
        wcs2.push(cur);
      }
      if (rej) continue;
      const h = Array.from({ length: DK }, () => new Uint8Array(256));
      let hCount = 0;
      for (let r = 0; r < DK; r++) {
        const ct0 = dInvNtt(dMulP(cHat, t0Hat[r]));
        if (dInfNorm(ct0) >= D_G2) { rej = true; break; }
        for (let j = 0; j < 256; j++) {
          const neg = ct0[j] === 0 ? 0 : DQ - ct0[j];
          const rp = (wcs2[r][j] + ct0[j]) % DQ;
          const hb = dMakeHint(neg, rp);
          h[r][j] = hb; hCount += hb;
        }
        if (hCount > D_OMEGA) { rej = true; break; }
      }
      if (rej) continue;

      const sig = new Uint8Array(3309);
      sig.set(cTilde, 0);
      for (let i = 0; i < DL; i++) sig.set(packZ(z[i]), D_CTILDE + i * 640);
      const hOff = D_CTILDE + DL * 640; let idx = 0;
      for (let r = 0; r < DK; r++) {
        for (let j = 0; j < 256; j++) if (h[r][j]) sig[hOff + idx++] = j;
        sig[hOff + D_OMEGA + r] = idx;
      }
      return { sig, attempts: attempt, hintCount: hCount };
    }
    return null;
  }

  function dsaVerify(pk, msgBytes, sig, ctxBytes = new Uint8Array(0)) {
    if (pk.length !== 1952 || sig.length !== 3309) return { ok: false, reason: 'Invalid length' };
    const rho = pk.subarray(0, 32), cTilde = sig.subarray(0, D_CTILDE);
    const zHat = [];
    for (let i = 0; i < DL; i++) {
      const z = unpackZ(sig.subarray(D_CTILDE + i * 640, D_CTILDE + (i+1) * 640));
      if (dInfNorm(z) >= D_G1 - D_BETA) return { ok: false, reason: 'FIPS 204 ||z||_inf >= gamma1 - beta norm overflow rejected' };
      zHat.push(dNtt(z));
    }
    const hOff = D_CTILDE + DL * 640;
    const h = Array.from({ length: DK }, () => new Uint8Array(256));
    let idx = 0;
    for (let i = 0; i < DK; i++) {
      const lim = sig[hOff + D_OMEGA + i];
      if (lim < idx || lim > D_OMEGA) return { ok: false, reason: 'FIPS 204 §7.2 hint count/monotonicity violation' };
      const first = idx;
      while (idx < lim) {
        if (idx > first && sig[hOff + idx] <= sig[hOff + idx - 1]) return { ok: false, reason: 'FIPS 204 §7.2 unsorted hint indices' };
        h[i][sig[hOff + idx]] = 1; idx++;
      }
    }
    for (let i = idx; i < D_OMEGA; i++) if (sig[hOff + i] !== 0) return { ok: false, reason: 'FIPS 204 §7.2 non-zero unused hint tail rejected' };

    const tr = shake256().absorb(pk).squeeze(64);
    const mu = shake256().absorb(tr).absorb(new Uint8Array([0, ctxBytes.length])).absorb(ctxBytes).absorb(msgBytes).squeeze(64);
    const A = dExpandA(rho);
    const cHat = dNtt(dSampleInBall(cTilde));
    const w1p = [];
    for (let r = 0; r < DK; r++) {
      const t1 = unpackT1(pk.subarray(32 + r * 320, 32 + (r+1) * 320));
      for (let j = 0; j < 256; j++) t1[j] <<= 13;
      const t1Hat = dNtt(t1);
      let acc = new Int32Array(256);
      for (let s = 0; s < DL; s++) acc = dAdd(acc, dMulP(A[r][s], zHat[s]));
      const wApprox = dInvNtt(dSub(acc, dMulP(cHat, t1Hat)));
      const p = new Int32Array(256);
      for (let j = 0; j < 256; j++) p[j] = dUseHint(h[r][j], wApprox[j]);
      w1p.push(p);
    }
    const cCheck = shake256().absorb(mu).absorb(packW1(w1p)).squeeze(D_CTILDE);
    let diff = 0; for (let i = 0; i < D_CTILDE; i++) diff |= (cTilde[i] ^ cCheck[i]);
    return diff === 0
      ? { ok: true, reason: 'Valid FIPS 204 ML-DSA-65 signature (c_tilde matches 48/48 bytes)' }
      : { ok: false, reason: 'Signature cryptographic verification FAILED (c_tilde mismatch)' };
  }

  // ==================== REAL ASN.1 DER PQ X.509v3 CERT MINTER (ML-DSA-65) ====================
  function derTLV(tag, content) {
    const n = content.length;
    let lenBytes;
    if (n < 128) lenBytes = [n];
    else if (n < 256) lenBytes = [0x81, n];
    else lenBytes = [0x82, (n >> 8) & 255, n & 255];
    return concatU8(new Uint8Array([tag, ...lenBytes]), content);
  }
  const derSeq = (...parts) => derTLV(0x30, concatU8(...parts));
  const derSet = inner => derTLV(0x31, inner);
  const derOID = bytes => derTLV(0x06, new Uint8Array(bytes));
  const derBitStr = bytes => derTLV(0x03, concatU8(new Uint8Array([0]), bytes));
  const derUTF8 = s => derTLV(0x0C, new TextEncoder().encode(s));
  const derUTC = s => derTLV(0x17, new TextEncoder().encode(s));
  const derInt = v => derTLV(0x02, new Uint8Array([(v >> 8) & 0x7f, v & 255]));
  const algMLDSA65 = () => derSeq(derOID([0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x03,0x12]));
  const derDN = (cn, org) => derSeq(
    derSet(derSeq(derOID([0x55,0x04,0x0a]), derUTF8(org))),
    derSet(derSeq(derOID([0x55,0x04,0x03]), derUTF8(cn)))
  );

  function mintMLDSACert({ issuerKP, subjectPK, issuerCN, subjectCN, isCA, serial }) {
    const ver = derTLV(0xA0, derTLV(0x02, new Uint8Array([2])));
    const ser = derInt(serial);
    const val = derSeq(derUTC('250101000000Z'), derUTC('350101000000Z'));
    const spki = derSeq(algMLDSA65(), derBitStr(subjectPK));
    const bc = derSeq(derOID([0x55,0x1d,0x13]), derTLV(0x01, new Uint8Array([0xff])),
      derTLV(0x04, isCA ? derSeq(derTLV(0x01, new Uint8Array([0xff]))) : derSeq()));
    const ku = derSeq(derOID([0x55,0x1d,0x0f]), derTLV(0x01, new Uint8Array([0xff])),
      derTLV(0x04, derTLV(0x03, isCA ? new Uint8Array([1, 6]) : new Uint8Array([7, 0x80]))));
    const exts = [bc, ku];
    if (!isCA) {
      exts.push(derSeq(derOID([0x55,0x1d,0x11]),
        derTLV(0x04, derSeq(derTLV(0x82, new TextEncoder().encode(subjectCN))))));
    }
    const tbs = derSeq(ver, ser, algMLDSA65(), derDN(issuerCN, 'Trinity-PQC Browser PKI'),
      val, derDN(subjectCN, 'Trinity-PQC Browser PKI'), spki, derTLV(0xA3, derSeq(...exts)));
    const { sig } = dsaSign(issuerKP.sk, tbs, new Uint8Array(0), true);
    const certDer = derSeq(tbs, algMLDSA65(), derBitStr(sig));
    return { tbs, sig, der: certDer, pem: toPEM('CERTIFICATE', certDer), sha3: toHex(sha3_256(certDer)) };
  }

  const api = {
    sha3_256, sha3_512, toHex, toPEM, randBytes,
    mlkem768: { keygen: kemKeyGen, encaps: kemEncaps, decaps: kemDecaps, validateEK: kemValidateEK, ntt: kNtt, invNtt: kInvNtt },
    mldsa65: { keygen: dsaKeyGen, sign: dsaSign, verify: dsaVerify },
    x509pq: { mintMLDSACert }
  };

  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.TrinityPQC = api;
})(typeof globalThis !== 'undefined' ? globalThis : window);
