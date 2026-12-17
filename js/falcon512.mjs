// Falcon-512 signature expansion for Falcon512Verifier.
//
// The verifier accepts a standard compressed signature as it is, but decoding it
// on chain costs about 150k gas. `expandSignature` does that decoding off chain:
// the result (1064 bytes: the 40-byte nonce, then s2 as 32 words of sixteen
// 16-bit coefficients mod q) verifies for about that much less.

const Q = 12289;

/** @param {Uint8Array} sig 0x39 || nonce (40) || compressed s2, padded to 666 bytes or not
 *  @returns {Uint8Array} 1064 bytes */
export function expandSignature(sig) {
  if (sig[0] !== 0x39 || sig.length < 42 || sig.length > 666) throw new Error('not a Falcon-512 compressed signature');
  const bit = (p) => (p >> 3) + 41 < sig.length ? (sig[(p >> 3) + 41] >> (7 - (p & 7))) & 1 : 0;
  const total = (sig.length - 41) * 8;
  const out = new Uint8Array(1064);
  out.set(sig.subarray(1, 41));
  let pos = 0;
  for (let i = 0; i < 512; i++) {
    const neg = bit(pos++);
    let v = 0;
    for (let k = 0; k < 7; k++) v = (v << 1) | bit(pos++);
    let high = 0;
    while (!bit(pos++)) if (++high > 15) throw new Error('invalid signature encoding');
    v |= high << 7;
    if (pos > total || (neg && v === 0)) throw new Error('invalid signature encoding');
    if (neg) v = Q - v;
    // coefficient 16c + j in field j of word c: big-endian word, field 0 lowest
    const at = 40 + 32 * (i >> 4) + 30 - 2 * (i & 15);
    out[at] = v >> 8;
    out[at + 1] = v & 0xff;
  }
  for (let p = pos; p < total; p++) if (bit(p)) throw new Error('invalid signature encoding');
  return out;
}
