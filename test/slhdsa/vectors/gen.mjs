// SLH-DSA-SHA2-128s vectors from @noble/post-quantum
import { slh_dsa_sha2_128s } from '@noble/post-quantum/slh-dsa.js';
import { sha256 } from '@noble/hashes/sha2.js';
const hex = (b) => '0x' + Buffer.from(b).toString('hex');
const enc = new TextEncoder();
const vectors = [];
for (let i = 0; i < 4; i++) {
  const s = sha256(enc.encode(`pqsol slh-dsa-sha2-128s vector ${i}`));
  const seed = new Uint8Array(48);
  seed.set(s);
  seed.set(sha256(s).subarray(0, 16), 32);
  const { publicKey, secretKey } = slh_dsa_sha2_128s.keygen(seed);
  // vector 2 has a message that is not 32 bytes
  const m = i === 2 ? enc.encode('a message of another length, '.repeat(5)) : sha256(enc.encode(`message ${i}`));
  const ctx = i % 2 ? enc.encode(`ctx-${i}`) : new Uint8Array();
  const sig = slh_dsa_sha2_128s.sign(m, secretKey, { context: ctx });
  if (!slh_dsa_sha2_128s.verify(sig, m, publicKey, { context: ctx })) throw new Error('self-check failed');
  if (ctx.length && slh_dsa_sha2_128s.verify(sig, m, publicKey)) throw new Error('context ignored by signer');
  vectors.push({ pk: hex(publicKey), m: hex(m), ctx: hex(ctx), sig: hex(sig) });
}
console.log(JSON.stringify({ vectors }, null, 1));
