// ML-DSA-44 vectors from @noble/post-quantum (independent of the verifier's own Python signer)
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { readFileSync } from 'node:fs';
const hex = (b) => '0x' + Buffer.from(b).toString('hex');
const enc = new TextEncoder();
const vectors = [];
for (let i = 0; i < 4; i++) {
  const seed = sha256(enc.encode(`pqsol ml-dsa-44 vector ${i}`));
  const { publicKey, secretKey } = ml_dsa44.keygen(seed);
  const m = sha256(enc.encode(`message ${i}`));
  const ctx = i % 2 ? enc.encode(`ctx-${i}`) : new Uint8Array();
  const sig = ml_dsa44.sign(m, secretKey, { context: ctx, extraEntropy: false });
  if (!ml_dsa44.verify(sig, m, publicKey, { context: ctx })) throw new Error('self-check failed');
  vectors.push({ pk: hex(publicKey), m: hex(m), ctx: hex(ctx), sig: hex(sig) });
}
const kat = readFileSync(process.argv[2], 'utf8').match(/\/\/ pubkey = ([0-9a-f]+)/)[1];
console.log(JSON.stringify({ upstreamKatPk: '0x' + kat, vectors }, null, 1));
