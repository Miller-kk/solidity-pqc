// Falcon-512 vectors from @noble/post-quantum: standard public keys and signatures
import { falcon512, falcon512padded } from '@noble/post-quantum/falcon.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { expandSignature } from '../../../js/falcon512.mjs';
const hex = (b) => '0x' + Buffer.from(b).toString('hex');
const enc = new TextEncoder();
const vectors = [];
for (let i = 0; i < 4; i++) {
  const alg = i < 2 ? falcon512 : falcon512padded;
  const s = sha256(enc.encode(`solidity-pqc falcon-512 vector ${i}`));
  const seed = new Uint8Array(48);
  seed.set(s);
  seed.set(sha256(s).subarray(0, 16), 32);
  const { publicKey, secretKey } = alg.keygen(seed);
  const m = sha256(enc.encode(`message ${i}`));
  const sig = alg.sign(m, secretKey);
  if (!alg.verify(sig, m, publicKey)) throw new Error('self-check failed');
  vectors.push({ pk: hex(publicKey), m: hex(m), sig: hex(sig), expanded: hex(expandSignature(sig)) });
}
console.log(JSON.stringify({ vectors }, null, 1));
