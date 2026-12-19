import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { Bip39Validator } from '../src/core/validator.ts';
import { RecoveryProcessor } from '../src/core/processor.ts';

function buildWordlist(): string[] {
  const words: string[] = [];
  for (let i = 0; i < 2048; i += 1) {
    words.push(`word${i.toString().padStart(4, '0')}`);
  }
  return words;
}

function encodeMnemonic(entropy: Buffer, wordlist: string[]): string {
  const checksumBits = entropy.length * 8 / 32;
  const digest = createHash('sha256').update(entropy).digest();
  const bits: number[] = [];
  for (const byte of entropy) {
    for (let bit = 7; bit >= 0; bit -= 1) {
      bits.push((byte >> bit) & 1);
    }
  }
  for (let i = 0; i < checksumBits; i += 1) {
    bits.push((digest[Math.floor(i / 8)] >> (7 - (i % 8))) & 1);
  }
  const words: string[] = [];
  for (let i = 0; i < bits.length; i += 11) {
    let index = 0;
    for (let j = 0; j < 11; j += 1) {
      index = (index << 1) | bits[i + j];
    }
    words.push(wordlist[index]);
  }
  return words.join(' ');
}

test('validates a checksum-correct mnemonic and rejects a corrupted one', () => {
  const wordlist = buildWordlist();
  const validator = new Bip39Validator(wordlist);
  const entropy = Buffer.from('00112233445566778899aabbccddeeff', 'hex');
  const mnemonic = encodeMnemonic(entropy, wordlist);

  const valid = validator.validateMnemonic(mnemonic);
  assert.equal(valid.valid, true);
  assert.equal(valid.wordCount, 12);

  const words = mnemonic.split(' ');
  words[0] = wordlist[(wordlist.indexOf(words[0]) + 1) % 2048];
  const corrupted = validator.validateMnemonic(words.join(' '));
  assert.equal(corrupted.valid, false);
  assert.ok(corrupted.errors.includes('checksum mismatch'));
});

test('parses batch files and recovers only valid candidates', () => {
  const wordlist = buildWordlist();
  const validator = new Bip39Validator(wordlist);
  const processor = new RecoveryProcessor(validator);
  const entropy = Buffer.from('ffeeddccbbaa99887766554433221100', 'hex');
  const mnemonic = encodeMnemonic(entropy, wordlist);

  const batch = [
    '# comment line',
    `primary|${mnemonic}|extra phrase`,
    `broken|${mnemonic.split(' ').slice(0, 11).join(' ')}|`,
  ].join('\n');

  const candidates = processor.parseBatchFile(batch);
  assert.equal(candidates.length, 2);

  const summary = processor.recover(candidates);
  assert.equal(summary.scanned, 2);
  assert.equal(summary.validMnemonics, 1);
  assert.equal(summary.matches.length, 1);
  assert.equal(summary.matches[0].label, 'primary');
  assert.equal(summary.matches[0].passphrase, 'extra phrase');
  assert.equal(summary.rejected.length, 1);
  assert.equal(summary.rejected[0].label, 'broken');
});
