import { createHash } from 'node:crypto';

export type ValidationResult = {
  valid: boolean;
  errors: string[];
  wordCount: number;
};

const VALID_WORD_COUNTS = new Set([12, 15, 18, 21, 24]);
const CHECKSUM_BITS: Record<number, number> = {
  12: 4,
  15: 5,
  18: 6,
  21: 7,
  24: 8,
};

export class Bip39Validator {
  private readonly wordlist: string[];
  private readonly wordIndex: Map<string, number>;

  constructor(wordlist: string[]) {
    this.wordlist = wordlist.map((word) => word.trim().toLowerCase());
    this.wordIndex = new Map();
    for (let i = 0; i < this.wordlist.length; i += 1) {
      this.wordIndex.set(this.wordlist[i], i);
    }
  }

  get wordlistSize(): number {
    return this.wordlist.length;
  }

  validateMnemonic(mnemonic: string): ValidationResult {
    const errors: string[] = [];
    const words = mnemonic.trim().toLowerCase().split(/\s+/).filter((word) => word.length > 0);

    if (!VALID_WORD_COUNTS.has(words.length)) {
      errors.push(`mnemonic must contain 12, 15, 18, 21 or 24 words (found ${words.length})`);
      return { valid: false, errors, wordCount: words.length };
    }

    if (this.wordlist.length !== 2048) {
      errors.push(`wordlist must contain 2048 entries (found ${this.wordlist.length})`);
      return { valid: false, errors, wordCount: words.length };
    }

    const bits: number[] = [];
    for (const word of words) {
      const index = this.wordIndex.get(word);
      if (index === undefined) {
        errors.push(`unknown word: ${word}`);
        continue;
      }
      for (let bit = 10; bit >= 0; bit -= 1) {
        bits.push((index >> bit) & 1);
      }
    }

    if (errors.length > 0) {
      return { valid: false, errors, wordCount: words.length };
    }

    const checksumLength = CHECKSUM_BITS[words.length];
    const entropyBits = bits.slice(0, bits.length - checksumLength);
    const checksumBits = bits.slice(bits.length - checksumLength);
    const entropy = this.bitsToBytes(entropyBits);
    const digest = createHash('sha256').update(entropy).digest();
    const expected = this.leadingBits(digest, checksumLength);

    for (let i = 0; i < checksumLength; i += 1) {
      if (checksumBits[i] !== expected[i]) {
        errors.push('checksum mismatch');
        break;
      }
    }

    return { valid: errors.length === 0, errors, wordCount: words.length };
  }

  validatePassphrase(passphrase: string): ValidationResult {
    const errors: string[] = [];
    if (passphrase.length > 256) {
      errors.push('passphrase must be 256 characters or fewer');
    }
    if (/[\u0000-\u001f\u007f]/.test(passphrase)) {
      errors.push('passphrase must not contain control characters');
    }
    return { valid: errors.length === 0, errors, wordCount: 0 };
  }

  private bitsToBytes(bits: number[]): Buffer {
    const bytes: number[] = [];
    for (let i = 0; i < bits.length; i += 8) {
      let value = 0;
      for (let j = 0; j < 8; j += 1) {
        value = (value << 1) | (bits[i + j] ?? 0);
      }
      bytes.push(value);
    }
    return Buffer.from(bytes);
  }

  private leadingBits(buffer: Buffer, count: number): number[] {
    const bits: number[] = [];
    for (let i = 0; i < count; i += 1) {
      const byte = buffer[Math.floor(i / 8)];
      bits.push((byte >> (7 - (i % 8))) & 1);
    }
    return bits;
  }
}
