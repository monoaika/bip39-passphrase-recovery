import { Bip39Validator } from './validator.ts';

export type RecoveryCandidate = {
  mnemonic: string;
  passphrase: string;
  label?: string;
};

export type RecoveryMatch = {
  label: string;
  mnemonic: string;
  passphrase: string;
  wordCount: number;
};

export type ScanSummary = {
  scanned: number;
  validMnemonics: number;
  matches: RecoveryMatch[];
  rejected: Array<{ label: string; errors: string[] }>;
};

export class RecoveryProcessor {
  private readonly validator: Bip39Validator;

  constructor(validator: Bip39Validator) {
    this.validator = validator;
  }

  recover(candidates: RecoveryCandidate[]): ScanSummary {
    const summary: ScanSummary = {
      scanned: 0,
      validMnemonics: 0,
      matches: [],
      rejected: [],
    };

    for (const candidate of candidates) {
      summary.scanned += 1;
      const label = candidate.label ?? `candidate-${summary.scanned}`;
      const mnemonicResult = this.validator.validateMnemonic(candidate.mnemonic);
      const passphraseResult = this.validator.validatePassphrase(candidate.passphrase);
      const errors = [...mnemonicResult.errors, ...passphraseResult.errors];

      if (errors.length > 0) {
        summary.rejected.push({ label, errors });
        continue;
      }

      summary.validMnemonics += 1;
      summary.matches.push({
        label,
        mnemonic: candidate.mnemonic.trim().toLowerCase().split(/\s+/).join(' '),
        passphrase: candidate.passphrase,
        wordCount: mnemonicResult.wordCount,
      });
    }

    return summary;
  }

  parseBatchFile(content: string): RecoveryCandidate[] {
    const candidates: RecoveryCandidate[] = [];
    const lines = content.split(/\r?\n/);

    for (const rawLine of lines) {
      const line = rawLine.trim();
      if (line.length === 0 || line.startsWith('#')) {
        continue;
      }
      const separator = line.indexOf('|');
      if (separator === -1) {
        candidates.push({ mnemonic: line, passphrase: '' });
        continue;
      }
      const label = line.slice(0, separator).trim();
      const rest = line.slice(separator + 1);
      const secondSeparator = rest.indexOf('|');
      if (secondSeparator === -1) {
        candidates.push({ mnemonic: rest.trim(), passphrase: '', label });
        continue;
      }
      candidates.push({
        label,
        mnemonic: rest.slice(0, secondSeparator).trim(),
        passphrase: rest.slice(secondSeparator + 1),
      });
    }

    return candidates;
  }
}
