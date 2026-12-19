#!/usr/bin/env node
import { readFileSync } from 'node:fs';
import { Bip39Validator } from '../core/validator.ts';
import { RecoveryProcessor } from '../core/processor.ts';

type CliOptions = {
  command: string;
  wordlistPath: string;
  batchPath: string;
  mnemonic: string;
  passphrase: string;
};

class CliApp {
  run(argv: string[]): number {
    const options = this.parseArgs(argv);
    if (options.command === 'help' || options.command.length === 0) {
      this.printUsage();
      return 0;
    }

    if (options.wordlistPath.length === 0) {
      process.stderr.write('error: --wordlist <path> is required\n');
      return 2;
    }

    const wordlist = this.loadWordlist(options.wordlistPath);
    const validator = new Bip39Validator(wordlist);
    const processor = new RecoveryProcessor(validator);

    if (options.command === 'validate') {
      const result = validator.validateMnemonic(options.mnemonic);
      const passphraseResult = validator.validatePassphrase(options.passphrase);
      const errors = [...result.errors, ...passphraseResult.errors];
      if (errors.length > 0) {
        process.stderr.write(`invalid: ${errors.join('; ')}\n`);
        return 1;
      }
      process.stdout.write(`valid mnemonic (${result.wordCount} words)\n`);
      return 0;
    }

    if (options.command === 'scan') {
      if (options.batchPath.length === 0) {
        process.stderr.write('error: scan requires a batch file path\n');
        return 2;
      }
      const content = readFileSync(options.batchPath, 'utf8');
      const candidates = processor.parseBatchFile(content);
      const summary = processor.recover(candidates);
      process.stdout.write(
        `scanned=${summary.scanned} valid=${summary.validMnemonics} rejected=${summary.rejected.length}\n`,
      );
      for (const match of summary.matches) {
        process.stdout.write(`match ${match.label} words=${match.wordCount}\n`);
      }
      for (const rejection of summary.rejected) {
        process.stdout.write(`reject ${rejection.label}: ${rejection.errors.join('; ')}\n`);
      }
      return summary.matches.length > 0 ? 0 : 1;
    }

    process.stderr.write(`error: unknown command ${options.command}\n`);
    return 2;
  }

  private parseArgs(argv: string[]): CliOptions {
    const options: CliOptions = {
      command: '',
      wordlistPath: '',
      batchPath: '',
      mnemonic: '',
      passphrase: '',
    };
    const positional: string[] = [];

    for (let i = 0; i < argv.length; i += 1) {
      const arg = argv[i];
      if (arg === '--wordlist' && i + 1 < argv.length) {
        options.wordlistPath = argv[i + 1];
        i += 1;
      } else if (arg === '--passphrase' && i + 1 < argv.length) {
        options.passphrase = argv[i + 1];
        i += 1;
      } else if (arg === '--batch' && i + 1 < argv.length) {
        options.batchPath = argv[i + 1];
        i += 1;
      } else if (arg === '--help' || arg === '-h') {
        options.command = 'help';
      } else if (!arg.startsWith('--')) {
        positional.push(arg);
      }
    }

    if (options.command.length === 0 && positional.length > 0) {
      options.command = positional[0];
    }
    if (options.command === 'validate' && positional.length > 1) {
      options.mnemonic = positional.slice(1).join(' ');
    }
    if (options.command === 'scan' && options.batchPath.length === 0 && positional.length > 1) {
      options.batchPath = positional[1];
    }
    return options;
  }

  private loadWordlist(path: string): string[] {
    const content = readFileSync(path, 'utf8');
    return content
      .split(/\r?\n/)
      .map((line) => line.trim().toLowerCase())
      .filter((line) => line.length > 0);
  }

  private printUsage(): void {
    process.stdout.write(
      [
        'bip39-passphrase-recovery',
        '',
        'Usage:',
        '  bip39-passphrase-recovery validate <mnemonic> --wordlist <path> [--passphrase <text>]',
        '  bip39-passphrase-recovery scan <batch-file> --wordlist <path>',
        '',
        'Batch file format:',
        '  label|mnemonic|passphrase',
        '',
      ].join('\n'),
    );
  }
}

const app = new CliApp();
process.exitCode = app.run(process.argv.slice(2));
