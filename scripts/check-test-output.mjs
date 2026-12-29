import { createInterface } from 'node:readline';
import { stripVTControlCharacters } from 'node:util';

// Scan combined stdout and stderr before CI prints any matching line, including failure diffs.
const markers = /CANARY_[A-Z0-9_]{3,}|V2_SYNTHETIC_CANARY|SECRET_CANARY_[0-9]+|AKIAIOSFODNN7CANARYKEY|ghp_canaryToken[0-9a-z]+/;
const signedValue = /[?&](?:x-amz-signature|x-goog-signature|signature|sig)=[a-z0-9_%+-]{8,}/i;
const lines = createInterface({ input: process.stdin, crlfDelay: Infinity });
for await (const line of lines) {
  const text = stripVTControlCharacters(line);
  if (markers.test(text) || signedValue.test(text)) {
    process.stderr.write('Blocked test output containing a seeded marker or signed query value.\n');
    process.exitCode = 1;
  } else {
    process.stdout.write(line + '\n');
  }
}
