#!/usr/bin/env node
/**
 * skylily-secrets v1.0.0
 * Simple secrets manager (encrypted local storage)
 */

import { existsSync, readFileSync, writeFileSync, mkdirSync } from 'fs';
import { createCipheriv, createDecipheriv, randomBytes, scryptSync } from 'crypto';
import { homedir } from 'os';
import { join } from 'path';

const c = {
  reset: '\x1b[0m', bright: '\x1b[1m', dim: '\x1b[2m',
  red: '\x1b[31m', green: '\x1b[32m', yellow: '\x1b[33m',
  cyan: '\x1b[36m', magenta: '\x1b[35m',
};

const SECRETS_DIR = join(homedir(), '.skylily', 'secrets');
const SECRETS_FILE = join(SECRETS_DIR, 'vault.enc');
const KEY_FILE = join(SECRETS_DIR, '.key');

function ensureDir(): void {
  if (!existsSync(SECRETS_DIR)) mkdirSync(SECRETS_DIR, { recursive: true });
}

function getKey(): Buffer {
  ensureDir();
  if (!existsSync(KEY_FILE)) {
    const key = randomBytes(32);
    writeFileSync(KEY_FILE, key.toString('hex'), { mode: 0o600 });
    return key;
  }
  return Buffer.from(readFileSync(KEY_FILE, 'utf8'), 'hex');
}

function encrypt(text: string): string {
  const key = getKey();
  const iv = randomBytes(16);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  let encrypted = cipher.update(text, 'utf8', 'hex');
  encrypted += cipher.final('hex');
  const tag = cipher.getAuthTag();
  return iv.toString('hex') + ':' + tag.toString('hex') + ':' + encrypted;
}

function decrypt(data: string): string {
  const key = getKey();
  const [ivHex, tagHex, encrypted] = data.split(':');
  const iv = Buffer.from(ivHex, 'hex');
  const tag = Buffer.from(tagHex, 'hex');
  const decipher = createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(tag);
  let decrypted = decipher.update(encrypted, 'hex', 'utf8');
  decrypted += decipher.final('utf8');
  return decrypted;
}

function loadVault(): Record<string, string> {
  ensureDir();
  if (!existsSync(SECRETS_FILE)) return {};
  try {
    return JSON.parse(decrypt(readFileSync(SECRETS_FILE, 'utf8')));
  } catch {
    return {};
  }
}

function saveVault(vault: Record<string, string>): void {
  ensureDir();
  writeFileSync(SECRETS_FILE, encrypt(JSON.stringify(vault)), { mode: 0o600 });
}

function list(): void {
  const vault = loadVault();
  console.log(`\n${c.bright}${c.magenta}🔐 Secrets${c.reset}\n`);
  const keys = Object.keys(vault);
  if (keys.length === 0) {
    console.log(`  ${c.dim}No secrets stored${c.reset}\n`);
    return;
  }
  for (const key of keys) {
    console.log(`  ${c.cyan}${key}${c.reset}`);
  }
  console.log(`\n  ${c.dim}${keys.length} secret(s)${c.reset}\n`);
}

function get(key: string, show = false): void {
  const vault = loadVault();
  if (key in vault) {
    console.log(show ? vault[key] : '********');
  } else {
    console.error(`${c.red}Not found: ${key}${c.reset}`);
    process.exit(1);
  }
}

function set(key: string, value: string): void {
  const vault = loadVault();
  vault[key] = value;
  saveVault(vault);
  console.log(`${c.green}✓${c.reset} Saved ${key}`);
}

function remove(key: string): void {
  const vault = loadVault();
  if (key in vault) {
    delete vault[key];
    saveVault(vault);
    console.log(`${c.green}✓${c.reset} Removed ${key}`);
  } else {
    console.log(`${c.yellow}Not found: ${key}${c.reset}`);
  }
}

function main() {
  const args = process.argv.slice(2);
  
  if (args.includes('--version') || args.includes('-V')) {
    console.log('sky-secrets v1.0.0');
    process.exit(0);
  }
  
  if (args.includes('--help') || args.includes('-h') || args.length === 0) {
    console.log(`
${c.bright}${c.magenta}🔐 sky-secrets${c.reset}
${c.dim}Encrypted local secrets storage${c.reset}

${c.cyan}Usage:${c.reset}
  sky-secrets list              List all secret keys
  sky-secrets get <key>         Get secret (masked)
  sky-secrets get <key> --show  Get secret (visible)
  sky-secrets set <key> <value> Store a secret
  sky-secrets rm <key>          Remove a secret
`);
    process.exit(0);
  }
  
  const cmd = args[0];
  switch (cmd) {
    case 'list': case 'ls': list(); break;
    case 'get': get(args[1], args.includes('--show')); break;
    case 'set': set(args[1], args.slice(2).join(' ')); break;
    case 'rm': case 'remove': case 'delete': remove(args[1]); break;
    default: console.log(`${c.red}Unknown: ${cmd}${c.reset}`);
  }
}

main();
