/**
 * acta init   [dir]                          create a ledger directory and key pair
 * acta verify [dir] [--key pem] [--anchors file] [--git [--repo path]] [--strict] [--json]
 * acta anchor [dir] [--to file] [--append-to file] [--git [--repo path]]   write the current head as an anchor
 * acta witness backup [ledger] --to <path | owner/name[:branch]>   copy the witness ledger somewhere else you control
 * acta witness add <witness.json> [--ledger path]                  file an existing witness in the ledger
 * acta verify --witnesses <witnesses.jsonl>                        check every recorded witness against its provider (GitHub and/or Rekor)
 * acta step   [dir] --agent a --stage s --action "..." [--ref r] [--failed] | --close
 * acta serve  [--port n]                   a small public checker for ledgers
 * acta show   [dir]                          print the timeline
 * acta mcp    [--dir d] [--resume [--rotate-on-resume]] [--anchor-every n] [--anchor-to file | --anchor-append-to file] -- <command...>
 */
import { existsSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { generateKeyPairSync } from 'node:crypto';

import { readAnchors, formatAnchor, writeAnchor, writeGitAnchor, readGitAnchors, writeAppendOnlyAnchor, appendOnlySupport } from './anchor.ts';
import { writeGitHubAnchor, verifyGitHubWitness, parseRepoSpec, type GitHubWitness } from './github-anchor.ts';
import { writeRekorAnchor, verifyRekorWitness, type RekorWitness } from './rekor-anchor.ts';
import {
  WITNESS_LEDGER_FILE,
  WitnessBackupRefused,
  WitnessLedgerError,
  appendWitness,
  assertLedgerAppendable,
  backupWitnessLedger,
  parseBackupTarget,
  verifyWitnessLedger,
  type WitnessLedgerReport,
} from './witness-ledger.ts';
import { BLOB_DIR, PUB_FILE, loadOrCreateKeys, loadPublicKey, readLedger, fingerprint, type Entry } from './ledger.ts';
import { verifyLedger, type Verdict } from './verify.ts';
import { startProxy } from './mcp/proxy.ts';
import { describe } from './show.ts';
import { recordStep, closeSession, type Stage } from './step.ts';
import { makeServer } from './serve.ts';

const BOLD = '\x1b[1m';
const DIM = '\x1b[2m';
const RED = '\x1b[31m';
const GREEN = '\x1b[32m';
const YELLOW = '\x1b[33m';
const OFF = '\x1b[0m';

const argv = process.argv.slice(2);
const command = argv[0];

function flag(name: string): string | undefined {
  const i = argv.indexOf(name);
  return i === -1 ? undefined : argv[i + 1];
}
const has = (name: string) => argv.includes(name);
/** Flags that stand alone. Every other `--flag` takes the word after it as its value. */
const SWITCHES = new Set(['--git', '--strict', '--json', '--rekor', '--failed', '--close', '--resume', '--rotate-on-resume']);
const positional = (): string | undefined => {
  for (let i = 1; i < argv.length; i++) {
    if (argv[i].startsWith('--')) {
      if (!SWITCHES.has(argv[i].split('=')[0])) i += 1;
      continue;
    }
    return argv[i];
  }
  return undefined;
};

function usage(code: number): never {
  console.error(
    [
      'usage:',
      '  acta init   [dir]',
      '  acta version',
      '  acta verify [dir] [--key recorder.pub] [--anchors anchors.jsonl] [--git [--repo path]] [--witness witness.json] [--strict] [--json]',
      '  acta verify --witnesses witnesses.jsonl [--json]',
      '  acta anchor [dir] [--to anchors.jsonl] [--append-to anchors.jsonl] [--git [--repo path]] [--github owner/name[:branch] [--github-path file]] [--rekor [--rekor-url url]] [--witness-out file] [--witness-ledger witnesses.jsonl]',
      '  acta witness backup [witnesses.jsonl | dir] --to <path | owner/name[:branch]> [--backup-path file]',
      '  acta witness add witness.json [--ledger witnesses.jsonl]',
      '  acta step   [dir] --agent <name> --stage <plan|create|verify|package|secure|release|configure|monitor|govern> --action <text> [--ref <link>] [--failed]',
      '  acta step   [dir] --close',
      '  acta serve  [--port 8080]',
      '  acta show   [dir]',
      '  acta mcp    [--dir .acta] [--resume [--rotate-on-resume]] [--anchor-every N] [--anchor-to file | --anchor-append-to file] -- <command> [args...]',
    ].join('\n'),
  );
  process.exit(code);
}

function ledgerDir(): string {
  return resolve(positional() ?? '.acta');
}

const REKOR_KEY_FILE = 'rekor-witness.key';

/** A dedicated Ed25519 identity for the Rekor witness role, separate from the recorder's own key — generated on first use and kept in the ledger dir as a raw 32-byte seed, hex-encoded, mode 0600. Reused across `anchor --rekor` calls so every witness this ledger files traces to the same key, which is what makes repeated submissions checkable as one continuing log rather than unrelated ones. */
function loadOrCreateRekorKey(dir: string): Buffer {
  const path = join(dir, REKOR_KEY_FILE);
  if (existsSync(path)) return Buffer.from(readFileSync(path, 'utf8').trim(), 'hex');
  const { privateKey } = generateKeyPairSync('ed25519');
  const seed = Buffer.from((privateKey.export({ format: 'jwk' }) as { d: string }).d, 'base64url');
  writeFileSync(path, seed.toString('hex') + '\n', { mode: 0o600 });
  return seed;
}

const colour = (status: Verdict['status']) => (status === 'verified' ? GREEN : status === 'consistent' ? YELLOW : RED);

switch (command) {
  case '--version':
  case 'version': {
    const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')) as { version: string };
    console.log(`acta ${pkg.version}`);
    break;
  }
  case 'init': {
    const dir = ledgerDir();
    const keys = loadOrCreateKeys(dir);
    console.log(`${dir}\nrecorder key ${fingerprint(keys.publicKey)}`);
    console.log(`${DIM}copy ${join(dir, PUB_FILE)} somewhere the agent cannot write; that copy is what \`acta verify --key\` should be given.${OFF}`);
    break;
  }

  case 'verify': {
    const witnessesPath = flag('--witnesses');
    if (witnessesPath) {
      // A different question from the ledger's own verdict: not "is this
      // session intact" but "does GitHub still agree with everything I was
      // once told it holds". It needs no session directory.
      if (!existsSync(resolve(witnessesPath))) {
        console.error(`${RED}no witness ledger at ${resolve(witnessesPath)}${OFF}: check the path. Nothing was checked.`);
        process.exit(3);
      }
      const report = verifyWitnessLedger(resolve(witnessesPath));
      if (has('--json')) console.log(JSON.stringify(report, null, 2));
      else printWitnessLedger(report, resolve(witnessesPath));
      process.exit(report.verdict === 'tampered' ? 1 : report.verdict === 'unreachable' ? 2 : report.verdict === 'empty' ? 3 : 0);
    }
    const dir = ledgerDir();
    const { entries, problems } = readLedger(dir);
    const keyPath = flag('--key');
    const anchorsPath = flag('--anchors');
    const witnessPath = flag('--witness');

    // A witness is not trusted just because the file says so: it is re-fetched
    // from GitHub by commit SHA and checked against the anchor it claims before
    // that anchor is allowed to count towards the verdict at all.
    let witness: GitHubWitness | undefined;
    let witnessCheck: { ok: boolean; unreachable?: boolean; findings: { code: string; severity: string; message: string }[] } | undefined;
    if (witnessPath) {
      witness = JSON.parse(readFileSync(resolve(witnessPath), 'utf8')) as GitHubWitness;
      witnessCheck = verifyGitHubWitness(witness);
    }

    const anchors = [
      ...(anchorsPath ? readAnchors(anchorsPath) : []),
      ...(has('--git') ? readGitAnchors({ cwd: flag('--repo') }) : []),
      ...(witness && witnessCheck?.ok ? [witness.anchor] : []),
    ];
    const verdict = verifyLedger(entries, {
      problems,
      trustedKey: keyPath ? loadPublicKey(keyPath) : undefined,
      anchors: anchorsPath || has('--git') || witness ? anchors : undefined,
      blob: (digest) => {
        const p = join(dir, BLOB_DIR, digest);
        return existsSync(p) ? readFileSync(p) : undefined;
      },
    });
    if (has('--json')) {
      console.log(JSON.stringify({ ...verdict, witness: witnessCheck }, null, 2));
    } else {
      printVerdict(verdict);
      if (witnessCheck) printWitnessCheck(witness!, witnessCheck);
    }
    const witnessTamper = witnessCheck?.findings.some((f) => f.severity === 'tamper') ?? false;
    const witnessUnreachable = witnessCheck !== undefined && !witnessCheck.ok && !witnessTamper;
    process.exit(verdict.status === 'tampered' || witnessTamper ? 1 : witnessUnreachable ? 2 : verdict.status === 'consistent' && has('--strict') ? 3 : 0);
  }

  case 'anchor': {
    const dir = ledgerDir();
    const { entries } = readLedger(dir);
    if (entries.length === 0) {
      console.error('nothing to anchor');
      process.exit(1);
    }
    const head = entries[entries.length - 1];
    const open = entries[0] as Extract<Entry, { kind: 'open' }>;
    const anchor = { session: open.session, seq: head.seq, hash: head.hash, at: new Date().toISOString() };
    const to = flag('--to');
    const appendTo = flag('--append-to');
    const github = flag('--github');
    const rekor = has('--rekor');
    // The witness ledger sits beside the anchors file by default, or in the
    // ledger directory when there is none. Checked before anything is written
    // or pushed: a damaged ledger must stop the run, not turn up afterwards.
    const witnessLedger = resolve(flag('--witness-ledger') ?? join(to ? dirname(resolve(to)) : appendTo ? dirname(resolve(appendTo)) : dir, WITNESS_LEDGER_FILE));
    if (github || rekor) {
      try {
        assertLedgerAppendable(witnessLedger);
      } catch (e) {
        console.error(`${RED}${(e as Error).message}${OFF}`);
        process.exit(1);
      }
    }
    if (to) writeAnchor(resolve(to), anchor);
    if (appendTo) {
      const support = appendOnlySupport();
      if (!support.supported) {
        console.error(`${RED}--append-to unavailable on ${support.platform}: ${support.reason}${OFF}`);
        console.error(`${DIM}use --to for a plain anchor; it is not append-only protected.${OFF}`);
        process.exit(1);
      }
      writeAppendOnlyAnchor(resolve(appendTo), anchor);
    }
    if (has('--git')) writeGitAnchor(anchor, { cwd: flag('--repo') });
    if (github) {
      const { repo, branch } = parseRepoSpec(github);
      const witness = writeGitHubAnchor(anchor, { repo, branch, path: flag('--github-path') });
      console.log(`${DIM}pushed to ${witness.repo}@${witness.branch} as ${witness.commitSha.slice(0, 12)} (${witness.committedAt})${OFF}`);
      try {
        appendWitness(witnessLedger, witness);
        console.log(`${DIM}witness filed in ${witnessLedger} — \`acta witness backup\` copies it somewhere the repo's owner cannot reach; until then a rewrite is not detectable.${OFF}`);
      } catch (e) {
        // The commit is already public. Do not lose the only record of it.
        console.error(`${RED}could not file the witness in ${witnessLedger}: ${(e as Error).message}${OFF}`);
        console.error(JSON.stringify(witness));
        process.exit(1);
      }
      const witnessOut = flag('--witness-out');
      if (witnessOut) {
        writeFileSync(resolve(witnessOut), JSON.stringify(witness, null, 2) + '\n');
        console.log(`${DIM}witness also written to ${witnessOut}${OFF}`);
      } else {
        console.log(JSON.stringify(witness));
      }
    }
    if (rekor) {
      const secretKey = loadOrCreateRekorKey(dir);
      const rekorUrl = flag('--rekor-url');
      let witness: RekorWitness;
      try {
        witness = writeRekorAnchor(anchor, { secretKey, rekorUrl });
      } catch (e) {
        console.error(`${RED}could not submit to Rekor: ${(e as Error).message}${OFF}`);
        process.exit(1);
      }
      console.log(`${DIM}submitted to ${witness.rekorUrl} as ${witness.uuid.slice(0, 12)}… (logIndex ${witness.logIndex})${OFF}`);
      try {
        appendWitness(witnessLedger, witness);
        console.log(`${DIM}witness filed in ${witnessLedger} — a second Rekor witness in the same ledger gets cross-checked for log consistency on \`acta verify --witnesses\`.${OFF}`);
      } catch (e) {
        // The entry is already public. Do not lose the only record of it.
        console.error(`${RED}could not file the witness in ${witnessLedger}: ${(e as Error).message}${OFF}`);
        console.error(JSON.stringify(witness));
        process.exit(1);
      }
      const witnessOut = flag('--witness-out');
      if (witnessOut) {
        writeFileSync(resolve(witnessOut), JSON.stringify(witness, null, 2) + '\n');
        console.log(`${DIM}witness also written to ${witnessOut}${OFF}`);
      } else {
        console.log(JSON.stringify(witness));
      }
    }
    console.log(formatAnchor(anchor));
    break;
  }

  case 'witness': {
    const sub = argv[1];
    // Positional args after the subcommand: skip every `--flag value` pair.
    const rest: string[] = [];
    for (let i = 2; i < argv.length; i++) {
      if (argv[i].startsWith('--')) i += 1;
      else rest.push(argv[i]);
    }
    const ledgerArg = (p: string | undefined) => {
      const target = resolve(p ?? '.acta');
      return existsSync(target) && statSync(target).isDirectory() ? join(target, WITNESS_LEDGER_FILE) : target;
    };
    try {
      if (sub === 'backup') {
        const to = flag('--to');
        if (!to) usage(2);
        const ledgerPath = ledgerArg(rest[0]);
        const target = parseBackupTarget(to, { githubPath: flag('--backup-path') });
        const result = backupWitnessLedger(ledgerPath, target);
        const verb = result.status === 'unchanged' ? 'already current' : result.status;
        console.log(`${GREEN}${verb}${OFF}  ${result.where}  ${result.total} record(s)${result.appended ? `, ${result.appended} written` : ''}${result.commitSha ? `  commit ${result.commitSha.slice(0, 12)}` : ''}`);
        if (target.kind === 'github') console.log(`${DIM}a GitHub backup is only as private as that repository; a public one shows your session ids.${OFF}`);
      } else if (sub === 'add') {
        if (!rest[0]) usage(2);
        const witness = JSON.parse(readFileSync(resolve(rest[0]), 'utf8')) as GitHubWitness | RekorWitness;
        const providerName = witness.provider === 'github' ? 'GitHub' : 'Rekor';
        const check = witness.provider === 'github' ? verifyGitHubWitness(witness) : verifyRekorWitness(witness);
        if (!check.ok) {
          if (witness.provider === 'github') printWitnessCheck(witness, check);
          else for (const f of check.findings) console.log(`  ${f.severity.padEnd(6)} ${f.code.padEnd(24)} ${f.message}`);
          console.error(`${RED}not filed: ${providerName} does not confirm this witness right now.${OFF}`);
          process.exit(check.unreachable && !check.findings.some((f) => f.severity === 'tamper') ? 2 : 1);
        }
        const ledgerPath = ledgerArg(flag('--ledger'));
        const { appended } = appendWitness(ledgerPath, witness);
        console.log(appended ? `${GREEN}filed${OFF}  ${describeWitnessLine(witness)}  in ${ledgerPath}` : `${DIM}already in ${ledgerPath}${OFF}`);
      } else {
        usage(2);
      }
    } catch (e) {
      if (e instanceof WitnessBackupRefused) {
        console.error(`${RED}${BOLD}${e.code}${OFF}  ${e.message}`);
        process.exit(1);
      }
      if (e instanceof WitnessLedgerError) {
        console.error(`${RED}${e.code}${OFF}  ${e.message}`);
        process.exit(1);
      }
      console.error(`${RED}${(e as Error).message.trim()}${OFF}`);
      process.exit(2);
    }
    break;
  }

  case 'step': {
    const dir = ledgerDir();
    if (has('--close')) {
      try {
        closeSession(dir);
      } catch (e) {
        console.error((e as Error).message);
        process.exit(2);
      }
      break;
    }
    const agent = flag('--agent');
    const stage = flag('--stage');
    const action = flag('--action');
    if (!agent || !stage || !action) usage(2);
    try {
      recordStep(dir, { agent, stage: stage as Stage, action, ref: flag('--ref'), ok: !has('--failed') });
    } catch (e) {
      console.error((e as Error).message);
      process.exit(2);
    }
    break;
  }

  case 'serve': {
    const port = Number(flag('--port') ?? process.env.PORT ?? 8080);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      console.error(`--port must be a whole number from 1 to 65535, not ${JSON.stringify(flag('--port') ?? process.env.PORT)}`);
      process.exit(2);
    }
    makeServer().listen(port, '0.0.0.0', () => console.log(`acta checker on :${port}`));
    break;
  }

  case 'show': {
    const dir = ledgerDir();
    const { entries, problems } = readLedger(dir);
    for (const p of problems) console.log(`${RED}line ${p.line}: ${p.message}${OFF}`);
    for (const e of entries) console.log(describe(e));
    if (problems.length > 0) process.exitCode = 1;
    break;
  }

  case 'mcp': {
    const sep = argv.indexOf('--');
    const target = sep === -1 ? [] : argv.slice(sep + 1);
    if (target.length === 0) usage(2);
    const every = flag('--anchor-every');
    if (every !== undefined && !(Number.isInteger(Number(every)) && Number(every) > 0)) {
      console.error(`--anchor-every must be a whole number above 0, not ${JSON.stringify(every)}`);
      process.exit(2);
    }
    const anchorAppendTo = flag('--anchor-append-to');
    if (anchorAppendTo) {
      const support = appendOnlySupport();
      if (!support.supported) {
        console.error(`${RED}--anchor-append-to unavailable on ${support.platform}: ${support.reason}${OFF}`);
        console.error(`${DIM}use --anchor-to for a plain sink; it is not append-only protected.${OFF}`);
        process.exit(1);
      }
    }
    const anchorTo = anchorAppendTo ?? flag('--anchor-to');
    startProxy(target[0], target.slice(1), {
      dir: resolve(flag('--dir') ?? '.acta'),
      actor: flag('--actor'),
      anchorEvery: every ? Number(every) : undefined,
      anchorTo: anchorTo ? resolve(anchorTo) : undefined,
      anchorAppendOnly: anchorAppendTo !== undefined,
      resume: has('--resume') || has('--rotate-on-resume'),
      rotateOnResume: has('--rotate-on-resume'),
      onAnchor: (line) => console.error(line),
    });
    break;
  }

  default:
    usage(command === undefined || command === '--help' ? 0 : 2);
}

function printVerdict(v: Verdict) {
  console.log(`${BOLD}${colour(v.status)}${v.status.toUpperCase()}${OFF}  ${v.entries} entries` + (v.head ? `  head seq ${v.head.seq} ${v.head.hash.slice(0, 12)}…` : ''));
  if (v.anchoredTo) console.log(`${DIM}anchored at seq ${v.anchoredTo.seq}${OFF}`);
  for (const f of v.findings) {
    const c = f.severity === 'tamper' ? RED : f.severity === 'warn' ? YELLOW : DIM;
    console.log(`  ${c}${f.severity.padEnd(6)}${OFF} ${f.code.padEnd(18)} ${f.seq !== undefined ? `@${f.seq}`.padEnd(5) : '     '} ${f.message}`);
  }
  if (v.status === 'consistent') {
    console.log(`${YELLOW}consistent is not verified.${OFF} still missing:`);
    for (const m of v.missing) console.log(`  - ${m}`);
  }
}

/** One summary line per ledger record — the fields differ by provider, the shape of the line does not. */
function describeWitnessLine(w: GitHubWitness | RekorWitness): string {
  return w.provider === 'github'
    ? `${w.commitSha.slice(0, 12)}  ${w.repo}@${w.branch} ${w.path}:${w.line}  seq ${w.anchor.seq}  ${w.anchor.session.slice(0, 8)}  ${w.committedAt}`
    : `${w.uuid.slice(0, 12)}  ${w.rekorUrl.replace(/^https?:\/\//, '')} logIndex ${w.logIndex}  seq ${w.anchor.seq}  ${w.anchor.session.slice(0, 8)}`;
}

function printWitnessLedger(report: WitnessLedgerReport, path: string) {
  const sev = (s: string) => (s === 'tamper' ? RED : s === 'warn' ? YELLOW : DIM);
  for (const f of report.ledgerFindings) console.log(`${RED}${f.code}${OFF}  ${f.message}`);
  for (const r of report.records) {
    const colourOf = r.status === 'OK' ? GREEN : r.status === 'WITNESS_UNREACHABLE' ? YELLOW : RED;
    console.log(`${colourOf}${r.status.padEnd(22)}${OFF} ${describeWitnessLine(r.witness)}`);
    for (const f of r.findings) console.log(`  ${sev(f.severity)}${f.severity.padEnd(6)}${OFF} ${f.code.padEnd(24)} ${f.message}`);
  }
  const n = report.records.length;
  const count = `${n} record${n === 1 ? '' : 's'} in ${path}`;
  const providers = new Set(report.records.map((r) => r.witness.provider));
  const providerWord = providers.size === 0 ? 'its provider' : providers.size === 1 ? [...providers][0] === 'github' ? 'GitHub' : 'Rekor' : 'its provider';
  if (report.verdict === 'clean') console.log(`${BOLD}${GREEN}CLEAN${OFF}  ${count}, every one still confirmed, and no log has lost a line — or a state — it had.`);
  else if (report.verdict === 'tampered') {
    const bad = report.records.filter((r) => r.findings.some((f) => f.severity === 'tamper')).length;
    console.log(`${BOLD}${RED}TAMPERED${OFF}  ${bad} of ${count} failed. Your ledger proves these existed; ${providerWord} no longer agrees.`);
  } else if (report.verdict === 'unreachable') {
    const bad = report.records.filter((r) => r.status === 'WITNESS_UNREACHABLE').length;
    console.log(`${BOLD}${YELLOW}UNREACHABLE${OFF}  ${providerWord} did not answer for ${bad} of ${count}. That is not a finding either way; try again.`);
  } else console.log(`${BOLD}${YELLOW}EMPTY${OFF}  ${path} holds no records, so there is nothing to check.`);
}

function printWitnessCheck(w: GitHubWitness, check: { ok: boolean; unreachable?: boolean; findings: { code: string; severity: string; message: string }[] }) {
  const label = check.ok ? `${GREEN}WITNESSED${OFF}` : check.unreachable && !check.findings.some((f) => f.severity === 'tamper') ? `${YELLOW}WITNESS UNREACHABLE${OFF}` : `${RED}WITNESS FAILED${OFF}`;
  console.log(`${label}  ${w.repo}@${w.commitSha.slice(0, 12)}  ${w.path}:${w.line}`);
  for (const f of check.findings) {
    const c = f.severity === 'tamper' ? RED : f.severity === 'warn' ? YELLOW : DIM;
    console.log(`  ${c}${String(f.severity).padEnd(6)}${OFF} ${f.code.padEnd(24)} ${f.message}`);
  }
}
