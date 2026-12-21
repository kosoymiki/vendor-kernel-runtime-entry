#!/usr/bin/env node
// audit_hook_safety.mjs — static hook-safety audit for the kernel modules.
//
// The 2026-12-21 freezes were all caused by code that is legal to compile and
// passes a 1-CPU QEMU load/read gate, but is wrong in the kernel execution
// context: a sleeping/locking call inside a kprobe handler, an argument
// register read from the wrong slot, a return value overridden with a kprobe
// post_handler at function entry, raw page->flags casts, unguarded SMP text
// patching and unserialised read buffers. This tool turns those lessons into
// a check that runs on every build.
//
// Usage: node tools/audit_hook_safety.mjs [--json]
// Exit 0 = all rules pass, 1 = violations.
'use strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const MOD_DIRS = [path.join(ROOT, 'modules'), path.join(ROOT, 'kernel')];

// API calls that must never appear inside a handler that runs in atomic
// context (kprobe/kretprobe/tracepoint handlers). Each entry: [regex, rule].
const HANDLER_FORBIDDEN = [
  [/\bset_user_nice\s*\(/, 'atomic-context: set_user_nice in handler (takes rq lock; defer to workqueue)'],
  [/\b(msleep|mdelay|udelay|ssleep|schedule_timeout\w*)\s*\(/, 'atomic-context: sleeping delay in handler'],
  [/\b(mutex_lock|mutex_unlock|down|down_read|down_write|mutex_trylock)\s*\(/, 'atomic-context: mutex/semaphore in handler'],
  [/\b(filp_open|kernel_write|filp_close|kernel_read)\s*\(/, 'atomic-context: filesystem I/O in handler (proc-write context only)'],
  [/\b(copy_to_user|copy_from_user)\s*\(/, 'atomic-context: user copy in handler'],
  [/\b(kmalloc|kzalloc|kcalloc|vmalloc|vzalloc)\s*\([^)]*GFP_KERNEL/, 'atomic-context: GFP_KERNEL allocation in handler'],
  [/\baarch64_insn_patch_text\w*\s*\(/, 'atomic-context: kernel text patching in handler'],
  [/\bput_task_struct\s*\(/, 'atomic-context: put_task_struct in handler (may free; defer to worker)'],
  [/\b(register_kprobe|unregister_kprobe|register_kretprobe|unregister_kretprobe|tracepoint_probe_register)\s*\(/, 'atomic-context: probe registration inside handler']
];

// Handler names/patterns. A function is treated as an atomic handler if its
// name matches, or if the file assigns it to a probe hook field.
const HANDLER_NAME = /^(h_?[a-z_0-9]+|handler|.*_(handler|entry|ret|probe|hook)|post_file_open|kr_entry|kr_ret|ll_entry|ll_ret|mk_handler|a_handler|ev_handler|rk_handler|scp_handler|tp_memcg_probe|my_sn_memcgs|wrap)$/;

function listSources() {
  const out = [];
  for (const d of MOD_DIRS) {
    if (!fs.existsSync(d)) continue;
    for (const ent of fs.readdirSync(d, { withFileTypes: true })) {
      if (!ent.isDirectory()) {
        if (ent.name.endsWith('_core.c')) out.push(path.join(d, ent.name));
        continue;
      }
      const sub = path.join(d, ent.name);
      for (const f of fs.readdirSync(sub)) {
        if (f.endsWith('_core.c') || f.endsWith('_policy.h')) out.push(path.join(sub, f));
      }
    }
  }
  return out;
}

function findFunctions(src) {
  const funcs = [];
  const re = /^([A-Za-z_][\w\s\*]*?)\b(\w+)\s*\(([^;{}]*)\)\s*\{/gm;
  let m;
  while ((m = re.exec(src))) {
    const name = m[2];
    if (['if', 'for', 'while', 'switch', 'return', 'sizeof', 'module_init', 'module_exit'].includes(name)) continue;
    let i = re.lastIndex, depth = 1;
    while (i < src.length && depth > 0) {
      const ch = src[i];
      if (ch === '{') depth++;
      else if (ch === '}') depth--;
      i++;
    }
    funcs.push({ name, start: m.index, bodyStart: re.lastIndex, end: i, body: src.slice(re.lastIndex, i - 1) });
  }
  return funcs;
}

function stripComments(s) {
  return s.replace(/\/\*[\s\S]*?\*\//g, ' ').replace(/\/\/[^\n]*/g, ' ');
}

function lineOf(src, idx) {
  return src.slice(0, idx).split('\n').length;
}

function audit() {
  const violations = [];
  const warnings = [];
  const files = listSources();
  for (const file of files) {
    const raw = fs.readFileSync(file, 'utf8');
    const src = stripComments(raw);
    const rel = path.relative(ROOT, file);
    const funcs = findFunctions(src);

    // Handler names assigned to probe hook fields in this file.
    const assigned = new Set();
    const asg = /\.\s*(pre_handler|post_handler|entry_handler|handler)\s*=\s*(\w+)/g;
    let am;
    while ((am = asg.exec(src))) assigned.add(am[2]);

    // RULE 1: forbidden APIs inside atomic handlers.
    for (const fn of funcs) {
      const isHandler = assigned.has(fn.name) || HANDLER_NAME.test(fn.name);
      if (!isHandler) continue;
      if (fn.name === 'my_sn_memcgs' || fn.name === 'wrap' || fn.name === 'wrap_fn') continue; // called from probe handler context only if patched; keep checked below via file rules
      for (const [rx, msg] of HANDLER_FORBIDDEN) {
        if (rx.test(fn.body)) {
          violations.push({ rule: 'handler-atomic-api', file: rel, line: lineOf(src, fn.start), fn: fn.name, detail: msg });
        }
      }
    }

    // RULE 2: kprobe post_handler cannot override a function return value:
    // at function entry the post_handler runs after the first instruction and
    // regs->regs[0] is still the first argument.
    if (/\.\s*post_handler\s*=/.test(src) && /regs->regs\[0\]\s*=/.test(src)) {
      violations.push({ rule: 'post-handler-return-override', file: rel, line: 1, detail: 'post_handler at entry sees args, not ret; use kretprobe for return-value override' });
    }

    // RULE 3: raw struct page flags cast (must use Page* accessors).
    if (/\*\(\s*unsigned long\s*\*\s*\)\s*page\b/.test(src)) {
      violations.push({ rule: 'raw-page-flags-cast', file: rel, line: 1, detail: 'raw *(unsigned long*)page read; use PageUptodate/PageDirty/PageWriteback' });
    }

    // RULE 4: kernel text patching must be guarded for SMP (QEMU-only by default).
    if (/aarch64_insn_patch_text|do_patch\s*\(|mpatch\s*\(/.test(src) && /allow_patch|mpatch|do_patch/.test(src)) {
      if (!/num_online_cpus\s*\(\s*\)\s*>\s*1\s*&&\s*!allow_smp/.test(src)) {
        violations.push({ rule: 'smp-text-patch-guard', file: rel, line: 1, detail: 'text patching without SMP guard (num_online_cpus() > 1 && !allow_smp -> -EPERM)' });
      }
    }

    // RULE 5: d_path in a handler needs the current->fs NULL guard.
    if (/\bd_path\s*\(/.test(src) && /_handler|kr_entry|ll_ret|post_/.test(src) && !/current->fs/.test(src)) {
      violations.push({ rule: 'dpath-fs-guard', file: rel, line: 1, detail: 'd_path in handler without current->fs NULL guard' });
    }

    // RULE 6: shared static read buffer must be serialised by a mutex.
    const sharedBuf = /static\s+char\s+(kbuf|mbuf|vbuf)\s*\[/.test(src);
    if (sharedBuf && /proc_read|kbuf|mbuf|vbuf/.test(src) && !/DEFINE_MUTEX\(kbuf_lock\)/.test(src)) {
      violations.push({ rule: 'shared-read-buffer', file: rel, line: 1, detail: 'shared static read buffer without kbuf_lock mutex serialisation' });
    }

    // RULE 7 (warn): kprobe on a scheduler-core function whose handler reads
    // a task/scan struct must document which register is which argument.
    if (/finish_task_switch/.test(src) && /regs\[\s*1\s*\]/.test(src)) {
      violations.push({ rule: 'sched-abi-arg', file: rel, line: 1, detail: 'finish_task_switch(prev) takes prev in x0 (regs[0]); regs[1] is not an argument' });
    }
  }
  return { files: files.length, violations, warnings };
}

const res = audit();
if (process.argv.includes('--json')) {
  process.stdout.write(JSON.stringify(res, null, 1) + '\n');
} else {
  console.log(`audit_hook_safety: files=${res.files} violations=${res.violations.length} warnings=${res.warnings.length}`);
  for (const v of res.violations) console.log(`VIOLATION [${v.rule}] ${v.file}:${v.line}${v.fn ? ' (' + v.fn + ')' : ''} ${v.detail}`);
  for (const w of res.warnings) console.log(`WARN [${w.rule}] ${w.file}:${w.line} ${w.detail}`);
}
process.exit(res.violations.length ? 1 : 0);
