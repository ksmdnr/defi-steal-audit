# Playbook: Auditing Closed-Source Solana Programs

Many Solana programs that hold real funds publish no source. This playbook
recovers enough structure to audit them for direct-steal flaws: missing
authority checks, unvalidated accounts, and unsafe cross-program
invocations. It is a defensive workflow — the goal is to find and report
flaws, and every step uses public chain data.

## Step 1: Find the Anchor IDL

If the program was built with Anchor, its IDL may be published on-chain in
the IDL account derived from the program id, or in public registries and
explorer pages. The IDL gives you instruction names, account lists, and
argument types — the skeleton of the audit. Check, in order:

1. The program's IDL account on-chain (Anchor stores it at a PDA seeded
   from the program id).
2. Explorer pages for the program id (Solana Explorer, Solscan) and any
   IDL registries they link.
3. The project's public repositories and documentation — frontends ship
   IDLs and client code that reveal instruction layouts even when the
   program source is closed.

If no IDL exists, proceed to bytecode recovery; instruction names can
often be recovered from strings in Step 3.

## Step 2: Dump the program bytecode

```bash
solana program dump <PROGRAM_ID> -o program.so
```

This fetches the deployed BPF (eBPF) ELF from the chain. Record the slot
and the program's upgrade authority alongside the dump: if the program is
upgradeable, note who can upgrade it and whether the dumped bytecode is
the version actually executing. Audit the bytes that hold the money, not
a repository that may have drifted.

## Step 3: Recover instruction names from strings

```bash
strings -n 6 program.so | sort -u
```

Anchor programs embed instruction names, error messages, and account
names as string literals. Harvest them: they reconstruct the instruction
dispatch table and often name the authority accounts each instruction
expects (`authority`, `admin`, `owner`, `payer`, …). Panic messages and
`require!` strings are especially valuable — they mark the checks the
developer remembered to write, which tells you where to look for the ones
they forgot.

## Step 4: Decompile with Ghidra (eBPF) or sol-azy

Load `program.so` into Ghidra with the eBPF processor language
`eBPF:LE:64:default` (the SLEIGH module ships with recent Ghidra
releases; older versions need the community eBPF extension). Run the
auto-analysis, then work from the entrypoint: Solana programs dispatch on
an instruction discriminator, so locate the switch that routes to
per-instruction handlers and rename them from the strings recovered in
Step 3.

`sol-azy` is a purpose-built alternative that understands Solana's BPF
syscalls and Anchor conventions; it is often faster for a first pass,
with Ghidra as the fallback for handlers sol-azy renders poorly.

Practical tips:

- Anchor's discriminator is the first 8 bytes of
  `sha256("global:<instruction_name>")`; precompute discriminators for
  every recovered instruction name to label dispatch cases immediately.
- Syscall names (`sol_invoke_signed`, `sol_log`, …) appear as imports;
  cross-reference `sol_invoke_signed` to find every CPI site.
- Decompile in chunks. A 300 KB program yields thousands of functions;
  analyse one instruction handler at a time and keep a running map of
  account indices to roles.

## Step 5: Analyse handler by handler

For each instruction handler, answer four questions:

1. **Authority.** Does the handler verify that the signer is the stored
   authority (a PDA or a state account field) before moving value? Look
   for the comparison against the authority account's key — its absence
   on a withdraw, mint, or config instruction is a direct steal.
2. **Account validation.** Are passed accounts checked against expected
   owners, mints, and PDAs (seeds + bump)? Unvalidated accounts let an
   attacker substitute a fake token account, a fake oracle, or a
   lookalike state account.
3. **CPI targets.** For every `invoke`/`invoke_signed`, is the target
   program id pinned to the expected program (token program, system
   program, a known DEX)? A CPI to a caller-supplied program id is the
   Solana analogue of a dangerous delegatecall.
4. **Arithmetic and state ordering.** Are amounts checked before state is
   written and value moved? Solana has no reentrancy in the EVM sense,
   but partial state updates followed by a failing CPI, or unchecked
   arithmetic on share/liquidity counters, produce the same phantom-
   accounting drains.

## Step 6: Report blind spots honestly

Decompilation recovers logic, not intent. Where a handler cannot be
fully reconstructed — obfuscated dispatch, stripped strings, a CPI into
another closed program — record it as a blind spot in the report with
what was recovered and what remains unknown. A finding that depends on
unrecovered code is a hypothesis, and the report must say so.

## Checklist

- [ ] Program id, slot, upgrade authority recorded
- [ ] IDL recovered, or its absence recorded
- [ ] Bytecode dumped from chain, hash noted
- [ ] Instruction names recovered (IDL or strings)
- [ ] Every handler checked for authority, account validation, CPI pinning
- [ ] Value-moving instructions traced end to end
- [ ] Blind spots listed
