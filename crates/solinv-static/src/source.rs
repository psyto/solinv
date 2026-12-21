//! Declared account types from an Anchor program's source.
//!
//! The IDL cannot tell `Account<'info, T>` from `UncheckedAccount<'info>`
//! (Anchor strips the `/// CHECK:` line from `docs`), and that is the
//! distinction that matters: a typed slot's owner and discriminator are
//! checked by Anchor, an unchecked one's by hand. The source says which.
//!
//! Text, not a parser: one field per line, as rustfmt writes them. A
//! field this misses is reported as "not found in source", never guessed.
//! Each slot also keeps the constraints written in its `#[account(...)]`
//! and where it is declared, which is what `solinv diff` compares.

use anyhow::{Context, Result};
use regex::Regex;
use crate::idl::{Idl, IdlAccount, IdlAccountItem, IdlInstruction, IdlPda, SlotKind};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;
use std::fs;
use std::path::Path;

enum Field {
    Kind(SlotKind),
    /// A type the reader does not recognise: left unplaced.
    Unknown,
    /// A nested `#[derive(Accounts)]` struct, by name.
    Composite(String),
}

/// The constraints written in a field's `#[account(...)]` attribute.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Attrs {
    pub mutable: bool,
    pub signer: bool,
    pub seeds: bool,
    pub address: bool,
    pub owner: bool,
    pub has_one: Vec<String>,
    /// The `address`, `token::mint` and `token::authority` values, as
    /// written (whitespace collapsed, error dropped): with `has_one` and
    /// `constraint` they say one key equals another, in different words.
    pub address_expr: Option<String>,
    pub token_mint: Option<String>,
    pub token_owner: Option<String>,
    /// Each `constraint = <expr>`, whitespace collapsed, error dropped.
    pub constraints: Vec<String>,
    /// `close = <target>`: when the instruction ends Anchor sends the
    /// lamports to the target, clears the data and hands the account back
    /// to the system program.
    pub close: Option<String>,
    /// `init` (not `init_if_needed`, which also accepts an existing
    /// account): the account is created here.
    pub init: bool,
    /// `init_if_needed`: like `init`, a non-PDA one must sign.
    pub init_if_needed: bool,
    /// `associated_token::authority`: the account is the one associated
    /// token account of that authority and mint. `token::authority` and
    /// `token::mint` are not: one authority can own many token accounts.
    pub token_authority: bool,
    /// The names in the `seeds` and `address` values, `"::"` marking a
    /// constant as in `keyed_constraints`.
    pub seed_names: Vec<String>,
    pub address_names: Vec<String>,
    /// The names in `associated_token::authority`.
    pub authority_names: Vec<String>,
    /// The names in each `constraint` that compares a `.key()`, with
    /// `"::"` standing for an upper-case constant (`VAULT_ID`, `crate::ID`): it fixes
    /// this slot's identity when it names this slot and something else.
    /// What the comparison says is not checked.
    pub keyed_constraints: Vec<Vec<String>>,
    /// The names (not field selectors: `a` in `a.b`, never `b`) in each
    /// `seeds`, `address`, `token::authority` and `associated_token::*`
    /// value. Each names a slot this one is tied to.
    pub refs: Vec<String>,
    /// Each vipers `assert_keys_eq!` / `assert_keys_neq!` in an
    /// `impl Validate` that the handler's `#[access_control]` runs, with
    /// this slot as its first argument naming a slot: arguments sorted,
    /// paths from the instruction's root, e.g.
    /// `assert_keys_eq!(common.bank.crate_mint, common.crate_mint)`.
    pub validate: Vec<String>,
    /// For each `assert_keys_eq!` above, the slots its arguments name
    /// (full paths) and `"::"` for a constant: like `keyed_constraints`.
    pub validate_keys: Vec<Vec<String>>,
    /// Checks at the top level of the handler body naming this slot first
    /// (#12): `require!` / `require_eq!` / `require_keys_eq!` and their
    /// kin, and `if <cond> { return Err(..) }`, with `ctx.accounts.` and
    /// whitespace dropped, e.g. `if!authority.is_signer`.
    pub body: Vec<String>,
    /// For each body check that requires two keys equal, the slots it
    /// names and `"::"` for a constant: like `validate_keys`.
    pub body_keys: Vec<Vec<String>>,
    /// The calls the handler passes this slot to (`ctx.accounts.<slot>`
    /// in the arguments) that reach a fn of this source rejecting on an
    /// owner, a discriminator or a key: where a check moved out of the
    /// declaration may have gone.
    pub handed: Vec<Handed>,
}

/// One call a handler passes a slot to, and what the fns it reaches —
/// it and the fns of this source they call, a few calls deep — reject
/// on, anywhere in their bodies. Which account each check reads is not
/// followed: a reviewer confirms that.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Handed {
    /// As written: `SparseSwapTickSequenceBuilder::try_from`.
    pub call: String,
    pub file: String,
    pub line: usize,
    /// Every slot the same call is passed, full paths.
    pub with: Vec<String>,
    pub owner: bool,
    pub discriminator: bool,
    /// When the called fn itself compares parameters' owners: the slots
    /// passed as those. `None` when only fns it calls do (an account in a
    /// `Vec` the callee walks cannot be followed there).
    pub owner_on: Option<Vec<String>>,
    /// Key comparisons the called fn itself rejects unless equal: (the
    /// slot whose key is compared, the slot whose data it is compared
    /// with, or `None` for a value the fn computed). What a `has_one`
    /// tying the second to the first may have become.
    pub keyed: Vec<(String, Option<String>)>,
}

/// One account slot as the source declares it.
#[derive(Clone, Debug)]
pub struct Slot {
    /// `None` when the type is not one the reader recognises.
    pub kind: Option<SlotKind>,
    /// The type's name under `Box<` / `Option<`: `Account`, `Signer`, …
    pub ty: String,
    /// The whole type, whitespace and `Box<…>` removed: tells
    /// `Account<'info, Config>` from `Account<'info, Vault>`.
    pub full_ty: String,
    /// Wrapped in `Option<…>`: the account may be left out.
    pub optional: bool,
    /// Its `/// CHECK:` comment calls it deprecated: kept in the account
    /// list for compatibility (`/// CHECK: Deprecated: … kept for
    /// compatibility.`).
    pub deprecated: bool,
    pub attrs: Attrs,
    /// Where the field is declared, for annotations.
    pub file: String,
    pub line: usize,
    /// Position in the instruction's account list, composites flattened
    /// in place, as Anchor lays the accounts out.
    pub order: usize,
}

/// Declared slots per (instruction, dotted slot path).
pub struct SourceKinds {
    map: HashMap<(String, String), Slot>,
    /// Body checks that name no slot (they read a local), per instruction.
    ix_checks: HashMap<String, Vec<String>>,
    /// Where each instruction's handler is declared.
    handlers: HashMap<String, (String, usize)>,
    /// Instructions a fn of which does nothing but fail (`err!(..)`), or
    /// hands off to one that does: retired, nothing they guarded runs.
    disabled: HashSet<String>,
    /// `#[account]` data structs: their fields, `(name, type)` in order.
    data: HashMap<String, Vec<(String, String)>>,
}

/// One check read from a handler body, before it is attached.
struct BodyCheck {
    text: String,
    /// `ctx.accounts.<path>` references, as path segments.
    refs: Vec<Vec<String>>,
    constant: bool,
    /// Requires two keys to be equal: ties the accounts it names.
    ties: bool,
}

/// `assert_keys_eq!` / `assert_keys_neq!` calls and `self.<field>.validate()`
/// calls in one `impl Validate for <struct>`.
#[derive(Default)]
struct ValidateImpl {
    checks: Vec<(bool, [String; 2])>,
    calls: Vec<String>,
}

struct RawField {
    name: String,
    field: Field,
    ty: String,
    full_ty: String,
    optional: bool,
    deprecated: bool,
    attrs: Attrs,
    file: String,
    line: usize,
}

impl SourceKinds {
    pub fn is_empty(&self) -> bool {
        !self.map.values().any(|s| s.kind.is_some())
    }

    pub fn get(&self, ix: &str, path: &str) -> Option<SlotKind> {
        self.slot(ix, path).and_then(|s| s.kind)
    }

    pub fn slot(&self, ix: &str, path: &str) -> Option<&Slot> {
        self.map.get(&(ix.to_string(), path.to_string()))
    }

    /// A data account (`Account`, `AccountLoader`, `InterfaceAccount`)
    /// whose identity no attribute fixes: no `seeds`, `address`,
    /// `associated_token::authority` or `has_one` on it naming another
    /// slot or a constant (`seeds` of literals alone count; an
    /// instruction argument does not), no `&&` clause of a `constraint`
    /// on it naming it and another slot or constant beside a `.key()`,
    /// no other slot's `has_one` or identity-fixing value naming it
    /// (`vault.key() == pool.load()?.vault` ties `pool` too: the pool
    /// the caller picks is what the vault is checked against), and not
    /// created by `init`. Anchor checks its owner and type, so
    /// unless the handler body compares its key (not read), a caller can
    /// pass any account of the type. Names in another slot's attribute
    /// are resolved among that slot's siblings.
    pub fn unbound(&self, ix: &str, path: &str) -> bool {
        let Some(s) = self.slot(ix, path) else { return false };
        if s.kind != Some(SlotKind::Typed)
            || !matches!(s.ty.as_str(), "Account" | "AccountLoader" | "InterfaceAccount")
        {
            return false;
        }
        let a = &s.attrs;
        if a.init {
            return false;
        }
        // An `assert_keys_eq!` or a handler check requiring its key equal
        // to another slot's or a constant.
        if self.map.iter().any(|((i, _), t)| {
            i == ix
                && t.attrs
                    .validate_keys
                    .iter()
                    .chain(&t.attrs.body_keys)
                    .any(|c| c.iter().any(|n| n == path) && c.iter().any(|n| n != path))
        }) {
            return false;
        }
        // A name in slot `p`'s attribute, resolved among `p`'s siblings.
        let resolve = |p: &str, n: &str| format!("{}{n}", p.rfind('.').map_or("", |i| &p[..=i]));
        // A keyed constraint on `p` ties `path` when it names `path` and
        // another slot of the instruction or a constant — not only
        // `path`, and not an instruction argument.
        // `x.key` (no `()`) compares an address only when `x` is an
        // `AccountInfo`-like slot; on `Account<T>` it reads a data field.
        let address_field = |p: &str, recv: &str| {
            self.slot(ix, &resolve(p, recv)).is_some_and(|s| {
                matches!(s.ty.as_str(), "AccountInfo" | "UncheckedAccount" | "Signer" | "SystemAccount" | "Program" | "Sysvar")
            })
        };
        let ties = |p: &str, c: &[String]| {
            c.iter().filter_map(|n| n.strip_prefix("@key:")).all(|recv| address_field(p, recv))
                && c.iter().any(|n| resolve(p, n) == path)
                && c.iter().any(|n| {
                    n == "::" || {
                        let q = resolve(p, n);
                        q != path && self.map.contains_key(&(ix.to_string(), q))
                    }
                })
        };
        // Another slot of the instruction, or a constant — not an
        // instruction argument, which the caller picks.
        let fixed = |n: &String| {
            n == "::" || {
                let q = resolve(path, n);
                q != path && self.map.contains_key(&(ix.to_string(), q))
            }
        };
        // Seeds of literals alone name one address; seeds or an address
        // built only from arguments name whichever the caller picks.
        let seeds_fix = a.seeds
            && (a.seed_names.iter().all(|n| n == "::") || a.seed_names.iter().any(fixed));
        // `has_one = x` compares against `x.key()`, and `x` may be an
        // instruction argument as well as a slot.
        if seeds_fix
            || a.has_one.iter().any(|n| n != "::" && fixed(n))
            || (a.address && a.address_names.iter().any(fixed))
            || (a.token_authority && a.authority_names.iter().any(fixed))
        {
            return false;
        }
        !self.map.iter().any(|((i, p), t)| {
            i == ix && {
                let named = |n: &String| p != path && resolve(p, n) == path;
                t.attrs.has_one.iter().any(named)
                    || t.attrs.refs.iter().any(named)
                    || t.attrs.keyed_constraints.iter().any(|c| ties(p, c))
            }
        })
    }

    /// Entry PDAs written under a gate their seeds do not name (#18):
    /// in one instruction, a data account `gate` checked against a signer
    /// (`has_one = <signer>`, or a keyed `constraint` naming both), one of
    /// many (no seeds, or seeds that are not all constants), and a data
    /// account `entry` created or written there whose `seeds` carry a
    /// non-constant but name neither `gate`, nor what `gate` is derived
    /// from or tied to, nor the signer. Every gate's authority writes into
    /// the same addresses, so one gate's entry is found by another's
    /// reader. A written (not created) entry with a `has_one` or keyed
    /// `constraint` naming the gate is checked against it and passes.
    /// Returns (instruction, entry, gate, file, line).
    pub fn unscoped_entries(&self) -> Vec<(String, String, String, String, usize)> {
        let data = |s: &Slot| {
            s.kind == Some(SlotKind::Typed)
                && matches!(s.ty.as_str(), "Account" | "AccountLoader" | "InterfaceAccount")
        };
        let mut ixs: Vec<&String> = self.map.keys().map(|(i, _)| i).collect();
        ixs.sort();
        ixs.dedup();
        let mut out = Vec::new();
        for ix in ixs {
            let slots: Vec<(&String, &Slot)> =
                self.map.iter().filter(|((i, p), _)| i == ix && !p.contains('.')).map(|((_, p), s)| (p, s)).collect();
            let is_signer = |n: &str| {
                slots.iter().any(|(p, s)| p.as_str() == n && (s.ty == "Signer" || s.attrs.signer))
            };
            // Every keyed comparison in the instruction (`has_one`, a keyed
            // `constraint` on any slot, an `assert_keys_eq!`, a handler
            // `require_keys_eq!`): the slots it names together.
            let mut compared: Vec<Vec<String>> = Vec::new();
            for (p, s) in &slots {
                let a = &s.attrs;
                compared.extend(a.has_one.iter().map(|n| vec![(*p).clone(), n.clone()]));
                compared.extend(a.keyed_constraints.iter().cloned());
                compared.extend(a.validate_keys.iter().cloned());
                compared.extend(a.body_keys.iter().cloned());
            }
            let token = |t: &Slot| t.full_ty.contains("TokenAccount") || t.full_ty.contains("Mint");
            let slot = |n: &str| slots.iter().find(|(p, _)| p.as_str() == n).map(|(_, t)| *t);
            for (gp, g) in &slots {
                // A token account or mint is checked against its owner, not
                // a registry that writes entries for others.
                if !data(g) || g.optional || token(g) {
                    continue;
                }
                let ga = &g.attrs;
                let with_gate: Vec<&Vec<String>> = compared.iter().filter(|c| c.iter().any(|n| n == gp.as_str())).collect();
                let Some(signer) = with_gate.iter().find_map(|c| c.iter().find(|n| is_signer(n))) else { continue };
                // A singleton gate (seeds of constants only, or a constant
                // address) has no peers.
                if (ga.seeds && ga.seed_names.iter().all(|n| n == "::"))
                    || (ga.address && ga.address_names.iter().all(|n| n == "::"))
                {
                    continue;
                }
                // A gate seeded by its signer is read as that signer's own
                // account (a margin account writing a shared market, a user
                // creating an order), not a registry for others. Known gap: a
                // registry per authority (`[b"registry", authority]`) is
                // skipped too; telling the two apart needs argument types.
                if ga.seed_names.contains(signer) {
                    continue;
                }
                // What scopes an entry to this gate: the gate, the signer,
                // the slots its seeds or `has_one`s name, and every slot a
                // keyed comparison ties to it (`vault` in `vault.pool ==
                // pool.key()`). Arguments do not count: `params.registry_id`
                // and `params.wallet` share only their root.
                let mut scope: Vec<&str> = vec![gp.as_str(), signer.as_str()];
                scope.extend(
                    ga.seed_names
                        .iter()
                        .chain(&ga.has_one)
                        .chain(with_gate.iter().flat_map(|c| c.iter()))
                        .filter(|n| *n != "::" && slot(n).is_some())
                        .map(String::as_str),
                );
                for (ep, e) in &slots {
                    if ep == gp || !data(e) || token(e) {
                        continue;
                    }
                    let ea = &e.attrs;
                    let created = ea.init || ea.init_if_needed;
                    if !ea.seeds || !(created || ea.mutable) {
                        continue;
                    }
                    if ea.seed_names.iter().any(|n| scope.contains(&n.as_str())) {
                        continue;
                    }
                    // A written entry some keyed comparison checks against
                    // the gate (an attribute, `assert_keys_eq!` or the
                    // handler body) is bound to it.
                    if !created && with_gate.iter().any(|c| c.iter().any(|n| n == ep.as_str())) {
                        continue;
                    }
                    // An entry about a subject the caller picks: its own
                    // stored field (`entry.wallet`), an account that is
                    // neither a signer nor program data, or, for one created
                    // here, an instruction argument.
                    let subject = ea.seed_names.iter().any(|n| {
                        n != "::"
                            && (n == ep.as_str()
                                || match slot(n) {
                                    None => created,
                                    Some(t) => {
                                        !(t.ty == "Signer" || t.attrs.signer)
                                            && matches!(t.ty.as_str(), "AccountInfo" | "UncheckedAccount" | "SystemAccount")
                                    }
                                })
                    });
                    if !subject {
                        continue;
                    }
                    out.push((ix.clone(), (*ep).clone(), (*gp).clone(), e.file.clone(), e.line));
                }
            }
        }
        // One struct used by two handlers is one finding.
        out.sort();
        let mut seen = HashSet::new();
        out.retain(|(_, ep, gp, file, line)| seen.insert((ep.clone(), gp.clone(), file.clone(), *line)));
        out
    }

    /// The account lists as an IDL would give them, read from source
    /// alone, for programs with no IDL to hand (#11): signer from `Signer`
    /// or `#[account(signer)]`, writable from `mut` / `init`, a PDA from
    /// `seeds` or `associated_token::authority` (seed values not read), a
    /// fixed address from an `address` constraint — constant or not, where
    /// an IDL lists only constant ones — or a `Program<'info, T>` / `Sysvar`
    /// type,
    /// relations from `has_one`. Unplaced slots (an alias, a multi-line
    /// type) are listed too, as nothing declared. No discriminators, args
    /// or program id: enough for the map, not for building a spec.
    pub fn to_idl(&self) -> Idl {
        let mut by_ix: std::collections::BTreeMap<&str, Vec<(&String, &Slot)>> = Default::default();
        for ((ix, path), s) in &self.map {
            by_ix.entry(ix.as_str()).or_default().push((path, s));
        }
        let instructions = by_ix
            .into_iter()
            .map(|(ix, mut slots)| {
                slots.sort_by_key(|(_, s)| s.order);
                IdlInstruction {
                    name: ix.to_string(),
                    discriminator: Vec::new(),
                    args: Vec::new(),
                    accounts: slots
                        .into_iter()
                        .map(|(path, s)| {
                            IdlAccountItem::Single(IdlAccount {
                                name: path.clone(),
                                writable: s.attrs.mutable,
                                // Anchor makes a non-PDA `init` account sign: it is
                                // created at a fresh keypair's address.
                                signer: s.ty == "Signer"
                                    || s.attrs.signer
                                    || (s.attrs.init && !s.attrs.seeds && !s.attrs.token_authority),
                                optional: s.optional,
                                // `Program<'info, T>` and `Sysvar` name one address by type.
                                address: (s.attrs.address || matches!(s.ty.as_str(), "Program" | "Sysvar"))
                                    .then(|| "(from source)".into()),
                                // An associated token account is a PDA of the ATA program.
                                pda: (s.attrs.seeds || s.attrs.token_authority)
                                    .then(|| IdlPda { seeds: Vec::new(), program: None }),
                                relations: s.attrs.has_one.clone(),
                            })
                        })
                        .collect(),
                }
            })
            .collect();
        Idl { address: String::new(), instructions, accounts: Vec::new(), legacy: false }
    }

    /// Handler-body checks of `ix` that name no slot (#12).
    pub fn ix_checks(&self, ix: &str) -> &[String] {
        self.ix_checks.get(ix).map_or(&[], |v| v.as_slice())
    }

    /// `ix` always fails: a fn read as it is nothing but `err!(..)` /
    /// `Err(..)`, or a call to such a fn.
    pub fn disabled(&self, ix: &str) -> bool {
        self.disabled.contains(ix)
    }

    /// Where `ix`'s handler is declared, if it was found.
    pub fn handler_at(&self, ix: &str) -> Option<(&str, usize)> {
        self.handlers.get(ix).map(|(f, l)| (f.as_str(), *l))
    }

    /// Every placed slot, as ((instruction, path), slot), sorted.
    pub fn slots(&self) -> Vec<(&(String, String), &Slot)> {
        let mut v: Vec<_> = self.map.iter().collect();
        v.sort_by(|a, b| a.0.cmp(b.0));
        v
    }

    /// Read every `.rs` file under `dir` (or `dir` itself, if a file).
    pub fn read(dir: &Path) -> Result<Self> {
        let mut files = Vec::new();
        collect(dir, &mut files)
            .with_context(|| format!("failed to read sources under {}", dir.display()))?;
        Ok(Self::parse_files(&files))
    }

    #[cfg(test)]
    pub fn parse(src: &str) -> Self {
        Self::parse_files(&[("<src>".to_string(), src.to_string())])
    }

    pub fn parse_files(files: &[(String, String)]) -> Self {
        // Type aliases are not resolved: what an alias names depends on
        // module scope and imports (`use x::Account as Raw`), which a
        // line reader cannot follow. A slot typed by an alias is
        // unplaced, never guessed.
        // `[^{]`, not `[^{;]`: an `#[instruction(.., proof: Vec<[u8; 32]>)]`
        // between the derive and the struct carries a `;`.
        static DERIVE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"#\[derive\([^)]*\bAccounts\b[^)]*\)\][^{]*?\bstruct\s+([A-Za-z_]\w*)[^{;]*\{").unwrap());
        let derive = &*DERIVE;
        // A field's type starts upper-case, which also keeps attribute
        // lines like `token::mint = x,` from reading as fields. An
        // attribute may end on the field's own line: `#[account(mut)] pub
        // vault: …`, or `)] pub vault: …` closing a multi-line one.
        static FIELD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?m)^(?:[^\n]*\]\s*)?\s*(?:pub(?:\([^)]*\))?\s+)?([a-z_]\w*)\s*:\s*([A-Z].*?),?\s*$").unwrap());
        let field = &*FIELD;
        static HANDLER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"fn\s+([A-Za-z_]\w*)\s*(?:<[^>(]*>)?\s*\(\s*[A-Za-z_]\w*\s*:\s*Context\s*<([^()]*?)>\s*[,)]").unwrap());
        let handler = &*HANDLER;
        static IDENT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b([A-Z]\w*)\b").unwrap());
        let ident = &*IDENT;
        // vipers' `impl<'info> Validate<'info> for X<'info>`, run by
        // `#[access_control(ctx.accounts.validate())]` on the handler.
        static VALIDATE_IMPL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bimpl\b[^{;]*?\bValidate\s*(?:<[^{;>]*>)?\s+for\s+(?:[A-Za-z_]\w*::)*([A-Za-z_]\w*)[^{;]*\{").unwrap());
        let validate_impl = &*VALIDATE_IMPL;
        static KEY_ASSERT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bassert_keys_(eq|neq)\s*!\s*[(\[]").unwrap());
        let key_assert = &*KEY_ASSERT;
        // `self.x.validate()` or `Validate::validate(&self.x)`.
        static VALIDATE_CALL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bself\s*\.\s*([a-z_]\w*)\s*\.\s*validate\s*\(\s*\)|\bValidate\s*::\s*validate\s*\(\s*&\s*self\s*\.\s*([a-z_]\w*)\s*\)").unwrap());
        let validate_call = &*VALIDATE_CALL;
        static ACCESS_CONTROL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"access_control\s*\([^]]*\bctx\s*\.\s*accounts\s*\.\s*validate\s*\(\s*\)").unwrap());
        let access_control = &*ACCESS_CONTROL;

        let stripped: Vec<(String, String)> = files
            .iter()
            .map(|(f, t)| (f.clone(), strip_comments_and_strings(t)))
            .collect();
        let exprs: HashMap<&str, String> =
            files.iter().map(|(f, t)| (f.as_str(), strip_comments(t))).collect();

        // (struct name, file, file text, body offset in it, body)
        let mut bodies: Vec<(String, &str, &str, usize, &str)> = Vec::new();
        for (file, src) in &stripped {
            for c in derive.captures_iter(src) {
                let open = c.get(0).unwrap().end();
                if let Some(body) = braced(&src[open..]) {
                    bodies.push((c[1].to_string(), file, src, open, body));
                }
            }
        }
        let names: Vec<String> = bodies.iter().map(|b| b.0.clone()).collect();
        // A name defined twice (two modules, cfg alternatives) cannot be
        // told apart by `Context<Name>`: map neither.
        let dup = |n: &str| names.iter().filter(|m| *m == n).count() > 1;

        let originals: HashMap<&str, &str> = files.iter().map(|(f, t)| (f.as_str(), t.as_str())).collect();
        static BLOCK_COMMENT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?s)/\*.*?\*/").unwrap());
        let block_comment = &*BLOCK_COMMENT;
        static DEPRECATED: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?im)^\s*///\s*CHECK\b.*\bdeprecated\b").unwrap());
        let deprecated = &*DEPRECATED;
        let mut structs: HashMap<String, Vec<RawField>> = HashMap::new();
        for (name, file, src, open, body) in &bodies {
            if dup(name) {
                continue;
            }
            let expr_body = &exprs[*file][*open..*open + body.len()];
            let mut prev = 0;
            // The previous field's type end: its match runs on over the
            // blanked comment lines after it.
            let mut doc_from = 0;
            let mut fields = Vec::new();
            for c in field.captures_iter(body) {
                let m = c.get(0).unwrap();
                // Up to the name: an attribute on the field's own line is its.
                let name_at = c.get(1).unwrap().start();
                let attrs = read_attrs(&body[prev..name_at], &expr_body[prev..name_at]);
                let doc = &originals[*file][open + doc_from..open + c.get(1).unwrap().start()];
                prev = m.end();
                doc_from = c.get(2).unwrap().end();
                let at = open + c.get(1).unwrap().start();
                fields.push(RawField {
                    name: c[1].to_string(),
                    field: classify(&c[2], &names),
                    ty: base_ident(&c[2]),
                    full_ty: full_type(&c[2]),
                    optional: c[2].trim().trim_start_matches("Box<").trim().starts_with("Option<"),
                    deprecated: deprecated.is_match(&block_comment.replace_all(doc.rsplit("*/").next().unwrap_or(doc), "")),
                    attrs,
                    file: file.to_string(),
                    line: src[..at].matches('\n').count() + 1,
                });
            }
            structs.insert(name.clone(), fields);
        }

        let mut validates: HashMap<String, ValidateImpl> = HashMap::new();
        let mut seen: HashMap<String, usize> = HashMap::new();
        for (file, src) in &stripped {
            for c in validate_impl.captures_iter(src) {
                let open = c.get(0).unwrap().end();
                let Some(body) = braced(&src[open..]) else { continue };
                let expr_body = &exprs[file.as_str()][open..open + body.len()];
                *seen.entry(c[1].to_string()).or_default() += 1;
                let v = validates.entry(c[1].to_string()).or_default();
                for m in key_assert.captures_iter(body) {
                    let at = m.get(0).unwrap().end();
                    let Some(close) = closing_paren(&body[at..]) else { continue };
                    let args = split_top(&body[at..at + close], &expr_body[at..at + close]);
                    if let [a, b, ..] = args.as_slice() {
                        v.checks.push((&m[1] == "eq", [a.clone(), b.clone()]));
                    }
                }
                v.calls.extend(
                    validate_call
                        .captures_iter(body)
                        .filter_map(|c| c.get(1).or(c.get(2)).map(|m| m.as_str().to_string())),
                );
            }
        }
        // Two impls for one name cannot be told apart: use neither.
        validates.retain(|n, _| seen[n] == 1);

        let mut map = HashMap::new();
        let mut validated = Vec::new();
        let mut handlers = HashMap::new();
        let mut body_checks: Vec<(String, Vec<BodyCheck>)> = Vec::new();
        // A fn name that takes two different account structs — `handler` in
        // each `instructions/*.rs` — names no one instruction. Each such fn
        // is read as the instruction whose other fn takes the same struct
        // (`deposit(ctx: Context<Deposit>)` calling it); when no one fn
        // does, as `handler(Deposit)`, so it is still compared, never
        // dropped.
        let mut structs_of: HashMap<String, HashSet<String>> = HashMap::new();
        for (_, src) in &stripped {
            for c in handler.captures_iter(src) {
                if let Some(ctx) = ident.captures_iter(&c[2]).last() {
                    structs_of.entry(c[1].to_string()).or_default().insert(ctx[1].to_string());
                }
            }
        }
        let mut names_of: HashMap<&str, Vec<&str>> = HashMap::new();
        for (name, ctxs) in &structs_of {
            if let [ctx] = ctxs.iter().collect::<Vec<_>>()[..] {
                names_of.entry(ctx.as_str()).or_default().push(name.as_str());
            }
        }
        // The instruction a fn is read as, and whether that is another fn's
        // name. Fns read as one instruction keep every copy of their
        // checks, so one hides nothing of another's (diff counts them).
        let ix_name = |name: &str, ctx: &str| -> (String, bool) {
            match structs_of[name].len() {
                1 => (name.to_string(), false),
                _ => match names_of.get(ctx).map(|v| &v[..]) {
                    Some([only]) => (only.to_string(), true),
                    _ => (format!("{name}({ctx})"), false),
                },
            }
        };
        let fns = FnIndex::new(&stripped, &exprs);
        let mut handed: Vec<(String, String, Handed)> = Vec::new();
        let mut implemented: HashSet<String> = HashSet::new();
        let (mut failing, mut running): (HashSet<String>, HashSet<String>) = Default::default();
        for (file, src) in &stripped {
            for c in handler.captures_iter(src) {
                let Some(ctx) = ident.captures_iter(&c[2]).last() else { continue };
                let (ix, aliased) = ix_name(&c[1], &ctx[1]);
                walk(&structs, &ctx[1], &ix, "", false, &mut map, 0);
                let end = c.get(0).unwrap().end();
                // A declaration with no body (`fn f(..) -> R;` in a trait) has none
                // to read: never the next item's.
                // The match ends at the `,` or `)` after the context: one open
                // parenthesis left when `,`. Past `[u8; 32]` parameters.
                let depth = i32::from(src[..end].ends_with(','));
                if let Some(open) = body_open(src, end, depth) {
                    if let Some(body) = braced(&src[open..]) {
                        let expr_body = &exprs[file.as_str()][open..open + body.len()];
                        body_checks.push((ix.clone(), read_body(body, expr_body)));
                        for (path, h) in fns.handed(body, &ctx[1], file, src[..open].matches('\n').count()) {
                            handed.push((ix.clone(), path, h));
                        }
                        // The handler hands its accounts whole to a fn that does
                        // the work (#17): that fn's checks are the instruction's.
                        for (blanked, expr) in fns.accounts_callees(body, &ctx[1], &stripped, &exprs) {
                            body_checks.push((ix.clone(), read_body(&blanked, &expr)));
                        }
                        // Retired only when every fn read as it fails: a cfg
                        // variant, a test or a mock of the same name that fails
                        // says nothing of the one dispatched to.
                        match fns.always_fails(body, expr_body, &ctx[1], &stripped, &exprs) {
                            true => failing.insert(ix.clone()),
                            false => running.insert(ix.clone()),
                        };
                    }
                }
                let line = src[..c.get(0).unwrap().start()].matches('\n').count() + 1;
                // An aliased fn is where the instruction's checks are written:
                // annotate there, not at the wrapper calling it.
                match aliased {
                    true => {
                        handlers.insert(ix.clone(), (file.clone(), line));
                        implemented.insert(ix.clone());
                    }
                    false if !implemented.contains(&ix) => {
                        handlers.entry(ix.clone()).or_insert((file.clone(), line));
                    }
                    false => {}
                }
                // The handler's attributes: back to the item before it.
                let start = c.get(0).unwrap().start();
                let from = src[..start].rfind(['}', ';', '{']).map_or(0, |i| i + 1);
                if access_control.is_match(&src[from..start]) {
                    validated.push((ctx[1].to_string(), ix.clone()));
                }
            }
        }
        // After every walk: a second fn of the same name (the program's
        // wrapper and the action it calls) walks the same slots again.
        for (ctx, ix) in validated {
            apply_validate(&structs, &validates, &ctx, &ix, "", &mut map, 0);
        }
        let mut ix_checks: HashMap<String, Vec<String>> = HashMap::new();
        for (ix, checks) in body_checks {
            for chk in checks {
                attach_body_check(&ix, chk, &mut map, &mut ix_checks);
            }
        }
        for (ix, path, mut h) in handed {
            // `ctx.accounts.a.b.to_account_info`: the deepest slot it names,
            // when what is passed is that account. Its `.key()` or a field
            // of its data is not: the callee cannot read its owner from it.
            let slot_of = |path: &str| {
                let segs: Vec<&str> = path.split('.').collect();
                let k = (1..=segs.len()).rev().find(|&k| map.contains_key(&(ix.clone(), segs[..k].join("."))))?;
                let passes_account = segs.get(k).is_none_or(|m| {
                    matches!(*m, "to_account_info" | "as_ref" | "clone" | "load" | "load_mut" | "load_init" | "deref" | "as_mut")
                });
                passes_account.then(|| segs[..k].join("."))
            };
            h.with = h.with.iter().filter_map(|p| slot_of(p)).collect();
            h.with.sort();
            h.with.dedup();
            if let Some(v) = &mut h.owner_on {
                *v = v.iter().filter_map(|p| slot_of(p)).collect();
            }
            h.keyed = h
                .keyed
                .iter()
                .filter_map(|(t, o)| {
                    let o = match o {
                        Some(o) => Some(slot_of(o)?),
                        None => None,
                    };
                    Some((slot_of(t)?, o))
                })
                .collect();
            h.keyed.sort();
            h.keyed.dedup();
            if let Some(s) = slot_of(&path).and_then(|p| map.get_mut(&(ix.clone(), p))) {
                if !s.attrs.handed.contains(&h) {
                    s.attrs.handed.push(h);
                }
            }
        }
        let disabled = failing.difference(&running).cloned().collect();
        let data = data_structs(files);
        SourceKinds { map, ix_checks, handlers, disabled, data }
    }

    /// The fields of `#[account]` struct `name`, in order.
    pub fn data_fields(&self, name: &str) -> Option<&[(String, String)]> {
        self.data.get(name).map(Vec::as_slice)
    }
}

/// `#[account]` / `#[account(zero_copy)]` structs, by name: each field's
/// name and type (spaces removed), in order. A name two files define
/// differently is left out.
fn data_structs(files: &[(String, String)]) -> HashMap<String, Vec<(String, String)>> {
    static HEAD: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"#\[account(?:\([^)]*\))?\]\s*(?:#\[[^\]]*\]\s*)*pub\s+struct\s+([A-Za-z_]\w*)\s*\{").unwrap()
    });
    static FIELD: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^(?:pub(?:\([^)]*\))?\s+)?([a-z_]\w*)\s*:\s*(.+)$").unwrap());
    let mut out: HashMap<String, Vec<(String, String)>> = HashMap::new();
    let mut clash = HashSet::new();
    for (_, src) in files {
        let text = strip_comments(src);
        for c in HEAD.captures_iter(&text) {
            let body_start = c.get(0).unwrap().end();
            let (mut depth, mut end) = (1usize, None);
            for (i, ch) in text[body_start..].char_indices() {
                match ch {
                    '{' => depth += 1,
                    '}' => {
                        depth -= 1;
                        if depth == 0 {
                            end = Some(body_start + i);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            let Some(end) = end else { continue };
            // Fields split at top-level commas; attributes on a field dropped.
            let (mut fields, mut cur, mut nest) = (Vec::new(), String::new(), 0i32);
            for ch in text[body_start..end].chars() {
                match ch {
                    '<' | '(' | '[' => nest += 1,
                    '>' | ')' | ']' => nest -= 1,
                    _ => {}
                }
                if ch == ',' && nest == 0 {
                    fields.push(std::mem::take(&mut cur));
                } else {
                    cur.push(ch);
                }
            }
            fields.push(cur);
            let fields: Vec<(String, String)> = fields
                .iter()
                .map(|f| {
                    let f = f.trim();
                    let f = match f.rfind(']') {
                        Some(i) if f.starts_with("#[") => f[i + 1..].trim(),
                        _ => f,
                    };
                    f.to_string()
                })
                .filter_map(|f| {
                    FIELD.captures(&f).map(|m| (m[1].to_string(), m[2].chars().filter(|c| !c.is_whitespace()).collect()))
                })
                .collect();
            let name = c[1].to_string();
            match out.get(&name) {
                Some(prev) if *prev != fields => {
                    clash.insert(name);
                }
                _ => {
                    out.insert(name, fields);
                }
            }
        }
    }
    out.retain(|n, _| !clash.contains(n));
    out
}

/// Every fn of the source, by name and the type of the `impl` it is in,
/// with what it rejects on and the fns it calls. `#[cfg(test)]` code is
/// left out: it never runs on chain.
pub(crate) struct FnIndex {
    pub(crate) fns: Vec<FnInfo>,
    by_name: HashMap<String, Vec<usize>>,
    /// Lower-case module names declared in the source: `m::f` is followed
    /// only through these, `crate`, `super` and `self`.
    mods: HashSet<String>,
    reached: RefCell<HashMap<usize, (bool, bool, bool)>>,
}

pub(crate) struct FnInfo {
    pub(crate) name: String,
    pub(crate) ty: Option<String>,
    /// Where it is: its file, the byte range of its body there, the
    /// line of its `fn`.
    pub(crate) file: String,
    pub(crate) body: std::ops::Range<usize>,
    pub(crate) line: usize,
    owner: bool,
    discriminator: bool,
    key: bool,
    /// Parameter names, `self` left out.
    pub(crate) params: Vec<String>,
    /// The signature, between the name and the body.
    pub(crate) sig: String,
    /// Each key comparison it rejects unless equal, as its two sides.
    key_atoms: Vec<(String, String)>,
    /// The parameters whose program owner it compares itself.
    owner_params: Vec<String>,
    /// The modules it is in: its file's path under `src/`, then any
    /// inline `mod` around it.
    pub(crate) mods: Vec<String>,
    /// Calls whose result is propagated: `?`, `.unwrap()`, returned.
    calls: Vec<(Callee, String)>,
}

/// How a call names its fn.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Callee {
    /// `f(..)` or `crate::m::f(..)`: a fn outside any `impl`.
    Free(Vec<String>),
    /// `self.f(..)`: a method of the caller's impl.
    SelfMethod,
    /// `ctx.accounts.f(..)`: a method of the instruction's accounts struct.
    AccountsMethod,
    /// `T::f(..)`, with the module path before `T`.
    Typed(Vec<String>, String),
    /// `Self::f(..)`.
    SelfTy,
    /// Through a generic or turbofish path (`a::T::<u8>::f`): not followed.
    Unknown,
}

/// How many calls deep a slot handed to a call is followed.
const HANDED_DEPTH: usize = 4;

/// A regex built from a name read in the source (`format!` with an
/// escaped identifier), compiled once per pattern: the same names come up
/// in every handler, and compiling was most of a diff's time. Cleared past
/// a bound so a long-lived host (the hosted check) does not grow it forever.
pub(crate) fn cached_regex(pattern: &str) -> Regex {
    thread_local! {
        static CACHE: RefCell<HashMap<String, Regex>> = RefCell::new(HashMap::new());
    }
    CACHE.with(|c| {
        let mut c = c.borrow_mut();
        if let Some(r) = c.get(pattern) {
            return r.clone();
        }
        if c.len() >= 512 {
            c.clear();
        }
        let r = Regex::new(pattern).unwrap();
        c.insert(pattern.to_string(), r.clone());
        r
    })
}

static IMPL_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bimpl\b([^{;]*)\{").unwrap());
static FN_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bfn\s+([A-Za-z_]\w*)").unwrap());
static MOD_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bmod\s+([a-z_]\w*)").unwrap());
static TEST_MOD_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+\w+\s*\{").unwrap());
static CFG_TEST_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]").unwrap());
static IMPL_TYPE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*&?\s*(?:[A-Za-z_]\w*\s*::\s*)*([A-Za-z_]\w*)").unwrap());
static CALL_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"((?:[A-Za-z_]\w*\s*::\s*)*)\b([a-z_]\w*)\s*\(").unwrap());
static REQUIRE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(require(?:_keys)?(?:_eq|_neq|_gt|_gte)?)\s*!\s*[(\[]").unwrap());
pub(crate) static IF_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bif\b").unwrap());
pub(crate) static FAILS_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(?:return\s+)?(?:Err\s*\(|err!\s*\()").unwrap());
/// A log line a failing block may open with: `msg!(..)`, `sol_log(..)`.
static LOG_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:[A-Za-z_]\w*::)*(?:(?:msg|log|println|eprintln|debug|trace|info|warn|error)!|sol_log\w*)\s*\(").unwrap()
});
/// What an account's owner is compared with when it is the program-owner
/// check: this program's id, or a type's owner (`TickArray::owner()`).
/// Not a user (`position.owner == authority.key()`), not another
/// module's `declare_id!` (`admin::ID`, `TOKEN_PROGRAM_ID`).
static PROGRAM_ID_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:(?:crate::)?(?:ID|id\(\))|(?:ctx\.)?program_id|(?:[A-Za-z_]\w*::)*[A-Z]\w*::owner\(\))$").unwrap()
});
/// `info.owner`, `info.owner()`, `info.to_account_info().owner`.
static OWNER_SIDE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^([a-z_]\w*)(?:\.to_account_info\(\))?\.owner(?:\(\))?$").unwrap());
static INLINE_MOD_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bmod\s+([a-z_]\w*)\s*\{").unwrap());
static ACCOUNT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bctx\s*\.\s*accounts\s*\.\s*([a-z_]\w*(?:\s*\.\s*[a-z_]\w*)*)").unwrap()
});
static ALIAS_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\blet\s+(?:mut\s+)?([a-z_]\w*)\s*=\s*&?\s*(?:mut\s+)?ctx\s*\.\s*accounts\s*\.\s*([a-z_]\w*(?:\s*\.\s*[a-z_]\w*)*)\s*;",
    )
    .unwrap()
});
static PATTERN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bfor\s+([^{]*?)\s+in\b|\blet\s+(?:mut\s+)?(\([^=]*|[A-Z]\w*\s*[({][^=]*)=|\|([^|]*)\||([^,{};]*)=>").unwrap()
});
static LET_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\blet\s+(?:mut\s+)?([a-z_]\w*)\b").unwrap());
/// `w.key()` / `w.key`: the side naming parameter `w`'s key.
static KEY_SIDE_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^([a-z_]\w*)\.key(?:\(\))?$").unwrap());
static WORD_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(^|[^.\w])([a-z_]\w*)\b").unwrap());
/// A name at the head of a path: not after `.` (a field) or `::`.
static HEAD_NAME_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(^|[^.:\w])([a-z_]\w*)").unwrap());

impl FnIndex {
    pub(crate) fn new(stripped: &[(String, String)], exprs: &HashMap<&str, String>) -> Self {
        let mut fns = Vec::new();
        let mut mods = HashSet::new();
        for (file, src) in stripped {
            mods.extend(MOD_RE.captures_iter(src).map(|c| c[1].to_string()));
            // (start, end, type) of each impl block.
            let impls: Vec<(usize, usize, String)> = IMPL_RE
                .captures_iter(src)
                .filter_map(|c| {
                    let open = c.get(0).unwrap().end();
                    let ty = impl_type(&c[1])?;
                    braced(&src[open..]).map(|b| (open, open + b.len(), ty))
                })
                .collect();
            // (start, end, name) of each inline `mod name { .. }`, outer first.
            let inline_mods: Vec<(usize, usize, String)> = INLINE_MOD_RE
                .captures_iter(src)
                .filter_map(|c| {
                    let open = c.get(0).unwrap().end();
                    braced(&src[open..]).map(|b| (open, open + b.len(), c[1].to_string()))
                })
                .collect();
            let tests: Vec<(usize, usize)> = TEST_MOD_RE
                .find_iter(src)
                .filter_map(|m| braced(&src[m.end()..]).map(|b| (m.start(), m.end() + b.len())))
                .collect();
            for c in FN_RE.captures_iter(src) {
                let start = c.get(0).unwrap().start();
                // `#[cfg(test)]` on the fn, or a test module around it.
                let attrs_from = src[..start].rfind(['}', ';', '{']).map_or(0, |i| i + 1);
                if tests.iter().any(|(a, b)| *a <= start && start < *b) || CFG_TEST_RE.is_match(&src[attrs_from..start]) {
                    continue;
                }
                let Some(open) = body_open(src, c.get(0).unwrap().end(), 0) else { continue };
                let Some(body) = braced(&src[open..]) else { continue };
                let expr_body = &exprs[file.as_str()][open..open + body.len()];
                // The innermost impl around it.
                let ty = impls.iter().filter(|(a, b, _)| *a <= start && start < *b).max_by_key(|(a, _, _)| *a).map(|(_, _, t)| t.clone());
                let sig = &src[c.get(0).unwrap().end()..open];
                let params = sig
                    .find('(')
                    .and_then(|i| closing_paren(&sig[i + 1..]).map(|e| params_of(&sig[i + 1..i + 1 + e])))
                    .unwrap_or_default();
                let (mut owner, mut discriminator) = (false, false);
                let mut key_atoms = Vec::new();
                let mut owner_params = Vec::new();
                // Only comparisons a condition rejects unless equal.
                for (l, r) in failing_conditions(body, expr_body).iter().flat_map(|(d, c)| equalities(*d, c)) {
                    // The program owner: a parameter's own `.owner` against a
                    // program id, not a field of data read from it.
                    let owned = |a: &str, b: &str| {
                        OWNER_SIDE_RE
                            .captures(a)
                            .map(|m| m[1].to_string())
                            .filter(|p| params.contains(p) && PROGRAM_ID_RE.is_match(b))
                    };
                    if let Some(p) = owned(&l, &r).or_else(|| owned(&r, &l)) {
                        owner = true;
                        owner_params.push(p);
                    }
                    discriminator |= format!("{l}{r}").to_lowercase().contains("discriminator");
                    if l.contains(".key") || r.contains(".key") {
                        key_atoms.push((l.clone(), r.clone()));
                    }
                }
                let key = !key_atoms.is_empty();
                let mut fn_mods = file_mods(file);
                fn_mods.extend(
                    inline_mods.iter().filter(|(a, b, _)| *a <= start && start < *b).map(|(_, _, n)| n.clone()),
                );
                let calls = calls_in(body).into_iter().filter(|c| c.propagated).map(|c| (c.callee, c.name)).collect();
                let line = src[..start].matches('\n').count() + 1;
                fns.push(FnInfo { name: c[1].to_string(), ty, file: file.clone(), body: open..open + body.len(), line, owner, discriminator, key, params, sig: sig.to_string(), key_atoms, owner_params, mods: fn_mods, calls });
            }
        }
        let mut by_name: HashMap<String, Vec<usize>> = HashMap::new();
        for (i, f) in fns.iter().enumerate() {
            by_name.entry(f.name.clone()).or_default().push(i);
        }
        FnIndex { fns, by_name, mods, reached: RefCell::new(HashMap::new()) }
    }

    /// The one fn a call names, or None when it cannot be told: a path
    /// through a module this source does not declare (another crate), a
    /// name two fns of that kind share.
    pub(crate) fn resolve(&self, callee: &Callee, name: &str, caller_ty: Option<&str>, accounts_ty: Option<&str>) -> Option<usize> {
        let local = |path: &[String]| path.iter().all(|m| matches!(m.as_str(), "crate" | "super" | "self") || self.mods.contains(m));
        // `a::b::f`: a fn whose modules end with `a::b`.
        let under = |i: usize, path: &[String]| {
            let want: Vec<&String> = path.iter().filter(|m| !matches!(m.as_str(), "crate" | "super" | "self")).collect();
            let have = &self.fns[i].mods;
            want.len() <= have.len() && have[have.len() - want.len()..].iter().zip(&want).all(|(h, w)| h == *w)
        };
        let named = self.by_name.get(name)?;
        let pick: Vec<usize> = match callee {
            Callee::Free(path) if local(path) => {
                named.iter().copied().filter(|&i| self.fns[i].ty.is_none() && under(i, path)).collect()
            }
            Callee::SelfMethod | Callee::SelfTy => {
                let t = caller_ty?;
                named.iter().copied().filter(|&i| self.fns[i].ty.as_deref() == Some(t)).collect()
            }
            Callee::AccountsMethod => {
                let t = accounts_ty?;
                named.iter().copied().filter(|&i| self.fns[i].ty.as_deref() == Some(t)).collect()
            }
            Callee::Typed(path, t) if local(path) => {
                named.iter().copied().filter(|&i| self.fns[i].ty.as_deref() == Some(t.as_str())).collect()
            }
            Callee::Unknown | Callee::Free(_) | Callee::Typed(..) => return None,
        };
        match pick[..] {
            [only] => Some(only),
            _ => None,
        }
    }

    /// The bodies of the fns a handler body hands `ctx.accounts` itself
    /// to and whose result it propagates — `f(ctx.accounts, ..)`,
    /// `f(&mut ctx.accounts, ..)`, `ctx.accounts.f(..)` — each with its
    /// parameter (or `self`) written `ctx.accounts`, so its top-level
    /// checks read as the handler's: (blanked, expr). One call deep.
    /// cp-swap's `swap_base_input` → `swap_base_input_with_fee(ctx.accounts, ..)`.
    pub(crate) fn accounts_callees(
        &self,
        body: &str,
        accounts_ty: &str,
        stripped: &[(String, String)],
        exprs: &HashMap<&str, String>,
    ) -> Vec<(String, String)> {
        let whole = |a: &str| {
            let t: String = a.chars().filter(|c| !c.is_whitespace()).collect();
            matches!(t.as_str(), "ctx.accounts" | "&ctx.accounts" | "&mutctx.accounts")
        };
        let mut out = Vec::new();
        for call in calls_in(body).into_iter().filter(|c| c.propagated) {
            // Run on every path: at the body's top level, not in an `if`, a
            // loop or a closure (`let f = || helper(ctx.accounts)?;`).
            // Not past a way out that succeeds (`return Ok(())`, `let .. else
            // { return Ok(()) }`), not under an attribute (`#[cfg(..)]`).
            let stmt = body[..call.at].rfind([';', '{', '}']).map_or(0, |i| i + 1);
            if depth_at(body, call.at) != 0
                || body[stmt..call.at].contains('|')
                || body[stmt..call.at].contains("#[")
                || returns_early(&body[..call.at])
            {
                continue;
            }
            let Some(i) = self.resolve(&call.callee, &call.name, None, Some(accounts_ty)) else { continue };
            let f = &self.fns[i];
            if !self.in_scope(&call.callee, &call.name, f, stripped, body) {
                continue;
            }
            let param = match call.callee {
                // vipers' `validate()` is read as `validate`, not again here.
                Callee::AccountsMethod if call.name != "validate" => "self".to_string(),
                Callee::Free(_) | Callee::Typed(..) => {
                    let args = top_level(call.args);
                    let Some(k) = args.iter().position(|a| whole(a)) else { continue };
                    match (args.len() == f.params.len(), f.params.get(k)) {
                        (true, Some(p)) => p.clone(),
                        _ => continue,
                    }
                }
                _ => continue,
            };
            let Some((_, src)) = stripped.iter().find(|(n, _)| *n == f.file) else { continue };
            let (blanked, expr) = (&src[f.body.clone()], &exprs[f.file.as_str()][f.body.clone()]);
            // Bound again in the fn (`let accounts = mirror;`, a pattern, a
            // closure's parameter): which account a check reads is not told.
            let n = regex::escape(&param);
            let rebound = cached_regex(&format!(
                r"\blet\b[^=;]*\b{n}\b[^=;]*=|(?:^|[^|])\|[^|;{{}}=\n]*\b{n}\b[^|;{{}}=\n]*\|(?:[^|]|$)|\bfor\s+[^{{]*\b{n}\b[^{{]*\bin\b|\b{n}\s*\)?\s*=>"
            ));
            // Its checks run on every path through it too: no early success.
            let reassigned = cached_regex(&format!(r"(?:^|[^.\w]){n}\s*=[^=]"));
            if (param != "self" && (rebound.is_match(blanked) || reassigned.is_match(blanked))) || returns_early(blanked) {
                continue;
            }
            out.push(rebind(blanked, expr, &param));
        }
        out
    }

    /// Whether a call written in `body` reaches `f`. A path (`m::f`) was
    /// resolved through this source's modules. A bare name is the fn of
    /// that name at the top level of the same file — not one inside an
    /// inline `mod` there — and not when a `use` from outside the source
    /// names it (`use other::f;`). A glob (`use anchor_lang::prelude::*`)
    /// never shadows a fn the module defines itself.
    fn in_scope(&self, callee: &Callee, name: &str, f: &FnInfo, stripped: &[(String, String)], body: &str) -> bool {
        if !matches!(callee, Callee::Free(p) if p.is_empty()) {
            return true;
        }
        let src = body_file(stripped, body);
        let here = stripped.iter().find(|(_, s)| Some(s.as_str()) == src).map(|(n, _)| n.as_str());
        here == Some(f.file.as_str()) && f.mods == file_mods(&f.file) && !self.imported(src, name)
    }

    /// `name` is brought in by a `use` from outside this source
    /// (`use other_crate::settle;`): a local fn of that name is not it.
    fn imported(&self, src: Option<&str>, name: &str) -> bool {
        let Some(src) = src else { return false };
        let re = cached_regex(&format!(r"\buse\s+([A-Za-z_]\w*)\s*::[^;]*\b{}\b[^;]*;", regex::escape(name)));
        let outside = re.captures_iter(src).any(|c| !matches!(&c[1], "crate" | "super" | "self") && !self.mods.contains(&c[1]));
        outside
    }

    /// A body that does nothing but fail: `err!(..)`, `Err(..)`, either
    /// after `return`, or a call to a fn of this source whose body is one.
    pub(crate) fn always_fails(
        &self,
        body: &str,
        expr: &str,
        accounts_ty: &str,
        stripped: &[(String, String)],
        exprs: &HashMap<&str, String>,
    ) -> bool {
        if fails_only(expr) {
            return true;
        }
        // One call, its result the body's: `f(ctx)`, `f(ctx)?; Ok(())`.
        let t = body.trim();
        let t = t.strip_suffix("Ok(())").map_or(t, |r| r.trim_end());
        let Some(call) = calls_in(t).into_iter().next() else { return false };
        let open = call.at + t[call.at..].find('(').unwrap_or(0);
        let rest = t[open + call.args.len() + 2..].trim_matches(|c: char| c == '?' || c == ';' || c.is_whitespace());
        if call.at != 0 || !rest.is_empty() || !call.propagated {
            return false;
        }

        // The fn it calls must be another handler of the same accounts: a
        // local fn of that name taking something else is not the one called.
        let same_ctx = cached_regex(&format!(r"\bContext\s*<[^()]*\b{}\b", regex::escape(accounts_ty)));
        self.resolve(&call.callee, &call.name, None, Some(accounts_ty)).is_some_and(|i| {
            let f = &self.fns[i];
            self.in_scope(&call.callee, &call.name, f, stripped, body)
                && same_ctx.is_match(&f.sig)
                && fails_only(&exprs[f.file.as_str()][f.body.clone()])
        })
    }

    /// What the fn and those it reaches reject on.
    fn reach(&self, root: usize) -> (bool, bool, bool) {
        if let Some(r) = self.reached.borrow().get(&root) {
            return *r;
        }
        let (mut seen, mut frontier) = (HashSet::from([root]), vec![root]);
        for _ in 0..HANDED_DEPTH {
            let next: Vec<usize> = frontier
                .iter()
                .flat_map(|&i| {
                    let ty = self.fns[i].ty.as_deref();
                    self.fns[i].calls.iter().filter_map(move |(c, n)| self.resolve(c, n, ty, None))
                })
                .filter(|i| seen.insert(*i))
                .collect();
            frontier = next;
        }
        let r = seen.iter().fold((false, false, false), |(o, d, k), &i| {
            let f = &self.fns[i];
            (o || f.owner, d || f.discriminator, k || f.key)
        });
        self.reached.borrow_mut().insert(root, r);
        r
    }

    /// The slots a handler body passes to calls that reach a check and
    /// whose result it propagates: (`ctx.accounts.` path, the call).
    /// `line0`: lines before the body.
    fn handed(&self, body: &str, accounts_ty: &str, file: &str, line0: usize) -> Vec<(String, Handed)> {
        // `let w = &mut ctx.accounts.whirlpool;`: `w` passed is the slot.
        // A name bound by any other `let` too is not followed.
        let mut lets: HashMap<&str, usize> = HashMap::new();
        for c in LET_RE.captures_iter(body) {
            *lets.entry(c.get(1).unwrap().as_str()).or_default() += 1;
        }
        // Bound again by a pattern (`for t in`, `let (t, _)`, `|t|`, a match
        // arm): counted as a second binding.
        for c in PATTERN_RE.captures_iter(body) {
            let Some(pat) = (1..=4).find_map(|g| c.get(g)) else { continue };
            for w in WORD_RE.captures_iter(pat.as_str()) {
                if let Some(n) = lets.get_mut(w.get(2).unwrap().as_str()) {
                    *n += 1;
                }
            }
        }
        let aliases: HashMap<String, String> = ALIAS_RE
            .captures_iter(body)
            .filter(|c| lets.get(&c[1]) == Some(&1))
            .map(|c| (c[1].to_string(), c[2].chars().filter(|c| !c.is_whitespace()).collect()))
            .collect();
        let mut out = Vec::new();
        for call in calls_in(body).into_iter().filter(|c| c.propagated) {
            let Some(i) = self.resolve(&call.callee, &call.name, None, Some(accounts_ty)) else { continue };
            let (owner, discriminator, key) = self.reach(i);
            if !(owner || discriminator || (key && self.fns[i].key)) {
                continue;
            }
            let slots_in = |a: &str| -> Vec<String> {
                let mut v: Vec<String> = ACCOUNT_RE
                    .captures_iter(a)
                    .map(|c| c[1].chars().filter(|c| !c.is_whitespace()).collect::<String>())
                    .collect();
                v.extend(WORD_RE.captures_iter(a).filter_map(|c| aliases.get(&c[2]).cloned()));
                v
            };
            let mut with = slots_in(call.args);
            with.sort();
            with.dedup();
            // Argument i is parameter i. The callee itself (not some fn it
            // calls) compares parameter `p`'s key with a local, or with
            // parameter `q`'s data: (slots passed as `p`, slots as `q` or
            // none for a local). `has_one = p` on `q` may have become it.
            let f = &self.fns[i];
            let args = top_level(call.args);
            let mut keyed: Vec<(String, Option<String>)> = Vec::new();
            let owner_on = match f.owner_params.is_empty() {
                true => None,
                false if args.len() == f.params.len() => Some(
                    f.params
                        .iter()
                        .zip(&args)
                        .filter(|(p, _)| f.owner_params.contains(p))
                        .flat_map(|(_, a)| slots_in(a))
                        .collect(),
                ),
                false => Some(Vec::new()),
            };
            if args.len() == f.params.len() {
                let arg_of = |q: &str| f.params.iter().position(|p| p == q).map(|k| slots_in(args[k]));
                for (l, r) in &f.key_atoms {
                    for (a, b) in [(l, r), (r, l)] {
                        let Some(p) = KEY_SIDE_RE.captures(a).map(|m| m[1].to_string()) else { continue };
                        let Some(ps) = arg_of(&p) else { continue };
                        let root = HEAD_NAME_RE.captures(b).map(|m| m[2].to_string()).unwrap_or_default();
                        match arg_of(&root) {
                            None => keyed.extend(ps.iter().map(|t| (t.clone(), None))),
                            Some(qs) if root != p => {
                                keyed.extend(ps.iter().flat_map(|t| qs.iter().map(move |o| (t.clone(), Some(o.clone())))))
                            }
                            Some(_) => {}
                        }
                    }
                }
            }
            let name = match &call.callee {
                Callee::Typed(_, t) => format!("{t}::{}", call.name),
                Callee::SelfTy => format!("Self::{}", call.name),
                _ => call.name.clone(),
            };
            let line = line0 + body[..call.at].matches('\n').count() + 1;
            for p in &with {
                out.push((
                    p.clone(),
                    Handed {
                        call: name.clone(),
                        file: file.to_string(),
                        line,
                        with: with.clone(),
                        owner,
                        discriminator,
                        owner_on: owner_on.clone(),
                        keyed: keyed.clone(),
                    },
                ));
            }
        }
        out
    }
}

/// A `return` in `text` that is not `return Err(..)` / `return err!(..)`:
/// a way out that succeeds, so what follows does not always run.
fn returns_early(text: &str) -> bool {
    static RET: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\breturn\b").unwrap());
    RET.find_iter(text).any(|m| !FAILS_RE.is_match(text[m.start()..].trim_start()))
}

/// The file text a body slice was taken from.
fn body_file<'a>(stripped: &'a [(String, String)], body: &str) -> Option<&'a str> {
    let at = body.as_ptr() as usize;
    stripped
        .iter()
        .map(|(_, s)| s.as_str())
        .find(|s| (s.as_ptr() as usize..s.as_ptr() as usize + s.len() + 1).contains(&at))
}

/// A body that is one `err!(..)` / `Err(..)`, maybe after `return` or
/// before a `;`, after any log lines: nothing else runs.
fn fails_only(expr: &str) -> bool {
    let t = expr.trim();
    let t = &t[past_logs(t)..];
    let t = t.strip_prefix("return").map_or(t, |r| r.trim_start());
    let Some(m) = FAILS_RE.find(t) else { return false };
    let Some(close) = closing_paren(&t[m.end()..]) else { return false };
    t[m.end() + close + 1..].trim_matches(|c: char| c == ';' || c.is_whitespace()).is_empty()
}

/// `blanked` and `expr` (aligned) with each `param.` written
/// `ctx.accounts.`: a fn handed the accounts, read as the handler.
fn rebind(blanked: &str, expr: &str, param: &str) -> (String, String) {
    let re = cached_regex(&format!(r"(^|[^.\w]){}\s*\.", regex::escape(param)));
    let (mut b, mut e, mut last) = (String::new(), String::new(), 0);
    for c in re.captures_iter(blanked) {
        let at = c.get(1).unwrap().end();
        b.push_str(&blanked[last..at]);
        e.push_str(&expr[last..at]);
        b.push_str("ctx.accounts.");
        e.push_str("ctx.accounts.");
        last = c.get(0).unwrap().end();
    }
    b.push_str(&blanked[last..]);
    e.push_str(&expr[last..]);
    (b, e)
}

/// A fn's parameter names from the text between its parentheses, `self`
/// left out: `whirlpool: &Account<Whirlpool>` → `whirlpool`.
pub(crate) fn params_of(list: &str) -> Vec<String> {
    top_level(list)
        .iter()
        .filter_map(|p| {
            let name = p.split(':').next()?.trim().trim_start_matches('&').trim();
            let name = name.strip_prefix("mut ").unwrap_or(name).trim();
            (name != "self" && !name.ends_with(" self") && !name.is_empty()).then(|| name.to_string())
        })
        .collect()
}

/// A list split at its top-level commas, each part trimmed.
pub(crate) fn top_level(list: &str) -> Vec<&str> {
    let (mut depth, mut start, mut parts) = (0i32, 0usize, Vec::new());
    for (i, ch) in list.char_indices() {
        match ch {
            '(' | '[' | '{' | '<' => depth += 1,
            ')' | ']' | '}' | '>' => depth -= 1,
            ',' if depth == 0 => {
                parts.push(list[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    parts.push(list[start..].trim());
    parts.into_iter().filter(|p| !p.is_empty()).collect()
}

/// How a rejecting condition is written.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Demand {
    /// `require!(cond)`: rejects unless `cond`.
    Holds,
    /// `require_eq!` / `require_keys_eq!`: rejects unless equal.
    Equal,
    /// `if cond { return Err(..) }`: rejects when `cond`.
    RejectsIf,
    /// Anything else: `require_neq!`, `require_gt!`.
    Other,
}

/// The equalities a condition rejects without, each as its two sides
/// (whitespace, a leading `&` / `*` dropped): `require!(a == b && c == d)`,
/// `require_keys_eq!(a, b)`, `if a != b || c != d { return Err }`. Only
/// that shape: a `!` in front, a `|` / `&` / `^`, or the other comparison
/// (`require!(a != b)`, an init guard `if a == b { return Err }`) gives
/// none.
fn equalities(d: Demand, cond: &str) -> Vec<(String, String)> {
    let t: String = cond.chars().filter(|c| !c.is_whitespace()).collect();
    let side = |x: &str| x.trim_start_matches(['&', '*']).to_string();
    let (join, op) = match d {
        Demand::Equal => {
            let args = top_level(&t);
            return match args[..] {
                [a, b, ..] if !a.starts_with('!') && !b.starts_with('!') => vec![(side(a), side(b))],
                _ => Vec::new(),
            };
        }
        Demand::Holds => ("&&", "=="),
        Demand::RejectsIf => ("||", "!="),
        Demand::Other => return Vec::new(),
    };
    // `require!(cond, Error)`: the condition is the first argument.
    let t = match d {
        Demand::Holds => top_level(&t).first().map(|s| s.to_string()).unwrap_or_default(),
        _ => t,
    };
    let mut out = Vec::new();
    for part in split_at_top(&unparen(&t), join) {
        let part = unparen(part);
        let pieces = split_at_top(&part, op);
        // Exactly one comparison, and nothing else at the top level.
        let [l, r] = pieces[..] else { return Vec::new() };
        let bad = |x: &str| {
            x.is_empty()
                || x.starts_with('!')
                || ["==", "!=", "||", "&&", "|", "&", "^", "<", ">"].iter().any(|o| split_at_top(x, o).len() > 1)
        };
        if bad(l) || bad(r) {
            return Vec::new();
        }
        out.push((side(l), side(r)));
    }
    out
}

/// `(x)` → `x` when the parentheses wrap all of it.
pub(crate) fn unparen(t: &str) -> String {
    let mut t = t.to_string();
    while t.starts_with('(') && t.ends_with(')') && closing_paren(&t[1..]) == Some(t.len() - 2) {
        t = t[1..t.len() - 1].to_string();
    }
    t
}

/// `t` split at each top-level `op` (not inside brackets, not part of a
/// longer operator: `|` is not `||`, `&` not `&&` nor a leading borrow).
pub(crate) fn split_at_top<'a>(t: &'a str, op: &str) -> Vec<&'a str> {
    let b = t.as_bytes();
    let (mut depth, mut start, mut out, mut i) = (0i32, 0usize, Vec::new(), 0usize);
    while i < b.len() {
        match b[i] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            _ if depth == 0 && b[i..].starts_with(op.as_bytes()) => {
                let prev = if i == 0 { None } else { Some(b[i - 1]) };
                let next = b.get(i + op.len()).copied();
                let longer = match op {
                    "|" => prev == Some(b'|') || next == Some(b'|'),
                    "&" => prev == Some(b'&') || next == Some(b'&') || i == start,
                    "<" | ">" => next == Some(b'=') || prev == Some(b'-') || prev == Some(b'='),
                    "==" | "!=" => prev.is_some_and(|c| matches!(c, b'=' | b'!' | b'<' | b'>')),
                    _ => false,
                };
                if !longer {
                    out.push(&t[start..i]);
                    i += op.len();
                    start = i;
                    continue;
                }
            }
            _ => {}
        }
        i += 1;
    }
    out.push(&t[start..]);
    out
}

/// Bracket depth at byte `at` of `s`.
fn depth_at(s: &str, at: usize) -> i32 {
    s[..at].bytes().fold(0, |d, c| match c {
        b'(' | b'[' | b'{' => d + 1,
        b')' | b']' | b'}' => d - 1,
        _ => d,
    })
}

/// A file's modules from its path under `src/`: `src/util/sparse_swap.rs`
/// → `util`, `sparse_swap`; `lib.rs` / `main.rs` / `mod.rs` add none.
pub(crate) fn file_mods(file: &str) -> Vec<String> {
    let rel = file.rsplit_once("/src/").map_or(file, |(_, r)| r);
    let mut segs: Vec<String> = rel.trim_end_matches(".rs").split('/').map(String::from).collect();
    if matches!(segs.last().map(String::as_str), Some("lib" | "main" | "mod")) {
        segs.pop();
    }
    segs
}

/// The `{` opening the body of the item whose signature starts at `from`,
/// past brackets and parentheses (`seed: [u8; 32]`), `depth` already
/// open. None for a declaration with no body (`fn f(..);`).
fn body_open(src: &str, from: usize, mut depth: i32) -> Option<usize> {
    for (i, c) in src[from..].char_indices() {
        match c {
            '(' | '[' => depth += 1,
            ')' | ']' => depth -= 1,
            '{' if depth <= 0 => return Some(from + i + 1),
            ';' if depth <= 0 => return None,
            _ => {}
        }
    }
    None
}

/// `impl<'a> T<'a>` / `impl X for T` → `T`.
fn impl_type(header: &str) -> Option<String> {
    let h = header.trim_start();
    // Past a leading `<…>`.
    let h = match h.strip_prefix('<') {
        Some(rest) => {
            let mut d = 1i32;
            let end = rest.char_indices().find_map(|(i, c)| {
                match c {
                    '<' => d += 1,
                    '>' => d -= 1,
                    _ => {}
                }
                (d == 0).then_some(i)
            })?;
            &rest[end + 1..]
        }
        None => h,
    };
    let h = match h.rfind(" for ") {
        Some(i) => &h[i + 5..],
        None => h,
    };
    IMPL_TYPE_RE.captures(h).map(|c| c[1].to_string())
}

pub(crate) struct CallAt<'a> {
    pub(crate) callee: Callee,
    pub(crate) name: String,
    pub(crate) at: usize,
    pub(crate) args: &'a str,
    /// Its result is propagated: `?`, `.unwrap()`, `.expect(..)`,
    /// `.map_err(..)?`, returned, or the body's last expression.
    pub(crate) propagated: bool,
}

/// The calls in a body.
pub(crate) fn calls_in(blanked: &str) -> Vec<CallAt<'_>> {
    let mut out = Vec::new();
    for c in CALL_RE.captures_iter(blanked) {
        let name = &c[2];
        if matches!(name, "if" | "while" | "match" | "for" | "return" | "in" | "fn" | "let" | "move") {
            continue;
        }
        let start = c.get(0).unwrap().start();
        let before = blanked[..start].trim_end();
        // Not a declaration: `fn name(`.
        if before.ends_with("fn") && before[..before.len() - 2].chars().last().is_none_or(|c| !c.is_alphanumeric() && c != '_') {
            continue;
        }
        let path: Vec<String> =
            c[1].split("::").map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
        let callee = match path.split_last() {
            // A turbofish (`T::<u8>::f`), not a `match` arm's `=>`.
            _ if before.ends_with("::") || (before.ends_with('>') && !before.ends_with("=>")) => Callee::Unknown,
            None if before.ends_with('.') => {
                let recv: String = before.chars().filter(|c| !c.is_whitespace()).collect();
                if recv.ends_with("ctx.accounts.") {
                    Callee::AccountsMethod
                } else if recv.ends_with("self.") && !recv[..recv.len() - 5].ends_with(|c: char| c.is_alphanumeric() || c == '_' || c == '.') {
                    Callee::SelfMethod
                } else {
                    // On a value of a type the reader does not know.
                    Callee::Unknown
                }
            }
            None => Callee::Free(Vec::new()),
            Some((t, _)) if t == "Self" => Callee::SelfTy,
            Some((t, mods)) if t.starts_with(|c: char| c.is_ascii_uppercase()) => Callee::Typed(mods.to_vec(), t.clone()),
            Some(_) => Callee::Free(path.clone()),
        };
        let open = c.get(0).unwrap().end();
        let Some(close) = closing_paren(&blanked[open..]) else { continue };
        let mut rest = blanked[open + close + 1..].trim_start();
        // `.map_err(..)` / `.ok_or(..)` before the `?`.
        while let Some(r) = rest.strip_prefix(".map_err(").or(rest.strip_prefix(".ok_or(")) {
            let Some(e) = closing_paren(r) else { break };
            rest = r[e + 1..].trim_start();
        }
        // The body's own last expression; a block's (`let _ = { f(x) };`,
        // an `if` arm, a closure) is not the fn's result.
        let propagated = rest.starts_with('?')
            || rest.starts_with(".unwrap()")
            || rest.starts_with(".expect(")
            || (rest.is_empty() && depth_at(blanked, start) == 0)
            || before.ends_with("return");
        out.push(CallAt { callee, name: name.to_string(), at: start, args: &blanked[open..open + close], propagated });
    }
    out
}

/// Every condition in a body, at any depth, that rejects the call: the
/// arguments of a `require*!`, and `if <cond> { return Err(..) }`.
pub(crate) fn failing_conditions(blanked: &str, expr: &str) -> Vec<(Demand, String)> {
    failing_conditions_at(blanked, expr, false).into_iter().map(|(d, c, _)| (d, c)).collect()
}

/// Offset in `blanked` past the log lines it opens with (`msg!("..");
/// sol_log(..);`): where a block that logs before it fails fails.
pub(crate) fn past_logs(blanked: &str) -> usize {
    let mut at = 0;
    loop {
        let lead = at + (blanked[at..].len() - blanked[at..].trim_start().len());
        let Some(m) = LOG_RE.find(&blanked[lead..]) else { return lead };
        let Some(close) = closing_paren(&blanked[lead + m.end()..]) else { return lead };
        let after = lead + m.end() + close + 1;
        let Some(rest) = blanked[after..].trim_start().strip_prefix(';') else { return lead };
        at = blanked.len() - rest.len();
    }
}

/// [`failing_conditions`], each with the byte it starts at.
/// With `logs`, a block may log before it fails (`{ msg!(..); return Err(..) }`).
pub(crate) fn failing_conditions_at(blanked: &str, expr: &str, logs: bool) -> Vec<(Demand, String, usize)> {
    let mut out = Vec::new();
    for m in REQUIRE_RE.captures_iter(blanked) {
        let end = m.get(0).unwrap().end();
        if let Some(close) = closing_paren(&blanked[end..]) {
            let demand = match &m[1] {
                "require" => Demand::Holds,
                "require_eq" | "require_keys_eq" => Demand::Equal,
                _ => Demand::Other,
            };
            out.push((demand, expr[end..end + close].to_string(), m.get(0).unwrap().start()));
        }
    }
    for m in IF_RE.find_iter(blanked) {
        let (mut d, mut u) = (0i32, 0i32);
        let open = blanked[m.end()..].char_indices().find_map(|(j, c)| {
            match c {
                '(' | '[' => d += 1,
                ')' | ']' => d -= 1,
                // `if unsafe { a.owner() } != ..`: a block inside the condition.
                '{' if d == 0 && blanked[..m.end() + j].trim_end().ends_with("unsafe") => u += 1,
                '{' if d == 0 && u > 0 => u += 1,
                '}' if d == 0 && u > 0 => u -= 1,
                '{' if d == 0 && u == 0 => return Some(m.end() + j),
                ';' if d == 0 && u == 0 => return Some(usize::MAX),
                _ => {}
            }
            None
        });
        let Some(open) = open.filter(|&o| o != usize::MAX) else { continue };
        let Some(block) = braced(&blanked[open + 1..]) else { continue };
        let start = open + 1 + if logs { past_logs(block) } else { 0 };
        if FAILS_RE.is_match(expr[start..open + 1 + block.len()].trim_start()) {
            out.push((Demand::RejectsIf, expr[m.end()..open].to_string(), m.start()));
        }
    }
    out
}

/// The constraints in the `#[account(...)]` attribute(s) preceding a
/// field, read item by item at the top level — a `signer` or `seeds`
/// inside a constraint's expression is part of that expression. `text`
/// has comments and literals blanked and decides the structure;
/// `expr`, the same bytes with only comments blanked, supplies the
/// constraint expressions.
fn read_attrs(text: &str, expr: &str) -> Attrs {
    // An upper-case constant: `VAULT_ID`, `crate::ID`. A qualified call
    // (`helpers::f(arg)`) is not one.
    static CONSTANT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b[A-Z][A-Z0-9_]*\b").unwrap());
    let constant = &*CONSTANT;
    // `x.key()`, or `x.key` — the `AccountInfo` field older Anchor code
    // compares (`authority.key == &token.owner`).
    static KEYED: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\.\s*key\b(?:\s*\(\s*\))?").unwrap());
    let keyed = &*KEYED;
    static KEYED_CALL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\.\s*key\s*\(\s*\)").unwrap());
    let keyed_call = &*KEYED_CALL;
    static FIELD_KEY: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b([a-z_][A-Za-z0-9_]*)\s*\.\s*key\b").unwrap());
    let field_key = &*FIELD_KEY;
    // A name at the head of a path: not after `.` (a field) or `::` (a
    // module item). `text` has literals blanked, so `b"vault"` names
    // nothing.
    static NAME: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?:^|[^.:\w\s])\s*([a-z_][A-Za-z0-9_]*)|^\s*([a-z_][A-Za-z0-9_]*)").unwrap());
    let name = &*NAME;
    // The names in `s` (a slice of `text`), `"::"` added for a constant.
    // `expr` has the same bytes with literals kept, so a `b` or `br`
    // before a quote there is a byte-string prefix, not a name.
    let names_in = |s: &str| -> Vec<String> {
        let at = s.as_ptr() as usize - text.as_ptr() as usize;
        let mut names: Vec<String> = name
            .captures_iter(s)
            .filter_map(|c| c.get(1).or(c.get(2)))
            .filter(|m| !matches!(expr.as_bytes().get(at + m.end()), Some(b'"' | b'\'' | b'#')))
            // The head of a module path (`crate::seeds::X`) names no slot.
            .filter(|m| !s[m.end()..].trim_start().starts_with("::"))
            .map(|m| m.as_str().to_string())
            .collect();
        if constant.is_match(s) {
            names.push("::".into());
        }
        names
    };
    let mut a = Attrs::default();
    for r in account_items(text) {
        let item = &text[r.clone()];
        let eq = assignment(item);
        let key = eq.map_or(item, |e| &item[..e]).trim();
        let value = eq.map(|e| item[e + 1..].trim());
        let bare = key.split_whitespace().next().unwrap_or("");
        if let Some(v) = value {
            // The `@ Error` names no account.
            let v = &v[..error_cut(v)];
            if bare == "constraint" {
                // Each `&&` / `||` clause on its own: in
                // `admin.key() == ADMIN && vault.amount > 0` the key
                // comparison says nothing about `vault`.
                for clause in clauses(v).into_iter().filter(|c| keyed.is_match(c)) {
                    let mut names = names_in(clause);
                    // `x.key` without `()` is the address only on an
                    // `AccountInfo`-like slot; on `Account<T>` it is a data
                    // field. Mark the receivers so `unbound` can check.
                    if !keyed_call.is_match(clause) {
                        names.extend(field_key.captures_iter(clause).map(|c| format!("@key:{}", &c[1])));
                    }
                    a.keyed_constraints.push(names);
                }
            }
            let fixes = match bare {
                "seeds" | "address" | "token::authority" => true,
                b => b.starts_with("associated_token::"),
            };
            if fixes {
                let marked = names_in(v);
                a.refs.extend(marked.iter().filter(|n| *n != "::").cloned());
                match bare {
                    "seeds" => a.seed_names = marked,
                    "address" => a.address_names = marked,
                    "associated_token::authority" => a.authority_names = marked,
                    _ => {}
                }
            }
        }
        a.token_authority |= bare == "associated_token::authority";
        match (bare, value) {
            ("init", _) => {
                a.mutable = true;
                a.init = true;
            }
            ("init_if_needed", _) => {
                a.mutable = true;
                a.init_if_needed = true;
            }
            ("mut", _) => a.mutable = true,
            ("signer", _) => a.signer = true,
            ("seeds", Some(_)) => a.seeds = true,
            ("owner", Some(_)) => a.owner = true,
            ("close", Some(v)) => a.close = Some(v[..error_cut(v)].split_whitespace().collect()),
            ("has_one", Some(v)) => {
                let target: String =
                    v.chars().take_while(|c| c.is_alphanumeric() || *c == '_').collect();
                a.has_one.push(target);
            }
            ("constraint" | "address" | "token::mint" | "token::authority", Some(_)) => {
                let at = r.start + eq.unwrap() + 1..r.end;
                let v = normalise_expr(&text[at.clone()], &expr[at]);
                match bare {
                    "constraint" => a.constraints.push(v),
                    "address" => {
                        a.address = true;
                        a.address_expr = Some(v);
                    }
                    "token::mint" => a.token_mint = Some(v),
                    _ => a.token_owner = Some(v),
                }
            }
            _ => {}
        }
    }
    a
}

/// Offset of an item's `key = value` sign: the first `=` that is not
/// part of `==`, `!=`, `<=` or `>=`.
fn assignment(item: &str) -> Option<usize> {
    let b = item.as_bytes();
    (0..b.len()).find(|&i| {
        b[i] == b'='
            && b.get(i + 1) != Some(&b'=')
            && !matches!(i.checked_sub(1).map(|p| b[p]), Some(b'=' | b'!' | b'<' | b'>'))
    })
}

/// Byte ranges of the top-level comma-separated items of every
/// `#[account(...)]` in `text`. `::<…>` nests, and so does a `<`
/// directly inside it (not inside its `{…}` or `(…)`, where `<` compares),
/// so a turbofish's commas do not split an expression.
fn account_items(text: &str) -> Vec<std::ops::Range<usize>> {
    let mut items = Vec::new();
    let mut from = 0;
    while let Some(i) = text[from..].find("#[account(") {
        let base = from + i + "#[account(".len();
        let body = &text[base..];
        let b = body.as_bytes();
        let (mut depth, mut start, mut end) = (0i32, 0usize, body.len());
        // The bracket depth at which each open `<` of a turbofish sits.
        let mut angles: Vec<i32> = Vec::new();
        for (j, ch) in body.char_indices() {
            match ch {
                '(' | '[' | '{' => depth += 1,
                ')' | ']' | '}' if depth == 0 => {
                    end = j;
                    break;
                }
                ')' | ']' | '}' => depth -= 1,
                '<' if angles.last() == Some(&depth) || (j >= 2 && &b[j - 2..j] == b"::") => {
                    angles.push(depth)
                }
                '>' if angles.last() == Some(&depth) && (j == 0 || b[j - 1] != b'-') => {
                    angles.pop();
                }
                ',' if depth == 0 && angles.is_empty() => {
                    items.push(base + start..base + j);
                    start = j + 1;
                }
                _ => {}
            }
        }
        if !body[start..end].trim().is_empty() {
            items.push(base + start..base + end);
        }
        from = base + end;
    }
    items
}

/// A constraint's expression with its `@ Error` dropped and whitespace
/// collapsed, so reformatting does not read as a change. `blanked` is
/// the same bytes with literals blanked and finds the `@`, so an `@` or
/// bracket inside a string is part of the expression.
fn normalise_expr(blanked: &str, v: &str) -> String {
    v[..error_cut(blanked)].split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The clauses every passing evaluation of `v` must satisfy: `v` split
/// at its top-level `&&`, wrapping parentheses removed, recursively. A
/// part with a top-level `||` contributes nothing, since one branch
/// alone can pass.
pub(crate) fn clauses(v: &str) -> Vec<&str> {
    let v = v.trim();
    let b = v.as_bytes();
    // `( … )` around the whole value, matched at its own depth.
    if b.first() == Some(&b'(') {
        let mut depth = 0i32;
        let close = b.iter().position(|&c| {
            depth += match c {
                b'(' | b'[' | b'{' => 1,
                b')' | b']' | b'}' => -1,
                _ => 0,
            };
            depth == 0
        });
        if close == Some(b.len() - 1) {
            return clauses(&v[1..v.len() - 1]);
        }
    }
    let (mut depth, mut start, mut parts, mut or) = (0i32, 0usize, Vec::new(), false);
    let mut j = 0;
    while j < b.len() {
        match b[j] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            b'|' if depth == 0 && b.get(j + 1) == Some(&b'|') => {
                or = true;
                j += 1;
            }
            b'&' if depth == 0 && b.get(j + 1) == Some(&b'&') => {
                parts.push(&v[start..j]);
                start = j + 2;
                j += 1;
            }
            _ => {}
        }
        j += 1;
    }
    if or {
        return Vec::new();
    }
    if parts.is_empty() {
        return vec![v];
    }
    parts.push(&v[start..]);
    parts.into_iter().flat_map(clauses).collect()
}

/// Where a value's top-level `@ Error` starts (its end if none), found
/// in literal-blanked text so an `@` inside a string is not one.
fn error_cut(blanked: &str) -> usize {
    let mut depth = 0i32;
    for (j, ch) in blanked.char_indices() {
        match ch {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            '@' if depth == 0 => return j,
            _ => {}
        }
    }
    blanked.len()
}

fn full_type(ty: &str) -> String {
    let compact: String = ty.chars().filter(|c| !c.is_whitespace()).collect();
    let mut t = compact.as_str();
    while let Some(inner) = t.strip_prefix("Box<").and_then(|r| r.strip_suffix('>')) {
        t = inner;
    }
    t.to_string()
}

/// `optional`: under an `Option<…>` composite, so every slot in it may
/// be left out.
fn walk(
    structs: &HashMap<String, Vec<RawField>>,
    name: &str,
    ix: &str,
    prefix: &str,
    optional: bool,
    out: &mut HashMap<(String, String), Slot>,
    depth: usize,
) {
    let Some(fields) = structs.get(name) else { return };
    if depth > 8 {
        return;
    }
    for f in fields {
        let path = if prefix.is_empty() { f.name.clone() } else { format!("{prefix}.{}", f.name) };
        let kind = match &f.field {
            Field::Composite(inner) => {
                walk(structs, inner, ix, &path, optional || f.optional, out, depth + 1);
                continue;
            }
            Field::Kind(k) => Some(*k),
            Field::Unknown => None,
        };
        let key = (ix.to_string(), path);
        // A second handler of the same name walks the same slots again.
        let order = out
            .get(&key)
            .map_or_else(|| out.keys().filter(|(i, _)| i == ix).count(), |s| s.order);
        out.insert(
            key,
            Slot {
                kind,
                ty: f.ty.clone(),
                full_ty: f.full_ty.clone(),
                optional: optional || f.optional,
                deprecated: f.deprecated,
                attrs: f.attrs.clone(),
                file: f.file.clone(),
                line: f.line,
                order,
            },
        );
    }
}

/// Attach the key checks `name`'s `validate()` runs (and the composites'
/// `validate()` it calls) to the slots they name, for instruction `ix`.
fn apply_validate(
    structs: &HashMap<String, Vec<RawField>>,
    validates: &HashMap<String, ValidateImpl>,
    name: &str,
    ix: &str,
    prefix: &str,
    out: &mut HashMap<(String, String), Slot>,
    depth: usize,
) {
    let Some(v) = validates.get(name) else { return };
    if depth > 8 {
        return;
    }
    let join = |p: &str, f: &str| if p.is_empty() { f.to_string() } else { format!("{p}.{f}") };
    static CONSTANT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(?:[A-Za-z_]\w*::)*[A-Z][A-Z0-9_]*$").unwrap());
    let constant = &*CONSTANT;
    for (eq, args) in &v.checks {
        // Each argument: its text from the instruction's root, and the
        // slot it names (`self.bank.crate_mint` names `bank`), or "::"
        // for a constant.
        let mut resolved: Vec<(String, Option<String>)> = args
            .iter()
            .map(|a| a.trim_start_matches(['&', '*']))
            .map(|a| a.strip_suffix(".key()").unwrap_or(a))
            .map(|a| match a.strip_prefix("self.") {
                Some(rest) => {
                    let segs: Vec<&str> = rest
                        .split('.')
                        .take_while(|s| !s.is_empty() && s.chars().all(|c| c.is_alphanumeric() || c == '_'))
                        .collect();
                    let text = join(prefix, rest);
                    let head = (1..=segs.len()).rev().map(|k| join(prefix, &segs[..k].join("."))).find(|p| {
                        out.contains_key(&(ix.to_string(), p.clone()))
                    });
                    (text, head)
                }
                None if constant.is_match(a) => (a.to_string(), Some("::".to_string())),
                None => (a.to_string(), None),
            })
            .collect();
        // Sorted, so swapping the arguments is not a change.
        resolved.sort();
        let Some(slot) = resolved.iter().find_map(|(_, h)| h.clone().filter(|h| h != "::")) else {
            continue;
        };
        let texts: Vec<&str> = resolved.iter().map(|(t, _)| t.as_str()).collect();
        let check = format!("assert_keys_{}!({})", if *eq { "eq" } else { "neq" }, texts.join(", "));
        let names: Vec<String> = resolved.iter().filter_map(|(_, h)| h.clone()).collect();
        if let Some(s) = out.get_mut(&(ix.to_string(), slot)) {
            if !s.attrs.validate.contains(&check) {
                s.attrs.validate.push(check);
                if *eq {
                    s.attrs.validate_keys.push(names);
                }
            }
        }
    }
    let Some(fields) = structs.get(name) else { return };
    for call in &v.calls {
        if let Some(Field::Composite(inner)) = fields.iter().find(|f| &f.name == call).map(|f| &f.field) {
            apply_validate(structs, validates, inner, ix, &join(prefix, call), out, depth + 1);
        }
    }
}

/// The checks at the top level of a handler body: `require*!` macros, and
/// `if <cond> { return Err(..) }` with no `else`. `blanked` decides the
/// structure; `expr` (the same bytes, literals kept) supplies the text.
fn read_body(blanked: &str, expr: &str) -> Vec<BodyCheck> {
    static MAC: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(require(?:_keys)?(?:_eq|_neq|_gt|_gte)?)\s*!\s*[(\[]").unwrap());
    let mac = &*MAC;
    static ACCOUNT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bctx\s*\.\s*accounts\s*\.\s*([a-z_]\w*(?:\s*\.\s*[a-z_]\w*)*)").unwrap());
    let account = &*ACCOUNT;
    static CONSTANT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b[A-Z][A-Z0-9_]*\b|\bctx\s*\.\s*program_id\b").unwrap());
    let constant = &*CONSTANT;
    static KEY: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\.\s*key\b").unwrap());
    let key = &*KEY;
    static FAILS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^return\s+(?:Err\s*\(|err!\s*\()").unwrap());
    let fails = &*FAILS;
    // `let x = &ctx.accounts.y;` / `let a = &ctx.accounts;` at the top
    // level: later checks through `x` are checks on `y`.
    static ALIAS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^let\s+(?:mut\s+)?([a-z_]\w*)\s*=\s*&\s*(?:mut\s+)?(ctx\s*\.\s*accounts(?:\s*\.\s*[a-z_]\w*)?)\s*;").unwrap());
    let alias = &*ALIAS;
    let mut aliases: Vec<(Regex, String)> = Vec::new();
    let unalias = |t: &str, aliases: &[(Regex, String)]| -> String {
        let mut t = t.to_string();
        for (re, to) in aliases {
            t = re.replace_all(&t, |c: &regex::Captures| format!("{}{to}.", &c[1])).into_owned();
        }
        t
    };
    let norm = |t: &str| -> String {
        let t: String = t.chars().filter(|c| !c.is_whitespace()).collect();
        commuted(&t.replace("ctx.accounts.", ""))
    };
    let check = |text: String, src: &str, ties: bool| BodyCheck {
        refs: account
            .captures_iter(src)
            .map(|c| c[1].split('.').map(|s| s.trim().to_string()).collect())
            .collect(),
        constant: constant.is_match(src),
        ties,
        text,
    };
    let b = blanked.as_bytes();
    let mut out = Vec::new();
    let (mut depth, mut i) = (0i32, 0usize);
    while i < b.len() {
        let ch = b[i];
        let starts_word = i == 0 || !(b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_');
        // Inside a non-ASCII character there is nothing to start.
        if depth == 0 && starts_word && blanked.is_char_boundary(i) && expr.is_char_boundary(i) {
            if let Some(m) = alias.captures(&expr[i..]) {
                let to: String = m[2].chars().filter(|c| !c.is_whitespace()).collect();
                let re = cached_regex(&format!(r"(^|[^.\w]){}\s*\.", regex::escape(&m[1])));
                aliases.push((re, to));
                i += m.get(0).unwrap().end();
                continue;
            }
            if let Some(m) = mac.captures(&blanked[i..]) {
                let at = i + m.get(0).unwrap().end();
                if let Some(close) = closing_paren(&blanked[at..]) {
                    let name = &m[1];
                    let args = split_top(&blanked[at..at + close], &expr[at..at + close]);
                    let keep = if name == "require" { 1 } else { 2 };
                    let written: Vec<String> =
                        args.into_iter().take(keep).map(|a| unalias(&a, &aliases)).collect();
                    // `a == b` reads the same both ways round: sorted for the
                    // text, attached by the order written.
                    let mut args = written.clone();
                    if name != "require" && !name.ends_with("_gt") && !name.ends_with("_gte") {
                        args.sort();
                    }
                    let joined = args.join(",");
                    let ties = match name {
                        "require_keys_eq" => true,
                        "require_eq" => key.is_match(&joined),
                        "require" => key.is_match(&joined) && joined.contains("==") && !joined.contains("!="),
                        _ => false,
                    };
                    out.push(check(norm(&format!("{name}!({joined})")), &written.join(","), ties));
                    i = at + close + 1;
                    continue;
                }
            }
            if blanked[i..].starts_with("if") && b.get(i + 2).is_some_and(|c| !c.is_ascii_alphanumeric() && *c != b'_') {
                // The condition runs to the `{` at its own depth.
                let mut d = 0i32;
                let open = blanked[i + 2..].char_indices().find_map(|(j, c)| {
                    match c {
                        '(' | '[' => d += 1,
                        ')' | ']' => d -= 1,
                        '{' if d == 0 => return Some(i + 2 + j),
                        _ => {}
                    }
                    None
                });
                if let Some(open) = open {
                    if let Some(block) = braced(&blanked[open + 1..]) {
                        let mut end = open + 1 + block.len() + 1;
                        let body = expr[open + 1..open + 1 + block.len()].trim_start();
                        let has_else = blanked[end.min(blanked.len())..].trim_start().starts_with("else");
                        if fails.is_match(body) && !has_else {
                            let cond = unalias(expr[i + 2..open].trim(), &aliases);
                            // `if (x)` and `if x` are one check.
                            let cond = match cond.strip_prefix('(').and_then(|c| c.strip_suffix(')')) {
                                Some(inner) if closing_paren(inner).is_none() => inner.to_string(),
                                _ => cond,
                            };
                            let ties = key.is_match(&cond) && cond.contains("!=") && !cond.contains("==");
                            out.push(check(format!("if {}", norm(&cond)), &cond, ties));
                        }
                        // Skip the whole `else if … else` chain: its `if`s are branches.
                        while blanked[end.min(blanked.len())..].trim_start().starts_with("else") {
                            let Some(next) = blanked[end..].find('{') else { break };
                            let Some(block) = braced(&blanked[end + next + 1..]) else { break };
                            end = end + next + 1 + block.len() + 1;
                        }
                        i = end;
                        continue;
                    }
                }
            }
        }
        match ch {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            _ => {}
        }
        i += 1;
    }
    out
}

/// `a==b` / `a!=b` with the two sides in order, so writing them the
/// other way round is the same check; anything else unchanged.
fn commuted(t: &str) -> String {
    let (prefix, body) = match t.find('(') {
        Some(i) if t[..i].ends_with('!') && t.ends_with(')') => (&t[..=i], &t[i + 1..t.len() - 1]),
        _ => match t.strip_prefix("if") {
            Some(rest) => ("if ", rest.trim_start()),
            None => ("", t),
        },
    };
    let b = body.as_bytes();
    let (mut depth, mut quoted, mut compound) = (0i32, false, false);
    let mut ops = Vec::new();
    let mut i = 0;
    while i < b.len() {
        // Literals are kept in the text: an operator inside one is not one.
        if !quoted {
            if let Some(n) = body.is_char_boundary(i).then(|| raw_string_len(&body[i..])).flatten().filter(|_| i == 0 || !b[i - 1].is_ascii_alphanumeric()) {
                i += n;
                continue;
            }
        }
        match b[i] {
            b'"' if i == 0 || b[i - 1] != b'\\' => quoted = !quoted,
            _ if quoted => {}
            b'&' | b'|' if depth == 0 && b.get(i + 1) == Some(&b[i]) => compound = true,
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            b'=' | b'!'
                if depth == 0
                    && b.get(i + 1) == Some(&b'=')
                    && (i == 0 || !matches!(b[i - 1], b'=' | b'<' | b'>' | b'!')) =>
            {
                ops.push(i)
            }
            _ => {}
        }
        i += 1;
    }
    let (Some(&op), true) = (ops.first(), ops.len() == 1 && !compound) else { return t.to_string() };
    let (l, r) = (&body[..op], &body[op + 2..]);
    let (l, r) = if l <= r { (l, r) } else { (r, l) };
    let close = if prefix.ends_with('(') { ")" } else { "" };
    format!("{prefix}{l}{}{r}{close}", &body[op..op + 2])
}

/// Attach a body check to the first slot it names, or to the
/// instruction when it names none.
fn attach_body_check(
    ix: &str,
    chk: BodyCheck,
    out: &mut HashMap<(String, String), Slot>,
    ix_checks: &mut HashMap<String, Vec<String>>,
) {
    let heads: Vec<String> = chk
        .refs
        .iter()
        .filter_map(|segs| {
            (1..=segs.len())
                .rev()
                .map(|k| segs[..k].join("."))
                .find(|p| out.contains_key(&(ix.to_string(), p.clone())))
        })
        .collect();
    // `x.key` without `()` is an address only on an `AccountInfo`-like
    // slot; on `Account<T>` it reads a data field and ties nothing.
    // The full path, so `external.user.key` is not `internal.user`'s.
    let field_key_on_data = |h: &String| {
        let field = chk.text.match_indices(&format!("{h}.key")).any(|(i, m)| {
            let before = chk.text[..i].chars().next_back();
            !before.is_some_and(|c| c.is_alphanumeric() || c == '_' || c == '.')
                && !chk.text[i + m.len()..].starts_with('(')
                && !chk.text[i + m.len()..].starts_with(|c: char| c.is_alphanumeric() || c == '_')
        });
        field
            && out.get(&(ix.to_string(), h.clone())).is_some_and(|s| {
                matches!(s.ty.as_str(), "Account" | "AccountLoader" | "InterfaceAccount")
            })
    };
    // Such a slot drops out of the tie; the rest of the check still ties.
    let tied: Vec<String> = heads.iter().filter(|h| !field_key_on_data(h)).cloned().collect();
    let Some(first) = heads.first().cloned() else {
        // Every copy kept: diff counts them.
        ix_checks.entry(ix.to_string()).or_default().push(chk.text);
        return;
    };
    let mut names = tied;
    if chk.constant {
        names.push("::".into());
    }
    if let Some(s) = out.get_mut(&(ix.to_string(), first)) {
        s.attrs.body.push(chk.text);
        if chk.ties {
            s.attrs.body_keys.push(names);
        }
    }
}

/// Offset of the `)` that closes a parenthesis already opened.
pub(crate) fn closing_paren(s: &str) -> Option<usize> {
    let mut depth = 0i32;
    for (i, ch) in s.char_indices() {
        match ch {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' if depth == 0 => return Some(i),
            ')' | ']' | '}' => depth -= 1,
            _ => {}
        }
    }
    None
}

/// `expr` split at the top-level commas `blanked` (the same bytes, with
/// literals blanked) shows, each part with whitespace removed.
fn split_top(blanked: &str, expr: &str) -> Vec<String> {
    let (mut depth, mut start, mut parts) = (0i32, 0usize, Vec::new());
    for (i, ch) in blanked.char_indices() {
        match ch {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            ',' if depth == 0 => {
                parts.push(&expr[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    parts.push(&expr[start..]);
    parts
        .into_iter()
        .map(|p| p.chars().filter(|c| !c.is_whitespace()).collect::<String>())
        .filter(|p| !p.is_empty())
        .collect()
}

const TYPED: &[&str] = &[
    "Account",
    "AccountLoader",
    "InterfaceAccount",
    "Signer",
    "Program",
    "Interface",
    "Sysvar",
    "SystemAccount",
];

fn is_unchecked(ty: &str) -> bool {
    let base = base_ident(ty);
    base == "UncheckedAccount" || base == "AccountInfo"
}

/// First identifier under any `Box<` / `Option<` wrappers.
fn base_ident(ty: &str) -> String {
    let mut t = ty.trim();
    loop {
        let next = t.strip_prefix("Box<").or_else(|| t.strip_prefix("Option<"));
        match next {
            Some(rest) => t = rest.trim(),
            None => break,
        }
    }
    t.chars().take_while(|c| c.is_alphanumeric() || *c == '_').collect()
}

fn classify(ty: &str, accounts_structs: &[String]) -> Field {
    if is_unchecked(ty) {
        return Field::Kind(SlotKind::Unchecked);
    }
    let base = base_ident(ty);
    if TYPED.contains(&base.as_str()) {
        return Field::Kind(SlotKind::Typed);
    }
    if accounts_structs.iter().any(|n| *n == base) {
        return Field::Composite(base);
    }
    Field::Unknown
}

/// Blank out comments and string literals, keeping line structure, so
/// text inside them is never read as a struct or a field.
pub(crate) fn strip_comments_and_strings(src: &str) -> String {
    strip(src, false)
}

/// Blank out comments only: the text constraint expressions are read
/// from, so a changed string literal in one is still a change.
pub(crate) fn strip_comments(src: &str) -> String {
    strip(src, true)
}

/// Both strippers blank byte for byte, so offsets in their outputs and
/// in `src` agree.
fn strip(src: &str, keep_strings: bool) -> String {
    let b = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    let blank = |out: &mut String, s: &str| {
        for ch in s.chars() {
            let fill = if ch == '\n' { '\n' } else { ' ' };
            for _ in 0..ch.len_utf8() {
                out.push(fill);
            }
        }
    };
    while i < b.len() {
        let rest = &src[i..];
        let skip = if rest.starts_with("//") {
            rest.find('\n').unwrap_or(rest.len())
        } else if rest.starts_with("/*") {
            block_comment_len(rest)
        } else if let Some(n) = raw_string_len(rest) {
            n
        } else if rest.starts_with('"') {
            let mut j = 1;
            while j < rest.len() {
                match rest.as_bytes()[j] {
                    b'\\' => j += 2,
                    b'"' => break,
                    _ => j += 1,
                }
            }
            (j + 1).min(rest.len())
        } else if let Some(n) = char_literal_len(rest) {
            n
        } else {
            0
        };
        let is_comment = rest.starts_with("//") || rest.starts_with("/*");
        if skip > 0 && keep_strings && !is_comment {
            out.push_str(&src[i..i + skip]);
            i += skip;
        } else if skip > 0 {
            blank(&mut out, &src[i..i + skip]);
            i += skip;
        } else {
            let ch = rest.chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

/// Length of a block comment at the start of `s`, nesting as Rust's do;
/// unterminated runs to the end.
fn block_comment_len(s: &str) -> usize {
    let b = s.as_bytes();
    let (mut depth, mut i) = (0usize, 0usize);
    while i + 1 < b.len() {
        if b[i] == b'/' && b[i + 1] == b'*' {
            depth += 1;
            i += 2;
        } else if b[i] == b'*' && b[i + 1] == b'/' {
            depth -= 1;
            i += 2;
            if depth == 0 {
                return i;
            }
        } else {
            i += 1;
        }
    }
    s.len()
}

/// Length of a char literal (`'{'`, `'\n'`, `'\u{7b}'`) at the start of
/// `s`. A lifetime (`'info`) has no closing quote within reach.
fn char_literal_len(s: &str) -> Option<usize> {
    let rest = s.strip_prefix('\'')?;
    if let Some(esc) = rest.strip_prefix('\\') {
        let close = esc.find('\'')?;
        return (close <= 8).then_some(close + 3);
    }
    let ch = rest.chars().next()?;
    rest[ch.len_utf8()..].starts_with('\'').then_some(ch.len_utf8() + 2)
}

/// Length of a raw string literal (`r"…"`, `r#"…"#`, …) at the start of
/// `s`, if there is one.
fn raw_string_len(s: &str) -> Option<usize> {
    let rest = s.strip_prefix('r').or_else(|| s.strip_prefix("br"))?;
    let hashes = rest.chars().take_while(|c| *c == '#').count();
    let body = rest[hashes..].strip_prefix('"')?;
    let close = format!("\"{}", "#".repeat(hashes));
    // Unterminated: blank to the end rather than reading the rest as code.
    Some(body.find(&close).map_or(s.len(), |end| s.len() - body.len() + end + close.len()))
}

/// The text up to the brace that closes one already opened.
pub(crate) fn braced(s: &str) -> Option<&str> {
    let mut depth = 1;
    for (i, ch) in s.char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&s[..i]);
                }
            }
            _ => {}
        }
    }
    None
}

pub(crate) fn collect(dir: &Path, out: &mut Vec<(String, String)>) -> Result<()> {
    if dir.is_file() {
        out.push((dir.display().to_string(), fs::read_to_string(dir)?));
        return Ok(());
    }
    let mut entries: Vec<_> = fs::read_dir(dir)?.collect::<std::io::Result<_>>()?;
    entries.sort_by_key(|e| e.path());
    for e in entries {
        let p = e.path();
        if p.is_dir() {
            collect(&p, out)?;
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push((p.display().to_string(), fs::read_to_string(&p)?));
        }
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn escrow_slots_are_classified_by_declared_type() {
        let k = SourceKinds::parse(include_str!(
            "../../../examples/escrow-demo/programs/escrow/src/lib.rs"
        ));
        assert_eq!(k.get("unsafe_withdraw", "vault"), Some(SlotKind::Unchecked));
        assert_eq!(k.get("unsafe_withdraw", "depositor"), Some(SlotKind::Unchecked));
        assert_eq!(k.get("deposit", "vault"), Some(SlotKind::Typed));
        assert_eq!(k.get("claim", "depositor"), Some(SlotKind::Unchecked));
        assert_eq!(k.get("unsafe_set_amount_from_source", "target"), Some(SlotKind::Typed));
    }

    #[test]
    fn aliases_unknown_types_duplicates_and_text_in_strings() {
        let src = r##"
type Raw<'info> = AccountInfo<'info>;
pub fn a(ctx: Context<A>) -> Result<()> {}
pub fn b(ctx: Context<Dup>) -> Result<()> {}
#[derive(Accounts)]
pub struct A<'info> {
    pub vault: Raw<'info>,
    pub(crate) state: Box<Account<'info, State>>,
    hidden: UncheckedAccount<'info>,
    pub custom: Wrapper<'info>,
    pub maybe: Option<UncheckedAccount<'info>>,
}
mod one {
    #[derive(Accounts)]
    pub struct Dup<'info> { pub x: AccountInfo<'info>, }
}
mod two {
    #[derive(Accounts)]
    pub struct Dup<'info> { pub x: Account<'info, X>, }
}
/* #[derive(Accounts)]
pub struct A<'info> { pub state: AccountInfo<'info>, } */
const DOC: &str = r#"
#[derive(Accounts)]
pub struct A<'info> {
    pub custom: AccountInfo<'info>,
}
"#;
"##;
        let k = SourceKinds::parse(src);
        assert_eq!(k.get("a", "vault"), None); // alias: unplaced
        assert_eq!(k.get("a", "state"), Some(SlotKind::Typed));
        assert_eq!(k.get("a", "hidden"), Some(SlotKind::Unchecked));
        assert_eq!(k.get("a", "custom"), None);
        assert_eq!(k.get("a", "maybe"), Some(SlotKind::Unchecked));
        assert_eq!(k.get("b", "x"), None);
    }

    #[test]
    fn nested_comments_and_unterminated_raw_strings_hide_their_contents() {
        // Either leak would define a second X, and a duplicate name is
        // left unmapped — so Some(Unchecked) proves neither leaked.
        let src = r####"
pub fn a(ctx: Context<X>) -> Result<()> {}
#[derive(Accounts)]
pub struct X<'info> {
    pub vault: AccountInfo<'info>,
}
/* outer /* inner */
#[derive(Accounts)]
pub struct X<'info> { pub vault: Account<'info, V>, }
*/
const S: &str = r##"never closed "# and then
#[derive(Accounts)]
pub struct X<'info> { pub vault: Account<'info, V>, }
"####;
        assert_eq!(SourceKinds::parse(src).get("a", "vault"), Some(SlotKind::Unchecked));
    }

    #[test]
    fn aliases_are_never_resolved() {
        let src = r#"
mod a { type Base<'info> = AccountInfo<'info>; }
mod b {
    type Base<'info> = Account<'info, State>;
    type Local<'info> = Base<'info>;
}
pub fn f(ctx: Context<F>) -> Result<()> {}
#[derive(Accounts)]
pub struct F<'info> {
    pub state: Local<'info>,
}
"#;
        assert_eq!(SourceKinds::parse(src).get("f", "state"), None);
    }

    #[test]
    fn attribute_items_not_words_in_expressions() {
        let src = r#"
pub fn f(ctx: Context<F>) -> Result<()> {}
#[derive(Accounts)]
pub struct F<'info> {
    #[account(
        mut,
        has_one = authority @ E::Auth,
        constraint = {
            let signer = is_ok(seeds, owner);
            signer
        } @ E::Bad,
        constraint = vault.amount
            >= min,
    )]
    pub vault: Box<Account<'info, Vault>>,
    pub maybe: Option<Account<'info, Config>>,
}
"#;
        let k = SourceKinds::parse(src);
        let v = k.slot("f", "vault").unwrap();
        assert!(v.attrs.mutable && !v.attrs.signer && !v.attrs.seeds && !v.attrs.owner);
        assert_eq!(v.attrs.has_one, vec!["authority"]);
        assert_eq!(
            v.attrs.constraints,
            vec!["{ let signer = is_ok(seeds, owner); signer }", "vault.amount >= min"]
        );
        assert_eq!(v.full_ty, "Account<'info,Vault>");
        assert!(!v.optional && k.slot("f", "maybe").unwrap().optional);
    }

    #[test]
    fn constraint_literals_and_turbofish_commas_are_kept() {
        let src = r#"
pub fn f(ctx: Context<F>) -> Result<()> {}
#[derive(Accounts)]
pub struct F<'info> {
    #[account(
        constraint = role == "admin" // a comment, with a comma
            @ E::Role,
        constraint = check::<Policy, Admin>(x),
        constraint = name == "team@alpha(" @ E::Name,
        constraint = check::<Result<Admin, User>, Policy>(y),
        constraint = check::<{ N < 3 }, Policy>(z),
        signer,
    )]
    pub vault: Account<'info, Vault>,
}
"#;
        let k = SourceKinds::parse(src);
        assert_eq!(
            k.slot("f", "vault").unwrap().attrs.constraints,
            vec![
                r#"role == "admin""#,
                "check::<Policy, Admin>(x)",
                r#"name == "team@alpha(""#,
                "check::<Result<Admin, User>, Policy>(y)",
                "check::<{ N < 3 }, Policy>(z)",
            ]
        );
        assert!(k.slot("f", "vault").unwrap().attrs.signer);
    }

    #[test]
    fn typed_accounts_not_tied_to_another_slot_are_unbound() {
        let src = r#"
pub fn buy(ctx: Context<Buy>) -> Result<()> {}
pub fn bound(ctx: Context<Bound>) -> Result<()> {}
#[derive(Accounts)]
pub struct Buy<'info> {
    #[account(mut)]
    pub sale: Account<'info, Sale>,
    #[account(mut)]
    pub vault: Account<'info, TokenAccount>,
    #[account(mut, constraint = own.amount > 0 && config.vault == sale.payout)]
    pub config: Account<'info, Config>,
    #[account(mut, constraint = own.key() == config.sale)]
    pub own: Account<'info, TokenAccount>,
    #[account(mut, token::mint = sale.mint)]
    pub mint_only: Account<'info, TokenAccount>,
    #[account(mut, constraint = buyer.key() == consts::reused() @ E::X)]
    pub elsewhere: Account<'info, TokenAccount>,
    #[account(seeds = [b"vault", b"sale"], bump)]
    pub registry: Account<'info, Registry>,
    #[account(mut, constraint = same.key() == same.key())]
    pub same: Account<'info, TokenAccount>,
    #[account(mut, constraint = fixed.key() == FIXED_ID)]
    pub fixed: Account<'info, TokenAccount>,
    #[account(constraint = buyer.key == &field_key.owner)]
    pub field_key: Account<'info, TokenAccount>,
    #[account(mut, constraint = keyring.keys_len > 0 && buyer.key() == ADMIN)]
    pub keyring: Account<'info, TokenAccount>,
    #[account(mut, constraint = order.key == config.key)]
    pub order: Account<'info, Order>,
    #[account(mut, constraint = arg.key() == expected)]
    pub arg: Account<'info, TokenAccount>,
    #[account(mut, constraint = sale.key() == sale.key())]
    pub other: Account<'info, TokenAccount>,
    #[account(mut, constraint = err.key() == err.key() @ ErrorCode::Unauthorized)]
    pub err: Account<'info, TokenAccount>,
    #[account(mut, constraint = call.key() == helpers::identity(expected))]
    pub call: Account<'info, TokenAccount>,
    #[account(mut, address = expected)]
    pub by_arg: Account<'info, TokenAccount>,
    #[account(mut, token::authority = expected)]
    pub owned_by_arg: Account<'info, TokenAccount>,
    #[account(mut, has_one = authority)]
    pub arg_has_one: Account<'info, Vault>,
    #[account(mut, constraint = buyer.key() == ADMIN && clause.amount > 0)]
    pub clause: Account<'info, TokenAccount>,
    #[account(mut, constraint = (buyer.key() == ADMIN && grouped.amount > 0))]
    pub grouped: Account<'info, TokenAccount>,
    #[account(mut, constraint = either.key() == EITHER || buyer.key() == ADMIN)]
    pub either: Account<'info, TokenAccount>,
    #[account(mut, constraint = (both.key() == BOTH) && (both.amount > 0 || buyer.key() == ADMIN))]
    pub both: Account<'info, TokenAccount>,
    #[account(seeds = [b"pos", expected.as_ref()], bump)]
    pub seeded_by_arg: Account<'info, Position>,
    #[account(init_if_needed, payer = buyer, space = 8)]
    pub reused: Account<'info, Receipt>,
    #[account(mut)]
    pub buyer: Signer<'info>,
    pub token_program: Program<'info, Token>,
}
#[derive(Accounts)]
pub struct Bound<'info> {
    #[account(mut, has_one = vault)]
    pub sale: Account<'info, Sale>,
    #[account(mut)]
    pub vault: Account<'info, TokenAccount>,
    #[account(mut, associated_token::mint = mint, associated_token::authority = sale)]
    pub escrow: Account<'info, TokenAccount>,
    #[account(mut, token::authority = sale)]
    pub owned_by_sale: Account<'info, TokenAccount>,
    pub mint: Account<'info, Mint>,
    #[account(mut, constraint = payout.key() == sale.payout @ E::Payout)]
    pub payout: Account<'info, TokenAccount>,
    #[account(address = crate::TREASURY)]
    pub treasury: Account<'info, TokenAccount>,
    #[account(seeds = [b"config"], bump)]
    pub singleton: Account<'info, Config>,
    #[account(init, payer = buyer, space = 8)]
    pub receipt: Account<'info, Receipt>,
    #[account(mut, constraint = fee.key() == FEE_VAULT)]
    pub fee: Account<'info, TokenAccount>,
    #[account(seeds = [b"pos", owner.key().as_ref()], bump)]
    pub position: Account<'info, Position>,
    pub owner: Account<'info, Owner>,
    #[account(mut)]
    pub buyer: Signer<'info>,
}
"#;
        let k = SourceKinds::parse(src);
        // `config.vault` and `config.sale` select fields: they do not tie
        // `vault` or `sale`. `own.key() == config.sale` ties both `own` and
        // `config`; `consts::reused()` names no slot, and `b"vault"` is a literal.
        for slot in [
            "sale", "vault", "mint_only", "reused", "elsewhere", "same", "arg", "other", "err",
            "call", "by_arg", "seeded_by_arg", "owned_by_arg", "arg_has_one", "clause",
            "grouped", "either", "keyring", "order",
        ] {
            assert!(k.unbound("buy", slot), "{slot}");
        }
        for slot in ["own", "config", "registry", "fixed", "both", "field_key", "buyer", "token_program"] {
            assert!(!k.unbound("buy", slot), "{slot}");
        }
        for slot in [
            "sale", "vault", "escrow", "payout", "receipt", "fee", "position", "owner", "treasury",
            "singleton", "mint",
        ] {
            assert!(!k.unbound("bound", slot), "{slot}");
        }
        // One authority can own many token accounts.
        assert!(k.unbound("bound", "owned_by_sale"));
    }

    /// vipers' `impl Validate` blocks, run through `#[access_control]`,
    /// the way the Saber family (Cashio among them) writes its checks.
    pub(crate) const VALIDATED: &str = r#"
#[access_control(ctx.accounts.validate())]
pub fn print(ctx: Context<Print>, amount: u64) -> Result<()> {}
pub fn unvalidated(ctx: Context<Print>) -> Result<()> {}
#[derive(Accounts)]
pub struct Common<'info> {
    pub bank: Box<Account<'info, Bank>>,
    pub crate_mint: Account<'info, Mint>,
    pub crate_token: Account<'info, CrateToken>,
}
#[derive(Accounts)]
pub struct Print<'info> {
    pub common: Common<'info>,
    #[account(mut)]
    pub source: Account<'info, TokenAccount>,
    #[account(mut)]
    pub destination: Account<'info, TokenAccount>,
    #[account(mut)]
    pub fee: Account<'info, TokenAccount>,
    pub issue_authority: Account<'info, Authority>,
    pub depositor: Signer<'info>,
}
impl<'info> Validate<'info> for Common<'info> {
    fn validate(&self) -> Result<()> {
        assert_keys_eq!(self.bank.crate_mint, self.crate_mint, "mint");
        assert_keys_eq!(self.crate_mint, self.crate_token.mint);
        Ok(())
    }
}
impl<'info> ::vipers::Validate<'info> for crate::Print<'info> {
    fn validate(&self) -> Result<()> {
        Validate::validate(&self.common)?;
        assert_keys_eq![&self.depositor, self.source.owner.key()];
        assert_keys_neq!(self.destination, self.source);
        assert_keys_eq!(self.issue_authority, crate::ISSUE_AUTHORITY);
        Ok(())
    }
}
"#;

    #[test]
    fn vipers_validate_checks_tie_slots_when_access_control_runs_them() {
        let k = SourceKinds::parse(VALIDATED);
        for slot in ["common.bank", "common.crate_mint", "common.crate_token", "source", "issue_authority"] {
            assert!(!k.unbound("print", slot), "{slot}");
        }
        // `assert_keys_neq!` ties nothing; `fee` is checked nowhere.
        assert!(k.unbound("print", "destination") && k.unbound("print", "fee"));
        // Without `#[access_control]` the impl never runs.
        assert!(k.unbound("unvalidated", "source") && k.unbound("unvalidated", "common.bank"));
        assert_eq!(
            k.slot("print", "common.bank").unwrap().attrs.validate,
            vec!["assert_keys_eq!(common.bank.crate_mint, common.crate_mint)"]
        );
        assert_eq!(
            k.slot("print", "destination").unwrap().attrs.validate,
            vec!["assert_keys_neq!(destination, source)"]
        );
    }

    /// Without an IDL the map's columns come from the attributes (#11),
    /// accounts in declaration order with composites flattened in place.
    #[test]
    fn to_idl_reads_the_columns_from_the_attributes() {
        let src = r#"
pub fn swap(ctx: Context<Swap>) -> Result<()> {}
#[derive(Accounts)]
pub struct Pool<'info> {
    #[account(mut, seeds = [b"pool"], bump)]
    pub state: Account<'info, State>,
}
#[derive(Accounts)]
pub struct Swap<'info> {
    #[account(mut)]
    pub user: Signer<'info>,
    pub pool: Pool<'info>,
    #[account(mut, address = pool.state.vault)]
    pub vault: Account<'info, TokenAccount>,
    #[account(mut, associated_token::mint = mint, associated_token::authority = user)]
    pub user_ata: Account<'info, TokenAccount>,
    pub mint: Account<'info, Mint>,
    pub token_program: Program<'info, Token>,
}
"#;
        let idl = SourceKinds::parse(src).to_idl();
        let ix = &idl.instructions[0];
        let rows: Vec<(String, bool, bool, bool, bool)> = ix
            .flat_accounts()
            .iter()
            .map(|f| {
                let a = f.account;
                (f.path(), a.signer, a.writable, a.pda.is_some(), a.address.is_some())
            })
            .collect();
        let fresh = SourceKinds::parse(&src.replace("    pub mint: Account<'info, Mint>,", "    #[account(init, payer = user, space = 8)]\n    pub mint: Account<'info, Mint>,"))
            .to_idl();
        let mint = fresh.instructions[0].flat_accounts().into_iter().find(|f| f.path() == "mint").unwrap();
        // A non-PDA `init` account signs, as Anchor's IDL says.
        assert!(mint.account.signer && mint.account.writable);
        let want = [
            ("user", true, true, false, false),
            ("pool.state", false, true, true, false),
            ("vault", false, true, false, true),
            ("user_ata", false, true, true, false),
            ("mint", false, false, false, false),
            ("token_program", false, false, false, true),
        ];
        assert_eq!(
            rows,
            want.iter().map(|&(p, s, w, pda, a)| (p.to_string(), s, w, pda, a)).collect::<Vec<_>>()
        );
    }

    /// Checks at the top level of a handler body (#12), the forms
    /// sealevel-attacks' `secure` programs use.
    #[test]
    fn handler_body_checks_are_read_at_the_top_level() {
        let src = r#"
pub fn act(ctx: Context<Act>, bump: u8) -> Result<()> {
    if !ctx.accounts.authority.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }
    let token = Token::unpack(&ctx.accounts.token.data.borrow())?;
    if ctx.accounts.authority.key != &token.owner {
        return Err(ProgramError::InvalidAccountData);
    }
    require_keys_eq!(ctx.accounts.vault.key(), ctx.accounts.pool.vault, E::Vault);
    require!(token.amount > 0, E::Empty);
    if ctx.accounts.a.key() == ctx.accounts.b.key() {
        return err!(E::Same);
    }
    if bump > 3 {
        msg!("not a check: no error");
    }
    if bump == 0 {
        return Err(E::A.into());
    } else if ctx.accounts.vault.key() != ctx.accounts.pool.vault {
        return Err(E::B.into());
    } else {
        msg!("an if with an else is a branch, not a guard");
    }
    if bump == 9 {
        return Ok(MyErr::new());
    }
    for _ in 0..1 {
        require!(ctx.accounts.pool.open, E::Closed);
    }
    Ok(())
}
#[derive(Accounts)]
pub struct Act<'info> {
    pub authority: AccountInfo<'info>,
    pub token: AccountInfo<'info>,
    #[account(mut)]
    pub vault: Account<'info, Vault>,
    pub pool: Account<'info, Pool>,
    pub a: Account<'info, Vault>,
    pub b: Account<'info, Vault>,
}
"#;
        let k = SourceKinds::parse(src);
        let body = |p: &str| k.slot("act", p).unwrap().attrs.body.clone();
        assert_eq!(body("authority"), vec!["if !authority.is_signer", "if &token.owner!=authority.key"]);
        // Text sorted, attached to `vault`, the first written.
        assert_eq!(body("vault"), vec!["require_keys_eq!(pool.vault,vault.key())"]);
        assert!(body("pool").is_empty(), "inside a loop is not top level");
        assert_eq!(body("a"), vec!["if a.key()==b.key()"]);
        assert_eq!(k.ix_checks("act"), ["require!(token.amount>0)"], "no else-if, no `return Ok(..Err..)`");
        // `require_keys_eq!` ties vault to pool; `a == b` failing is a
        // difference check and ties nothing.
        assert!(!k.unbound("act", "vault") && !k.unbound("act", "pool"));
        assert!(k.unbound("act", "a") && k.unbound("act", "b"));

        // An `==` in a string is not the operator; `>=` is not `==`.
        assert_eq!(commuted("require!(\"a==b\"==a.key())"), commuted("require!(a.key()==\"a==b\")"));
        assert_eq!(commuted("require!(a.amount>=b.amount)"), "require!(a.amount>=b.amount)");
        assert_eq!(commuted("require!(a.key()==f(\"x&&y\"))"), commuted("require!(f(\"x&&y\")==a.key())"));
        assert_eq!(commuted("require!(r#\"p==q\"#.k()==a.key())"), commuted("require!(a.key()==r#\"p==q\"#.k())"));

        // The field form is judged on the account it is read from.
        let paths = r#"
pub fn act(ctx: Context<Act>) -> Result<()> {
    require_keys_eq!(ctx.accounts.external.user.key, ctx.accounts.internal.user.key(), E::X);
    Ok(())
}
#[derive(Accounts)]
pub struct Ext<'info> {
    pub user: AccountInfo<'info>,
}
#[derive(Accounts)]
pub struct Int<'info> {
    pub user: Account<'info, User>,
}
#[derive(Accounts)]
pub struct Act<'info> {
    pub external: Ext<'info>,
    pub internal: Int<'info>,
}
"#;
        assert!(!SourceKinds::parse(paths).unbound("act", "internal.user"));

        // `.key` on `Account<T>` is a data field: no tie.
        let data = src.replace(
            "    require!(token.amount > 0, E::Empty);",
            "    require!(token.amount > 0, E::Empty);\n    require_eq!(ctx.accounts.a.key, ctx.accounts.b.key, E::K);",
        );
        let k = SourceKinds::parse(&data);
        assert!(k.unbound("act", "a") && k.unbound("act", "b"));
        // In a compound check only the data-field account drops out.
        let compound = src.replace(
            "    require!(token.amount > 0, E::Empty);",
            "    require!(token.amount > 0, E::Empty);\n    require!(ctx.accounts.a.key() == ctx.accounts.b.key() && ctx.accounts.vault.key == EXPECTED, E::K);",
        );
        let k = SourceKinds::parse(&compound);
        assert!(!k.unbound("act", "a") && !k.unbound("act", "b"));
    }

    /// strip() blanks byte for byte: non-ASCII text in a comment or a
    /// string before the attribute must not shift the expression read
    /// from the comments-only copy.
    #[test]
    fn non_ascii_before_an_expression_keeps_offsets_aligned() {
        let src = "pub fn f(ctx: Context<F>) -> Result<()> {}\n\
            // 日本語のコメント — with an em dash\n\
            const NOTE: &str = \"ünïcödé ✓\";\n\
            #[derive(Accounts)]\n\
            pub struct F<'info> {\n\
                /// ドキュメント\n\
                #[account(constraint = vault.owner_name == \"所有者\" @ E::X)]\n\
                pub vault: Account<'info, Vault>,\n\
            }\n";
        assert_eq!(strip(src, false).len(), src.len());
        assert_eq!(strip(src, true).len(), src.len());
        let k = SourceKinds::parse(src);
        let v = k.slot("f", "vault").unwrap();
        assert_eq!(v.attrs.constraints, vec!["vault.owner_name == \"所有者\""]);
        assert_eq!(v.line, 8);
    }

    #[test]
    fn brace_char_literals_do_not_end_a_struct() {
        let src = r#"
pub fn a(ctx: Context<A>) -> Result<()> { let _ = '}'; let _ = '\''; }
#[derive(Accounts)]
pub struct A<'info> {
    pub vault: AccountInfo<'info>,
}
"#;
        assert_eq!(SourceKinds::parse(src).get("a", "vault"), Some(SlotKind::Unchecked));
    }

    #[test]
    fn instruction_attribute_with_an_array_type_is_skipped_over() {
        let src = r#"
pub fn claim(ctx: Context<Claim>, bump: u8, proof: Vec<[u8; 32]>) -> Result<()> {}
#[derive(Accounts)]
#[instruction(_bump: u8, _proof: Vec<[u8; 32]>)]
pub struct Claim<'info> {
    pub claimant: AccountInfo<'info>,
}
"#;
        assert_eq!(SourceKinds::parse(src).get("claim", "claimant"), Some(SlotKind::Unchecked));
    }

    #[test]
    fn lifetimed_context_boxed_types_and_composites() {
        let src = r#"
pub fn swap<'info>(ctx: Context<'_, '_, '_, 'info, Swap<'info>>, amount: u64) -> Result<()> {}
#[derive(Accounts)]
pub struct Swap<'info> {
    pub pool: Box<Account<'info, Pool>>,
    /// CHECK: anything
    pub recipient: UncheckedAccount<'info>,
    pub inner: Inner<'info>,
}
#[derive(Accounts)]
pub struct Inner<'info> {
    pub authority: AccountInfo<'info>, // comment, with a comma
    pub mint: Box<InterfaceAccount<'info, Mint>>,
}
"#;
        let k = SourceKinds::parse(src);
        assert_eq!(k.get("swap", "pool"), Some(SlotKind::Typed));
        assert_eq!(k.get("swap", "recipient"), Some(SlotKind::Unchecked));
        assert_eq!(k.get("swap", "inner.authority"), Some(SlotKind::Unchecked));
        assert_eq!(k.get("swap", "inner.mint"), Some(SlotKind::Typed));
        assert_eq!(k.get("swap", "missing"), None);
    }
}
