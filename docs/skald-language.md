# Skald — the Kern contract language

> *Skald (Old Norse): a court poet, charged with composing sagas that outlive the kings they served.*

Skald is the smart contract language of Kern. It is small and statically typed, and a contract declares invariants that the chain checks. The reference compiler and interpreter live in [`kern/skald/`](https://github.com/vaneeckhoutnicolas/kern/tree/main/kern/skald).

## Design principles

- **Small surface area.** Skald has a few primitive types, no inheritance, no implicit conversions, no dynamic dispatch, no recursion at all (the static call graph must be acyclic, rejected at deploy time). The grammar fits on one page.
- **Declarative invariants.** Every contract declares the conditions that must hold across all state transitions. The runtime enforces them. Invariants are not comments.
- **Resource-typed storage.** Storage is a typed schema; no dynamic field names. Updates are atomic — either the whole entry call succeeds and the new state passes all invariants, or the call reverts and storage is unchanged.
- **Clean separation between read and write.** `entry` mutates; `view` reads; `internal` is a private helper. A `view` runs outside a transaction and pays no fee.

## Comparison with other contract languages

Skald is not trying to be the most powerful smart-contract language. It is trying to be the most *legible* one — readable not only by the engineer who writes it, but by the auditor who reviews it and the regulator who must be convinced the contract does what it claims. The table below positions Skald against the languages a team would realistically evaluate.

| Dimension | Solidity (Ethereum) | Vyper (Ethereum) | Michelson (Tezos) | Rust + Anchor (Solana) | Move (Aptos / Sui) | Clarity (Stacks) | **Skald (Kern)** |
|---|---|---|---|---|---|---|---|
| **Paradigm** | OOP, imperative | Pythonic, imperative | Stack-based, low-level | Systems, imperative | Resource-oriented | Functional, LISP-like | Declarative + small imperative core |
| **Type system** | Static, weak coercions | Static, stricter | Static, strongly typed | Static, very rich | Static, linear resources | Static, decidable | Static, 4 primitive types, no implicit coercion |
| **Invariants** | Manual `require`/`assert`; external tools (Certora, Scribble) for real invariants | Manual asserts | Via external formal proofs | Manual checks | Move Prover (opt-in, compile-time) | Some via asserts + decidability | **First-class `invariant` blocks, runtime-enforced on every state transition and at origination** |
| **Reentrancy** | Famous footgun; needs guards | Reduced but possible | Possible | Possible (account confusion) | Hard by design (resources) | Impossible by design | Impossible — no dynamic dispatch, no external calls mid-entry, atomic state transition |
| **Inheritance / dynamic dispatch** | Yes (both) | No inheritance | N/A | Traits / generics | Modules, no inheritance | No | None — flat contracts only |
| **Recursion / unbounded loops** | Yes | Bounded | Yes | Yes | Yes | No (decidable) | No — recursion statically rejected; no loop construct |
| **Turing-complete** | Yes | Yes | Yes | Yes | Yes | No (decidable) | No (bounded) |
| **Formal verification** | External (Certora, K, SMTChecker) | External | Native target for proofs (Coq/mi-cho-coq) | External (Kani) | Move Prover (built-in) | Decidability aids analysis | Runtime invariant enforcement (not a proof system — see limits below) |
| **Readability for non-engineers** | Low (semantics hide in modifiers, inheritance) | Medium | Very low (stack machine) | Low (account model, lifetimes) | Medium | Medium-high (explicit, no hidden state) | **High — grammar fits one page; invariants stated in plain Boolean expressions** |
| **Ecosystem maturity** | Largest by far | Mature, niche | Mature | Large, growing | Growing | Small | **None yet — reference implementation only** |

### What Skald borrows, and from whom

Skald is not a from-scratch invention; it is a deliberate synthesis:

- From **Clarity** (Stacks): the conviction that *decidability and the absence of reentrancy are worth giving up Turing-completeness for*. A contract whose behaviour cannot be fully analysed is a contract a regulator cannot trust.
- From **Move** (Aptos/Sui): the idea that the language should make whole *classes* of bugs unrepresentable rather than merely detectable. Move does this with linear resource types; Skald does it with runtime-enforced invariants and a tiny surface.
- From **Vyper** (Ethereum): the discipline of a small, auditable surface area — no inheritance, no inline assembly, no clever metaprogramming.
- From **Michelson** (Tezos): the principle that the on-chain artifact should be amenable to formal reasoning (though Skald keeps the *source* readable rather than optimising for a proof assistant).

### The one thing Skald does that the others do not

Every other language in the table treats invariants as something you *add* — a library, an external prover, a discipline of manual `require` statements. In Skald, the invariant is a **first-class language construct that the runtime enforces unconditionally**:

```
contract Vault {
    storage { total_deposited: int, total_withdrawn: int, balance: int, }

    invariant solvency { balance == total_deposited - total_withdrawn }
    invariant non_negative { balance >= 0 }

    entry withdraw(amount: int) {
        require amount > 0 with "amount must be positive";
        require amount <= balance with "insufficient balance";
        balance = balance - amount;
        total_withdrawn = total_withdrawn + amount;
    }
}
```

After *every* `entry` call, the interpreter evaluates `solvency` and `non_negative` over the post-call storage. If either is false, the entire transaction reverts. The author cannot forget to check; the reviewer cannot miss the check; whoever reads the two `invariant` lines knows what the contract never records: a balance that is not the deposits less the withdrawals, or one below zero. The invariants hold for what the contract records; an execution pays nobody.

**The guarantees are stated apart from the logic.** An invariant block can state a part of the conditions of an offer; no supervisor has approved one, and it is not a statement of compliance.

### Skald's limitations — stated honestly

In keeping with the project's refusal to oversell:

- **Runtime enforcement is not formal proof.** Move's Prover and Michelson's Coq models can prove properties hold for *all* inputs at compile time. Skald checks invariants at *runtime* for the inputs that actually occur. This catches violations and reverts them, but it does not mathematically prove they can never arise. A formal-methods layer for Skald is a candidate for a future version.
- **Bounded expressiveness is a real cost.** No recursion (statically rejected by the type checker) and no loop construct means some algorithms cannot be expressed in Skald directly. This is deliberate — those belong in rollups or off-chain — but it is a genuine limitation for some use cases.
- **No ecosystem yet.** Solidity has a decade of tooling, libraries, and audited patterns. Skald has a reference implementation and ten example contracts. This gap closes only with time and adoption.
- **Invariant evaluation takes steps.** Checking all invariants after every entry call counts in the 10,000 steps of the execution ("Bounds", below): a contract with many invariants has fewer steps left for its entries — the price of the guarantee.

The honest summary: Skald trades raw power and ecosystem maturity for legibility and a class of guarantees enforced by the protocol itself. For Kern's institutional thesis, that is the right trade. For a high-frequency DeFi protocol that needs maximum expressiveness, it may not be — and that is what the EVM rollup layer is for.

## Words

A code is a sequence of Unicode characters that writes one contract. It is read word by word:

```
code     := (word | space | comment)*
space    := ' ' | tab | carriage-return | line-feed
comment  := '//' (any character but line-feed)*
word     := keyword | name | number | text | operator

keyword  := 'contract' | 'storage' | 'entry' | 'view' | 'internal' | 'invariant' | 'if' | 'else' | 'require' | 'with' | 'let' | 'true' | 'false' | 'return'
name     := (letter | '_') (letter | digit | '_')*
letter   := 'A'..'Z' | 'a'..'z'
number   := digit+
digit    := '0'..'9'
text     := '"' (escape | any character but '"' and '\')* '"'
escape   := '\"' | '\\' | '\n' | '\t'
operator := '==' | '!=' | '<=' | '>=' | '&&' | '||' | '->' | '+' | '-' | '*' | '/' | '%' | '<' | '>' | '=' | '!' | ',' | ';' | ':' | '{' | '}' | '(' | ')' | '.'
```

Every character of a code belongs to a word, to a space or to a comment. A character that belongs to none of them is refused, wherever it stands: an `@`, a letter with an accent in a name, the quotation mark of a text that nothing closes. Nothing follows the contract but spaces and comments.

Outside a text and a comment, the alphabet is a part of ASCII. The digits are `0` to `9`, the letters are those of the rule above and the spaces are its four: a digit of another script, a no-break space or a form feed is refused like any other character. The reader asks nothing of a Unicode table, so what it reads does not depend on the version of Python that runs a node.

A word is as long as it can be: `==` is one operator, `12abc` is the number `12` then the name `abc`, and `if_` is a name where `if` is a keyword. A keyword is not a name. The names of the four types are names like any other, not keywords. A number is written in decimal digits, and the zeros it starts with change nothing: `007` is `7`. No rule of the grammar uses the full stop.

A name is 64 characters at most. A code that writes a longer one is not read, wherever the name stands: the name of the contract, of a field, of a function, of a parameter, of a local, of a type or of an invariant, where it is declared and where it is used. A run of letters in a text or in a comment is not a name, and neither is a number.

A comment runs from `//` to the end of its line: to the next line feed, or to the end of the code. A carriage return alone does not end it.

A text holds the characters written between its quotation marks, as they are written: `"é"` is one character, two bytes in UTF-8, and a text may run over several lines. Four escapes write what cannot stand there as it is, or is hard to see: `\"` is a quotation mark, `\\` a reverse solidus, `\n` a line feed and `\t` a tabulation. Any other escape is refused. In a text, `//` does not start a comment.

A surrogate that stands alone is not a character: it is refused wherever it stands, in a text and in a comment too.

## Grammar

```
contract       := 'contract' Ident '{' contract_item* '}'
contract_item  := storage_decl | invariant_decl | func_decl

storage_decl   := 'storage' '{' (param (',' param)* ','?)? '}'
invariant_decl := 'invariant' Ident '{' expr '}'

func_decl      := func_kind Ident '(' params? ')' return_type? '{' stmt* expr? '}'
func_kind      := 'entry' | 'view' | 'internal'
params         := param (',' param)*
param          := Ident ':' type
return_type    := '->' type
type           := 'int' | 'address' | 'string' | 'bool'

stmt           := assign_stmt | let_stmt | require_stmt | if_stmt
                | return_stmt | expr ';'
assign_stmt    := Ident '=' expr ';'
let_stmt       := 'let' Ident ':' type '=' expr ';'
require_stmt   := 'require' expr ('with' expr)? ';'
if_stmt        := 'if' '(' expr ')' '{' stmt* '}' ('else' '{' stmt* '}')?
return_stmt    := 'return' expr ';'

expr           := unary (binary unary)*
binary         := '||' | '&&' | '==' | '!=' | '<' | '>' | '<=' | '>=' | '+' | '-' | '*' | '/' | '%'
unary          := '-' Number | '-' unary | '!' unary | atom
atom           := Number | String | 'true' | 'false' | Ident | call | '(' expr ')'
call           := Ident '(' (expr (',' expr)*)? ')'
```

`Ident` is a name, `Number` a number and `String` a text of the words above. The operators of an `expr` bind as the table below says.

A contract declares its storage once at most, and no two of its functions bear one name.

A comma stands between two fields of the storage, and one more may follow the last. An expression that is a statement ends with a semicolon. Only the last statement of a function may do without it, and not in a block of an `if`.

A name that a `let` declares in a branch of an `if` can be read until the end of that branch, and nowhere after it: the other branch, the code that follows the `if` and another `if` may each declare the same name again, with another type. A `let` never takes a name that is already in reach, nor the name of a storage field.

A minus sign that stands right before a number, where a value is expected, is the sign of that number: `-5` and `- 5` are the number minus five, and the lowest integer is written `-9223372036854775808`. A number with its sign is one expression: one level of nesting and one step of an execution. After a value, a minus sign subtracts: `n-1` is `n - 1`.

## Operators (lowest to highest precedence)

| Precedence | Operators              | Associativity |
|-----------:|------------------------|:-------------:|
|         1  | `\|\|`                  | left          |
|         2  | `&&`                    | left          |
|         3  | `==` `!=`               | left          |
|         4  | `<` `>` `<=` `>=`       | left          |
|         5  | `+` `-`                 | left          |
|         6  | `*` `/` `%`             | left          |
|       (u)  | unary `-` unary `!`     | right         |

Integer division (`/`) rounds down, toward minus infinity: `-7 / 2` is `-4`, and so is `7 / -2`. The remainder (`%`) takes the sign of its divisor: `-7 % 2` is `1`, and `7 % -2` is `-1`. Boolean operators short-circuit. An expression evaluates its operands from left to right, and a call evaluates its arguments in the order they are written. Two texts are equal when they hold the same characters, one by one, with nothing normalized.

An operator takes operands of its type, and nothing else:

| Operators | Operands | Result |
|---|---|---|
| `+` | two `int`, or two `string` | `int`, or `string`: the two texts joined |
| `-` `*` `/` `%` | two `int` | `int` |
| `<` `>` `<=` `>=` | two `int` | `bool` |
| `==` `!=` | two operands of one type, any of the four | `bool` |
| `&&` `\|\|` | two `bool` | `bool` |
| unary `-` | one `int` | `int` |
| unary `!` | one `bool` | `bool` |

Nothing is converted: `true` and `false` are not integers, `1` is not a boolean, and a text is neither. The rule is held twice. The type checker holds it on the types a code declares, before a contract is created ([typecheck.md](typecheck.md)). An execution holds it again on the values, whatever the type checker saw of the code: an operator looks at its operands before it computes, and an operand that is not of its type fails the execution like a `require` that refuses, with a text such as `% not defined on (text, int)`. The error names each operand by what it is: `int`, `bool`, `text`, or `no value` for what is none of them, such as what a function that has no value gives. An execution tells an integer, a boolean and a text apart: under an operator, a `string` and an `address` are both texts for it, and the type checker alone tells one from the other.

`&&` and `||` look at their left operand first. When it is not a boolean, the right one is not evaluated, and the error says so: `&& not defined on (int, not evaluated)`.

A division or a remainder by zero fails the execution the same way, with `division by zero` or `remainder by zero`.

## Conditions and messages

A condition is a boolean: the condition of an `if`, the condition of a `require`, and what an invariant gives. Nothing else is true or false: an integer is not true for being other than zero, nor a text for holding a character. The rule is held twice, like the rule of the operators. The type checker holds it on the types a code declares ([typecheck.md](typecheck.md)). An execution holds it again on the values, whatever the type checker saw of the code: a condition that is not a boolean fails the execution like a `require` that refuses, with `if condition must be bool, got int`, `require condition must be bool, got text` or `invariant 'kept' must be bool, got no value`. The error says what the value is, in the words of the operators, and does not write it.

The message of a `require` is a text: what the contract says to who calls it. When the requirement refuses, the execution fails with `require: ` and the message, written as it is, or with `require: requirement failed` when the code gives none. A message that is not a text fails the execution with `require message must be string, got int`: the error says what the value is and does not write it. The message is evaluated when the requirement refuses, and only then.

## Built-in identifiers

These are available in every entry/view body:

| Name      | Type      | Meaning                                           |
|-----------|-----------|---------------------------------------------------|
| `sender`  | `address` | The account that signed the calling transaction.  |
| `amount`  | `int`     | The value (in mukrn) attached to this call. It goes to the address of the contract when the call succeeds, and nothing takes it out. |
| `self`    | `address` | The address of the contract being executed.       |
| `balance` | `int`     | What `self` holds (in mukrn), with the `amount` of this call. |

At origination, the invariants see the account that creates the contract as `sender`, the address of the contract as `self`, what that address already holds as `balance`, and an `amount` of 0.

A view is not part of a transaction: nobody signs it and nothing is paid to it. Its `sender` is the zero address and its `amount` is 0. Its `self` and its `balance` are what its caller gives it, and a caller that gives no balance gives 0. Nothing in the node calls a view yet: whatever does must read in the state what the contract holds.

## Function classes

- **`entry`** — externally callable, may mutate storage. After execution, all invariants must hold.
- **`view`** — externally callable, must not mutate storage, and declares the type of what it returns.
- **`internal`** — callable only from other functions of the same contract. Used to factor logic out of entries and views.

A view writes nothing to storage, itself or through the functions it calls. The type checker refuses a view that assigns a storage field, and a view that calls a function that does, at any depth of calls ([typecheck.md](typecheck.md)): an internal function that assigns a storage field is called from entry points and from other internal functions, from no view and from no invariant. An execution holds the rule again, whatever the type checker saw of the code: while a view runs, an execution that reaches an assignment to a storage field fails like one whose `require` refuses, in whatever function the assignment stands and wherever the view was called from, alone, from an entry point or from an invariant. A view assigns its own parameters and locals, and so do the functions it calls.

The value of a function is the value of the `return` it reaches, or of its last statement when that statement is an expression, with or without its semicolon. A function that reaches no `return` and ends with another statement has no value.

A function that declares no type is called for what it does, not for a value. Its call stands as a statement of its own, `log();`, or as what another function that declares no type returns. Wherever a code expects a value, the type checker refuses the call ([typecheck.md](typecheck.md)): as an operand, as an argument, in an assignment, in a `let`, in a condition, in the message of a `require`, in an invariant, or as what a function that declares a type returns: the expression of a `return`, or the last expression of a view or of an internal function. Such a contract is not created.

What a view or an internal function returns is of the type it declares. The type checker refuses a `return` of another type, and a last expression of another type ([typecheck.md](typecheck.md)). An execution checks the value again: a function that returns a value of another type, or no value where it declares a type, fails like one whose `require` refuses. What an entry point returns goes nowhere, and is not checked when it runs.

## Storage rules

Storage is declared once per contract. Each storage field has a name and a type. At origination, the caller provides the initial values (in the `params`/`initial_storage` field of the origination transaction). A field omitted from the initial storage is given the default of its type:

| Type      | Default          |
|-----------|------------------|
| `int`     | `0`              |
| `bool`    | `false`          |
| `string`  | `""`             |
| `address` | none: on a chain, an origination names every field of the type `address`, or fails |

A caller of the interpreter outside a chain that leaves an address out gets `kn1` followed by 33 zeros, which is no address of a network.

Storage assignments are type-checked twice: by the static type checker before a contract is originated ([typecheck.md](typecheck.md)), and at runtime, value by value. A value given from outside, an initial value or a parameter, is checked the same way, and a type takes nothing else: `true` and `false` are not integers, and `1` is not a boolean.

## Invariants

Each invariant is a Boolean expression over storage fields. After every entry call, the interpreter evaluates all invariants over the post-call storage. If any returns `false`, the call fails: the storage and the amount are as before, and the fee is paid.

Invariants are also evaluated at origination, against the initial storage. A contract that cannot be originated with valid invariants is rejected before it is deployed.

An invariant writes nothing to storage, whatever function it calls. The type checker refuses an invariant that calls a function that assigns a storage field, at any depth of calls ([typecheck.md](typecheck.md)). An execution holds the rule again, whatever the type checker saw of the code: while an invariant is checked, an execution that reaches an assignment to a storage field fails like one whose `require` refuses. A contract is created with the storage its origination gives it, and a call leaves the storage its entry point wrote: checking the invariants changes neither.

## Bounds

What a contract computes is bounded, by the same numbers on every node:

| What is bounded | Bound | What it counts |
|---|---|---|
| An integer | 64 bits, from -2^63 to 2^63 - 1 | Every value an expression gives, whether it is written in the code, read from storage, received as a parameter or computed. `(a * a) % 7` fails when `a * a` leaves 64 bits |
| A text | 4,096 bytes | The same, counted in UTF-8. An address is a text |
| An execution | 10,000 steps | One step for each statement executed and each expression evaluated: in the entry, in the functions it calls and in the invariants checked after it |
| The nesting of the code | 64 levels | The tree of each statement and of each invariant. A statement, an expression and a pair of parentheses are one level each, and a chain `a + b + c` is as deep as it is long |
| A name | 64 characters | Every name the code writes, where it declares it and where it uses it: the contract, its fields, its functions, their parameters and their locals, the types and the invariants |
| The nesting of an execution | 64 levels | A statement and an expression in progress are one level each, through the functions called |

A value that leaves its bound, a step or a level too many, and the execution fails like one whose `require` refuses: storage is unchanged and the fee is debited. The same bounds hold for the invariants of an origination, which are an execution of their own, for the initial storage, and for a view.

A code nested deeper than 64 levels is not read: its origination is refused. Neither is a code that writes a name of more than 64 characters. A number written with more digits than 64 bits hold is read, and fails where it is evaluated.

The bound on names bounds what the language says of a code that it refuses: an error names a few of these names, and the type checker reports 64 errors at most, with one more entry that says so when a contract has more ([typecheck.md](typecheck.md)).

A text and a number are as long as the code that writes them. The reader names a word that it does not expect by its first 64 characters, and by how many it has when it has more. An execution names the same way a text that it is given where an address is expected, and the name of an entry point or of a view that the contract does not have. Both write these characters in ASCII, a character outside it by its code: how Python prints a character depends on its version, and what the language says of a word or of such a text does not. Where an address is expected and the value is not a text, the error says what the value is, as it does for the three other types, and does not write it.

The parser, the type checker and the interpreter walk the code recursively. Without a bound on its nesting, a code nested deeply enough was read or refused according to the Python stack of the node that applied it, and a proposer could build a block that the nodes validating it refused. At the bound, reading, checking and running a code takes fewer than 250 frames of that stack, where Python allows 1,000 by default.

### What a block carries

How many executions a block carries, and how much it may add to the contracts of the state, are bounded by three constants of the genesis of the network ([api-stability.md](api-stability.md), sections 9.12 and 9.18):

| Constant | What it bounds | In a genesis of the program, unless a run gives others |
|---|---|---|
| `creations_per_block` | The contracts a block creates | 1 |
| `calls_per_block` | The calls a block holds | 1 |
| `contract_bytes_per_block` | The bytes a block adds to the contracts of the state, their code and their storage in canonical JSON | 81,920 |

A creation or a call that finds no room in a block waits for another one. One that adds more than `contract_bytes_per_block` by itself fails. With 81,920, a code of 65,536 bytes fits with its storage when it is written as code usually is. Some characters count for two bytes: a quotation mark, a backslash, a tab, a line feed, a carriage return, a backspace and a form feed. Every other character below U+0020 counts for six. A code of that length of which more than about one character in four counts for two does not fit. A code indented with tabs, or whose lines end with a carriage return and a line feed, holds more of these characters than one of the same length indented with spaces, whose lines end with a line feed. A network that holds value has no higher bounds than these. No vote changes a constant: read those of a network in its genesis, or ask a node of that network:

```bash
python -c "import json; print(json.load(open('my-genesis.json'))['state']['constants'])"
curl -s http://127.0.0.1:8732/chain/block/0 | jq .state.constants
```

## Example: Counter

```skald
contract Counter {
    storage {
        count: int,
        owner: address,
    }

    invariant nonneg {
        count >= 0
    }

    entry increment() {
        count = count + 1;
    }

    entry add(n: int) {
        require n > 0 with "delta must be positive";
        count = count + n;
    }

    entry reset() {
        require sender == owner with "only owner can reset";
        count = 0;
    }

    view current() -> int {
        count
    }
}
```

## Example: Vault

```skald
contract Vault {
    storage {
        owner: address,
        deposited: int,
        withdrawn: int,
    }

    invariant accounting {
        deposited >= withdrawn
    }

    entry deposit() {
        require amount > 0 with "must attach a positive amount";
        deposited = deposited + amount;
    }

    entry withdraw(n: int) {
        require sender == owner with "only owner can withdraw";
        require n > 0 with "amount must be positive";
        require deposited - withdrawn >= n with "insufficient escrow";
        withdrawn = withdrawn + n;
    }

    view available() -> int {
        deposited - withdrawn
    }
}
```

On a chain, the `amount` of a call to `deposit` goes to the address of the contract and stays there: `withdraw` counts, and no KRN leaves the contract. No transaction takes them out. Try this contract on a test network, or call with an `amount` of 0.

## What's not in v0.1

These features are deliberately left out of the reference implementation:

- **Compound types** — `map<K, V>`, `list<T>`, `option<T>`, `(a, b)` tuples. Currently storage fields must be primitive.
- **Cross-contract calls** — Skald can only mutate `self`'s storage in v0.1. A contract sends nothing either: an execution leaves a storage, and pays nobody.
- **Gas metering** — a transaction carries a `gas_limit`, and no rule reads it. A call pays the fee of its transaction, whatever it computes within the bounds above. The bounds limit what a call can ask of a node; they are not a price. Per-operation metering is not implemented.
- **Cryptographic primitives** — a contract has no hash function and verifies no signature.

## Implementation notes

The reference implementation in `kern/skald/__init__.py` is a tree-walking interpreter — written to be read, not for speed.

The interpreter exposes three entry points to the rest of the node:

```python
interpret_origination(code: str, initial_storage: dict, *, sender=None, self_addr=None, balance=0) -> dict
interpret_call(code, storage, entry, params, *, sender, amount, self_addr, balance=0) -> dict
interpret_view(code, storage, view, params, *, self_addr=..., balance=0) -> Any
```

The chain gives an origination its `sender`, the address of the contract and what that address holds, and gives a call what the contract holds. A caller outside a chain that leaves them out gets the zero address and a balance of 0. A view takes its `balance` from its caller in the same way.

What an execution is given is of its type: `sender` and `self_addr` are texts that start with `kn1`, which is what the type `address` asks of a value, and `amount` and `balance` are integers, which `true` and `false` are not. A caller that gives anything else is refused before the code is read, whether the code reads the value or not. The bounds are checked as before, where an expression reads the value.

`entry` and `view` name a function that the contract has, of that class, and `params` gives its parameters: a value for each one under its name, a list of the values, one value alone, or nothing. A name that the function does not declare is not read. A chain asks for more: the `params` of a `call` name every parameter of its entry and nothing else, or the call fails. A name that the contract does not have fails with `no such entry: 'name'` or `no such view: 'name'`, and a parameter that is not named with `add(by): parameter not given`, for the first that is missing. Both are errors of the language (`SkaldError`).

The state of the chain holds the source of a contract, and each call reads it again.
