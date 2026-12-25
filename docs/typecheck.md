# Skald Static Type Checking

This document describes the static type checker for Skald, implemented in [`kern/skald/typecheck.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/skald/typecheck.py) and wired into the origination pipeline.

The motivation: a contract that contains type errors must never be deployed. Catching errors at origination time — rather than at first call — turns silent runtime failures into loud, fixable deployment failures.

---

## What the checker enforces

| Rule | Example error |
|------|---------------|
| Storage fields have primitive, declared types | `unknown type 'mystery'` |
| No duplicate storage field names | `duplicate field 'count'` |
| Function parameter types are known primitives | `unknown parameter type 'foobar'` |
| Parameters do not shadow storage fields | `parameter 'count' shadows storage field` |
| Every variable reference resolves | `undefined identifier 'mystery'` |
| Arithmetic on compatible operand types | `+ not defined on (int, address)` |
| Comparisons between same-typed operands | `== not defined on (int, string)` |
| Boolean operators on bool operands | `&& not defined on (int, int)` |
| Assignments match the declared type | `cannot assign string to count of type int` |
| `let` binding initializers match the declared type | `let x: int initialized with string` |
| `require` conditions are bool | `require condition must be bool, got int` |
| `require` messages are string | `require message must be string, got int` |
| `if` conditions are bool | `if condition must be bool, got int` |
| Invariant bodies are bool | `invariant must be bool, got int` |
| Views declare a return type | `view function must declare a return type` |
| Every `return` matches the declared return type | `return string but function returns int` |
| The last expression of a view or of an internal function matches the declared return type | `return type bool but body yields int` |
| Views do not mutate storage | `view function cannot mutate storage field 'n'` |
| Views do not call a function that mutates storage, at any depth of calls | `view function cannot mutate storage field 'n' (assigned in 'bump', which it calls)` |
| Invariants do not call a function that mutates storage, at any depth of calls | `invariant cannot mutate storage field 'checks' (assigned in 'count', which it calls)` |
| Calls have the right arity | `add expects 2 args, got 1` |
| Call argument types match parameters | `add() arg 0 (n): expected int, got string` |
| Only `view` and `internal` functions can be called from expressions | `cannot call entry 'mutate' from expression` |
| The call of a function that declares no type stands where no value is expected | `call to 'log' has no value: the function declares no type` |
| No function calls itself, directly or through other functions | `recursion is not allowed in Skald (call cycle: a -> b -> a); rewrite without recursion so execution depth is statically bounded and deterministic across all nodes` |

An execution holds again, on the values, what the checker holds on the types for the operands of an operator, for a condition and for the message of a `require` ([`skald-language.md`](skald-language.md), "Operators" and "Conditions and messages"): a call runs a code whose types it does not check.

## What the checker reports

The checker reports its errors in the order it finds them: the storage, the invariants, each function in the order the code declares it, then the call cycles, then what the invariants and the views reach. The order is the same in every process.

Every rule reports in that one order, where its error stands in the code, whatever the other rules report of the contract. A call that has no value is reported like any other error of an expression: once, where it stands, and the rule that asked for its type adds nothing.

It reports 64 errors at most. When a contract has more, the check stops there, and one more entry says so: `[contract] too many errors: the checker reports the first 64 and stops`. A contract is refused for its first error: the errors that are not reported change nothing to that.

An error is short. A name is 64 characters at most ([`skald-language.md`](skald-language.md), "Bounds"), and an error names five names of the code at most, or the functions of one call cycle. A call cycle of eight functions at most is written whole, in the order of the calls; a longer one is written with its first seven functions, its last one and how many functions it has: `call cycle: a -> b -> c -> d -> e -> f -> g -> ... -> z -> a, 26 functions`.

## Type rules

### Primitive types

Skald has exactly four primitive types in v0.2:

```
int      — signed integer of 64 bits, from -2^63 to 2^63 - 1
bool     — true | false
string   — UTF-8 byte sequence, of 4,096 bytes at most
address  — kn1... account identifier
```

A separate `unit` type exists internally for statements that have no value (assignments, requires, etc.), but it is not user-visible.

### Operator typing

| Operator | Argument types          | Result type |
|----------|-------------------------|-------------|
| `+`      | `(int, int)`            | `int`       |
| `+`      | `(string, string)`      | `string`    |
| `-`, `*`, `/`, `%` | `(int, int)`  | `int`       |
| `<`, `>`, `<=`, `>=` | `(int, int)` | `bool`     |
| `==`, `!=` | `(T, T)` for primitive T | `bool`    |
| `&&`, `\|\|` | `(bool, bool)`       | `bool`      |
| unary `-` | `int`                  | `int`       |
| unary `!` | `bool`                 | `bool`      |

Notably absent: implicit type coercions. `1 + "x"` is a type error, not an attempt to convert.

An execution holds the same table on the values, before it computes ([`skald-language.md`](skald-language.md), "Operators"). The interpreter does not lean on this check: a call runs a code whose types it does not check.

### Function call typing

For a function `f(p_1: T_1, ..., p_n: T_n) -> R`:

- Call `f(a_1, ..., a_n)` requires exactly `n` arguments.
- Argument `a_i` must have type `T_i`.
- The call's result type is `R` (or `unit` if `R` is absent).

A call of type `unit` has no value. It stands as a statement of its own, or as what another function that declares no type returns. Wherever a code expects a value, the checker refuses it: as an operand, as an argument, in an assignment, in a `let`, in a condition, in the message of a `require`, in an invariant, or as what a function that declares a type returns: the expression of a `return`, or the last expression of a view or of an internal function. No code names the type `unit`: a type that a code calls `unit` is a type that does not exist.

Only `view` and `internal` functions can be invoked from inside an expression context. `entry` functions are entry points for external transactions; they are not internally callable as values.

### View and entry distinction

The checker enforces that:

- An `entry` function may mutate storage but cannot be called from inside an expression.
- A `view` function must declare a return type, must not mutate storage, and its body's last expression must match the return type.
- An `internal` function may or may not mutate storage. One that does not can be called from any context within the same contract; one that does cannot be called from a `view` or from an invariant. When it declares a return type and its body ends with an expression, that expression must match the type.

A function mutates storage when one of its statements assigns a storage field, or when it calls a function that does. The checker follows the calls of each `view`, at any depth, and refuses every call of a view to such a function: the error names the field, the function that assigns it, and the function the view calls when it is another one. Assigning a parameter or a local is not mutating storage: a view does it, and so do the functions it calls.

The check reads the code, not an execution: a view is refused even when the assignment it reaches stands in a branch that no call would take. The interpreter holds the same rule on what an execution reaches: while a view runs, an assignment to a storage field fails ([`skald-language.md`](skald-language.md), "Function classes").

An invariant is held to the same rule. The checker refuses every call of an invariant to a function that mutates storage, with the same search and an error of the same form, and the interpreter refuses an assignment to a storage field while an invariant is checked ([`skald-language.md`](skald-language.md), "Invariants").

## Integration with origination

The function `interpret_origination` in [`kern/skald/__init__.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/skald/__init__.py) calls the type-checker before it does anything with the code:

```python
def interpret_origination(code, initial_storage):
    errors = type_check(code)
    if errors:
        raise SkaldError("type errors in contract:\n" + "\n".join(f"  - {e}" for e in errors))
    # ... proceed with origination
```

Concretely: an `originate` transaction carrying source code that fails to type-check will have its origination rejected at the protocol level, and the fee is charged (per the standard failure semantics — see [`tokenomics.md`](tokenomics.md)). The bad contract is not deployed.

The text of that error holds the errors the checker reports, one on each line. The result of the transaction keeps the first 1,024 characters of the text of an error at most, and says so when the text was longer (`MAX_ERROR_CHARS` in [`kern/chain.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/chain.py)). A result is not part of the state: a tool that wants every error the checker reports asks the checker, as below.

## Using the checker independently

The checker is also a library function. Tools that want to validate Skald source before submitting a transaction can import it:

```python
from kern.skald.typecheck import type_check, assert_type_correct

# Return a list of errors (empty = ok)
errors = type_check(my_source)
for e in errors:
    print(e)

# Or raise on any error:
assert_type_correct(my_source)
```

Tooling that wraps this — IDE integrations, linters, deployment CLIs — gets the same guarantees the chain itself enforces.

## What's not in v0.2

The type system is intentionally minimal. The following features are planned for a future Skald version:

- **Compound types** — `map<K, V>`, `list<T>`, `option<T>`, `(a, b)` tuples. Currently storage and parameters must be primitive.
- **Generic functions** — `internal fn first<T>(xs: list<T>) -> option<T>`. Requires compound types first.
- **Refinement types** — `int where x > 0`, allowing the type system to encode some of what currently lives in invariants and requires.
- **Effect tracking** — distinguishing pure expressions from those that read storage from those that mutate storage, enabling more aggressive parallelization in the future KVM. The checker follows one effect today, for one rule: which functions mutate storage, so that no view and no invariant calls one.
- **Custom error types** — instead of `with "..."`, declared error variants that can be pattern-matched off-chain.

These are listed in roughly priority order. The first two (compound types + generics) unlock most real-world contracts; the latter three are research-grade improvements with smaller immediate impact.

## Reference

The implementation is one module of Python. It walks the tree of the contract, collecting type errors as it goes, then searches the graph of the calls, for the call cycles and for what the views and the invariants reach. There is no formal type inference: types are explicitly declared on storage, parameters, locals, and view returns. This keeps the checker simple, predictable, and easy for developers to reason about (and easy for IDEs to extend).
