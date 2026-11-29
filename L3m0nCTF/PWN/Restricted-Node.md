# Restricted Node

**L3m0nCTF 2026**

**Category:** Pwn  
**Challenge:** Restricted Node // 01

### Overview

Restricted Node exposed a raw TCP service running a custom stack-based virtual machine. I had no source code or handout to inspect, so I reconstructed its grammar and instruction semantics through the service responses. Programs could be submitted one fragment per line, with a line containing only `.` triggering execution.

```text
=================================
        restricted node // 01
=================================
Send your program, one instruction fragment per line if you like.
A line containing only '.' ends your submission and runs it once.
Type 'quit' to disconnect.
input>
```

Each execution produced one of several responses: `[not accepted]` with an `[expected: N]` value, `[halted: ...]`, `[syntax error: ...]`, or `[accepted]` and the flag when the output matched the judge's target. The problem was therefore to understand the VM well enough to compute the required output from its hidden input.

The first obstacle was that `[expected: N]` changed between submissions (approximately ~94,000 to 98,600), even when I submitted the same program. This ruled out hardcoding a target. The judge instead derived a per-round score from randomized values placed on an input stack. A successful program had to read those values and calculate the score itself.

```text
Black-box service, no source
    → reverse the grammar from the error oracle
    → reverse the instruction semantics with known values
    → find the restricted stack 'i' and its filter bypass
    → recover the scoring formula by linear regression over sampled runs
    → write a VM program that computes the weighted sum and prints it in decimal
    → fit it inside the instruction/line budgets
    → submit and recover the flag
```

### Probing the grammar with the error oracle

I began with single-character probes and used the parser's errors as an oracle for the accepted token set:

```text
+ -        → operator, "with no preceding operand"   (valid, infix)
< >        → operator, "with no preceding operand"   (valid, infix)
?          → "requires a stack identifier operand"    (valid, postfix on a stack)
( )        → "loop control structure must start with a stack identifier, e.g. '(x ...)'"
letters    → stack identifiers
digits     → numbers
. _ [ ] ' " = : ; / * % & | ^ ~ , @ # $  → "unrecognized character"
```

These probes indicated a language built from named stacks, integer literals, a loop form `( x body )`, binary operators `+ - < >`, and a postfix `?`. Characters commonly associated with object access or string construction were rejected by the lexer. Rather than assuming ordinary JavaScript behavior from the word *Node*, I treated the service as its own interpreter.

I then tested operand placement. A number on the left of an operator halted the VM, while a stack identifier on the left was accepted:

```text
1+2    → [halted: internal error]
1<2    → [halted: internal error]
x<y    → [not accepted]     (runs)
x<1    → [not accepted]     (runs)
```

The operators act on stacks; a bare number as the left operand is a type error.

### The restricted stack `i` and the filter bypass

Testing the single-letter stack identifiers revealed one restricted register:

```text
a..h, j..z   → [not accepted]
i            → [rejected: restricted pattern detected]
```

Further probes identified `i` as the input stack. The observed restriction rejected uses of `i` **immediately adjacent** to an operator or parenthesis, but accepted whitespace between the tokens:

```text
i>q    → [rejected: restricted pattern detected]
(i ...)→ [rejected: restricted pattern detected]
i >q   → [not accepted]     (bypass: space between i and the operator)
```

This provided the filter bypass: preserve the VM's intended syntax while separating `i` from neighboring tokens (`i >h`, `i i >h`, `( i ... )`). The behavior was consistent with a token-pattern check that did not account for permitted whitespace.

### Instruction semantics

I used known literals to isolate the effect of each instruction. Output from stack `o` was printed top-to-bottom as bytes modulo 256:

```text
x+N        push top(x) + N   onto x     (empty stack reads as 0)
x-N        push top(x) - N   onto x
x+ y       push top(x)+top(y) onto x, consuming one element of y
x- y       push top(x)-top(y) onto x, consuming one element of y
x< y       push top(y) onto x           (copy)
x >y       move top(x) onto y
( x body ) loop while stack x is non-empty
x?         pop ALL zeros from the top of x   (not just one!)
o          output stack
```

Two VM limits mattered later:

- An **instruction budget** of roughly 20k operations (`[halted: instruction budget exceeded]`).
- A **line-length limit** (`[line too long, closing]`), and crucially, **lines are concatenated without any separator** before execution. A split in the middle of a token (`m+ k` / `m >k` becoming `m+ km >k`) silently creates a new stack `km` and corrupts the program. Splits must land only after `?`/`)` or before `(`/`)`.

### Recovering the scoring formula

Once I could reach `i`, I used a short program to inspect its 16 values, each in the range 0 to 255:

```text
( i i >o )
```

I collected 60 samples pairing the 16 input values with their corresponding `expected` scores. A least-squares fit recovered coefficients that rounded cleanly to integers, with no residual at the precision reported in my analysis:

```python
import numpy as np
A = np.loadtxt('dumps.txt'); E = A[:,0]; X = A[:,1:]
M = np.c_[X, np.ones(len(E))]
c, *_ = np.linalg.lstsq(M, E, rcond=None)
# weights = [3,2,1,4,3,2,4,1,2,3,1,4,2,4,1,3], intercept = 91537, max residual = 0.0
```

```text
expected = 91537 + Σ weight_k · value_k
weights (in dump order) = [3, 2, 1, 4, 3, 2, 4, 1, 2, 3, 1, 4, 2, 4, 1, 3]
```

The target was not a plain sum. It combined a fixed offset with a weighted sum of the input bytes. Because the VM consumes stack elements in reverse order, the program applies the weights in the reverse of the dump order.

### Building the program

The judge compared **decimal text**, not a raw integer on a stack. I therefore constructed a program that computed the weighted sum and emitted the corresponding ASCII digits. Its main components were:

- **Weighted sum.** For each input value, copy it `weight-1` times (`x +0` pushes a duplicate of the top) and fold `weight` copies into an accumulator with `acc+ x`. A tiny Minsky-style loop over a counter stack applies the per-position weight.
- **Decimal conversion.** Repeatedly divmod by 10: subtract 10 in a loop counting quotient digits, using the zero-test to stop. Add 48 to each remainder to get an ASCII digit and push it to `o`, most-significant digit last so the printed order is correct.
- **Offset.** The constant `91537` is folded in as per-digit contributions and normalized with carries.

I checked the resulting logic against a local Python model of the recovered VM semantics using 2,500 random inputs. In those tests, the program matched `str(expected)` before I returned to the service.

### The `?` pitfall

My first plausible build repeatedly exhausted the instruction budget. The problem was `?`: it removes **all** zeros at the top of a stack, not just one. I had used `z?` as an iteration guard in the division-by-ten routine, which cleared more state than intended. That corrupted the digit calculation and sent the normalization logic into excessive work.

I fixed the loop by moving elements individually with `z>j` (a no-op on an empty stack) and then clearing the scratch stack with `j?`. The same pop-all-zeros behavior became useful when applied in the correct place:

```text
...  ) ( z z>j z>j z>j z>j z>j z>j z>j z>j z>j z>j  c+ r  c >r  d+ q  d >q ) j?  ...
```

In a standalone division test, input `47` produced the two digits `4` and `7`. The simulated average cost then fell to approximately 19,000 instructions.

### Fitting the budget

The average simulated cost was close to the service's approximately 20,000-instruction limit. About half of the randomized cases in my testing fit within that budget. Since a new round supplied fresh input, I could submit the same program again until a round completed within the limit. The accepting execution returned the flag.

### Exploit flow

1. Reverse the token set from the lexer/parser error oracle.
2. Reverse each instruction's semantics with known literals and the visible `o` stack.
3. Identify `i` as the filtered input stack and bypass the pattern filter with whitespace padding.
4. Dump `i`, sample 60 `(input, expected)` pairs, and recover `expected = 91537 + Σ weight·value` by exact regression.
5. Write a VM program computing the weighted sum and emitting it as decimal ASCII; validate on a local simulator.
6. Fix the `?` pop-all-zeros pitfall and keep line splits on safe token boundaries.
7. Resubmit until a low-sum round fits the instruction budget; receive `[accepted]` and the flag.

### Complete exploit

The final submission used a Python socket wrapper around the VM program. The wrapper connects to the challenge instance, performs a standalone `47` decimal-conversion test, then submits the full program up to ten times on the same connection. Each submission ends with a line containing only `.`. This matters because the judge randomizes the input on each run and a valid program can still exceed the instruction budget on an unfavorable round.

The following is the **actual final command**, including the original test, submission loop, response handling, and VM program. Run it in a shell with Python 3. The instance hostname and port reflect the competition environment and may no longer be available. Preserve the VM program's line breaks: the service concatenates submitted lines without adding separators, so changing split points can change the parsed instructions.

```bash
P=30000 python3 -c '
import socket,time,os
H="h1.inst.l3m0nctf.xyz";PORT=int(os.environ["P"])
PROG="""m-1 c-10 d+1 w+3 w-1 w-1 w+3 w-1 w-1 w+2 w-3 w+1 w+1 w-2 w+3 w-2 w+2 w-3 w+2
( i i >h w >k h+10 h >r q-1 z+0 h?
( h m+ h m >h z+0 h?
) ( z z>j z>j z>j z>j z>j z>j z>j z>j z>j z>j c+ r c >r d+ q d >q
) j? ( k r+0 a+ r q+0 b+ q m+ k m >k k?
) r >y q >y ) a+7 a >h h+10 h >r q-1 z+0 h?
( h m+ h m >h z+0 h?
) ( z z>j z>j z>j z>j z>j z>j z>j z>j z>j z>j c+ r c >r d+ q d >q
) j? r+48 r >o r >y b+ q b+3 b >h h+10 h >r q-1 z+0 h?
( h m+ h m >h z+0 h?
) ( z z>j z>j z>j z>j z>j z>j z>j z>j z>j z>j c+ r c >r d+ q d >q
) j? r+48 r >o r >y q+5 q >h q >y h+10 h >r q-1 z+0 h?
( h m+ h m >h z+0 h?
) ( z z>j z>j z>j z>j z>j z>j z>j z>j z>j z>j c+ r c >r d+ q d >q
) j? r+48 r >o r >y q+1 q >h q >y h+10 h >r q-1 z+0 h?
( h m+ h m >h z+0 h?
) ( z z>j z>j z>j z>j z>j z>j z>j z>j z>j z>j c+ r c >r d+ q d >q
) j? r+48 r >o r >y q+9 q >h q >y h+10 h >r q-1 z+0 h?
( h m+ h m >h z+0 h?
) ( z z>j z>j z>j z>j z>j z>j z>j z>j z>j z>j c+ r c >r d+ q d >q
) j? r+48 r >o r >y q?
( q q+48 q >o q >y )"""
TEST="m-1 c-10 d+1 h+47 h+10 h >r q-1 z+0 h? ( h m+ h m >h z+0 h? ) ( z z>j z>j z>j z>j z>j z>j z>j z>j z>j z>j c+ r c >r d+ q d >q ) j? r+48 r >o q+48 q >o"
s=socket.socket();s.settimeout(8);s.connect((H,PORT));time.sleep(0.3)
try:s.recv(65535)
except:pass
def run(p):
    s.sendall((p+"\n.\n").encode());b=b"";t=time.time()
    while time.time()-t<8:
        try:d=s.recv(65535)
        except socket.timeout:break
        if not d:break
        b+=d
        if b"input>" in b:break
    return b.decode(errors="replace").replace("input>","").strip()
print("TESTE divmod47 (esperado 47):",run(TEST).replace("\n"," | "))
for k in range(10):
    r=run(PROG);print(k,r.replace("\n"," | "))
    if not r or "closing" in r:break
    if "L3m0n{" in r or ("accepted" in r and "not accepted" not in r):print("##### FLAG ACIMA");break
s.sendall(b"quit\n")
'
```

The `TEST` submission checks that the decimal conversion prints `47` before the full program is submitted. The response loop stops when it sees the flag or an acceptance response; otherwise it retries for up to ten runs unless the connection closes. This is the recorded execution wrapper, not a reconstructed alternative solver.

Accepted output from the recorded run:

```text
96586 | [accepted] | flag: L3m0n{71e3800a9c45d56e70bc811b4a6776be}
```

### Flag

```text
L3m0n{71e3800a9c45d56e70bc811b4a6776be}
```

### Takeaway

Restricted Node showed how much of an undocumented interpreter can be reconstructed from its error responses. Whitespace was sufficient to bypass the input-stack filter, while samples from that stack revealed a weighted scoring rule. Neither discovery alone was enough: the final program also had to produce decimal ASCII output and stay within a tight instruction budget.

The non-obvious behavior of `?`, which removes every trailing zero, was the critical implementation detail. Modeling the VM locally made that behavior testable and helped turn a failing decimal-conversion routine into a program that reached the accepting condition.
