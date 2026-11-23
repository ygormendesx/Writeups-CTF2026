# El Clásico

**GlacierCTF 2026**

**Category:** Crypto  
**Challenge:** El Clásico

### Overview

The challenge provides a Groth16 proving key and verifying key for a gnark circuit over BN254. Its public inputs are a nonzero BLS12-381 scalar `S`, a BLS12-381 G1 point `P`, and a server-generated target point `A`. My goal was to submit `S`, `P`, and a Groth16 proof accepted for the server's fixed `A`.

The circuit computes `Q = [S]P` and requires

```text
(Q.x - A.x)^3 = (Q.y + A.y)^2  (mod p)
Q.x != A.x
```

The intended scalar multiplication is constrained using gnark's emulated BLS12-381 curve arithmetic. The attack exploits a non-unique hint computation during that arithmetic: an internal ratio has numerator and denominator both zero, leaving its output unconstrained by the corresponding cross-multiplication relation. I used that freedom to steer the circuit's computed `Q` onto the target cubic relation and generate a Groth16 proof with the distributed proving key.

```text
Original circuit and proving key
    → locate the GLV decomposition and 0/0 ratio hint
    → express the resulting point Q as a function of λ
    → solve a degree-12 polynomial over BLS12-381 Fp
    → override gnark hints during witness solving
    → produce and verify a Groth16 proof
    → submit the exact public point used in the proof
```

### Circuit and verification

The important portion of `ChallengeCircuit.Define` is:

```go
fr.AssertIsInRange(&c.S)
api.AssertIsEqual(fr.IsZero(&c.S), 0)

curve.AssertIsOnCurve(&c.P)
curve.AssertIsInSubgroup(&c.P)

q := curve.ScalarMul(&c.P, &c.S)
dx := fp.Sub(&q.X, &c.A.X)
dy := fp.Add(&q.Y, &c.A.Y)

fp.AssertIsDifferent(&q.X, &c.A.X)
fp.AssertIsEqual(fp.Mul(fp.Mul(dx, dx), dx), fp.Mul(dy, dy))
```

The server accepts JSON with four fields:

```json
{"s":"<decimal>","p_x":"<decimal>","p_y":"<decimal>","proof_hex":"<hex>"}
```

It reconstructs the public witness using the submitted scalar and point together with its own target `A`, then calls `groth16.Verify`. It also rejects `S` divisible by 9. The distributed `pk.hex` and `vk.hex` are the keys used for local proof generation and verification.

### Exploiting the scalar-multiplication hints

The gnark v0.16.4 BLS12-381 emulation uses GLV scalar decomposition and a ratio hint in its point arithmetic. The witness solver accepts explicit hint overrides through `backend.WithSolverOptions` and `solver.OverrideHint`.

For the successful local proof, the overridden GLV hint supplied:

```text
s1 = 457977620305299156129707153920788267015
s2 = 5
neg1 = 0
neg2 = 1
```

The critical event occurred at ratio-hint call **146 of 147**, where both numerator and denominator were zero:

```text
numerator   = 0
denominator = 0
```

A normal division hint cannot uniquely define `0/0`. In this exceptional case, a cross-multiplication constraint of the form `denominator * ratio = numerator` becomes `0 = 0`. The chosen ratio, denoted `λ`, can therefore affect subsequent point-arithmetic calculations without being fixed by that relation.

The remaining nonexceptional ratio hints were computed as ordinary modular divisions. The attack did not modify the proving key or verifying key; it supplied witness values that satisfy the circuit's actual constraints.

### Reconstructing the point as a polynomial

At the exceptional operation, the relevant intermediate point `R` had coordinates:

```text
R.x = 1783479320842584670656993002906267049230674560570401611254604689444500730487485937035477263789208420155349895376680
R.y = 1241179873627979677707502286221496796494217261923085686773517105254739475192132338794589771769994433651997703430718
```

All following calculations take place modulo the BLS12-381 base-field prime:

```text
p = 4002409555221667393417789825735904156556882819939007885332058136124031650490837864442687629129015664037894272559787
```

I reconstructed the resulting coordinates of `Q` in terms of the free ratio `λ`:
```text
D  = λ² - 3*R.x
M  = λ*D + 2*R.y
NX = M² + (R.x - λ²)*D²
NY = M*(NX - R.x*D²) - R.y*D³

Q.x = NX / D²
Q.y = NY / D³
```

For `D != 0`, substitution into the challenge condition gives a polynomial equation:

```text
F(λ) = (NX - A.x*D²)^3 - (NY + A.y*D³)^2 = 0  (mod p)
```

This is a **degree-12 polynomial**. I constructed it with polynomial arithmetic modulo `p`, extracted its linear factors using SymPy over `GF(p)`, and checked candidate roots against the original rational equation. That final validation matters: a polynomial root alone is not sufficient if a denominator vanishes or the circuit's explicit `Q.x != A.x` check fails.

For the target used by the remote service:

```text
A.x = 3859827992693971436689685827005211754276481880816562847490303616321221349134106039597233557278825932218968372827554
A.y = 370601891209717769651537860104905451759518638243331195825859715829118167265533205768136178822114374101079811340242
```

Two roots passed the full algebraic validation:

```text
λ1 = 1346653722162031751444255475477685134677946506120520873497989940964989564072958520595287388402695836746199245931218
λ2 = 295256300539475869487304776175165874173935612859407008989357937670787085184492663955616490377071941244671188051157
```

I used `λ1` to generate the successful proof.

### Generating the Groth16 proof

I compiled the equivalent circuit with gnark v0.16.4, loaded the distributed BN254 Groth16 keys, and built an assignment with the selected nonzero scalar, the BLS12-381 G1 generator, and the target point.

The chosen scalar was:

```text
S = 52435875175126190479447740508185965837003586070069689088409097969057398784013
```

It satisfies the server's `S % 9 != 0` restriction. The proof-generation call used the override mechanism in the solver:

```go
proof, err := groth16.Prove(
    ccs,
    pk,
    witness,
    backend.WithSolverOptions(
        solver.OverrideHint(solver.GetHintID(decomposeScalarG1), glvHint),
        solver.OverrideHint(solver.GetHintID(ratioHint), ratioHintOverride),
    ),
)
```

The custom ratio hint returned `λ1` at the exceptional `0/0` call and normal modular quotients elsewhere. I checked the resulting proof against the distributed verifying key:

```text
[CONSTRAINTS] 192987
[PROOF BYTES] 196
[PROOF VERIFIED] YES
[STATUS] GO — REAL GROTH16 PROOF VERIFIED
```

The serialized proof was saved as `el_clasico_proof.hex` (392 hexadecimal characters).

### Fixing the remote submission

My first submission to the remote service returned:

```text
HTTP 400
invalid proof
```

The server's target matched the local target exactly. I reproduced the failure locally by verifying against the exact public inputs I had submitted:

```text
[SERVER-STYLE VERIFY] FAIL
[VERIFY ERROR] pairing doesn't match
```

The issue was not the polynomial root, the target, or the Groth16 serialization. I had submitted **incorrect hard-coded coordinates for `P`**. My proving code used the actual generator returned by `bls.Generators()`, so the public inputs in my JSON request did not match those used to create the proof.

I compared the public-witness layouts and found that the serialization matched, but both submitted generator coordinates were wrong:

```text
[PUBLIC WITNESS MATCH] true
[GENERATOR X MATCH] false
[GENERATOR Y MATCH] false
```

The correct BLS12-381 G1 generator coordinates were:

```text
P.x = 3685416753713387016781088315183077757961620795782546409894578378688607592378376318836054947676345821548104185464507
P.y = 1339506544944476473020471379941921221584933875938349620426543736416511423956333506472724655353366534992391756441569
```

I submitted the **same proof** again, correcting only `p_x` and `p_y`. The service accepted the proof and returned the flag. I did not need to generate a new proof.

### Exploit flow

1. I inspected the gnark circuit and the distributed Groth16 keys.
2. I identified the GLV decomposition hint and the exceptional `ratioHint` call with a `0/0` input.
3. I reconstructed the emulated point `Q` as a rational function of the free ratio `λ`.
4. I substituted `Q` into the cubic condition and solved the degree-12 polynomial over BLS12-381 `Fp`.
5. I checked the roots against the original equation, denominator restrictions, and `Q.x != A.x`.
6. I overrode the GLV and ratio hints, generated a Groth16 proof using the distributed proving key, and verified it locally.
7. After an initial `invalid proof` response, I found that the submitted `P` coordinates differed from those in the public witness.
8. I corrected `p_x` and `p_y`, resubmitted the same proof to `/submit`, and recovered the flag.

### Complete exploit

The following exploit implements the attack against the **captured target**. It uses the original `pk.hex` and `vk.hex`, compiles the same gnark circuit, overrides the two internal hints, checks the proof locally against the exact public inputs, and submits it to the challenge endpoint. It intentionally refuses to reuse the precomputed `λ` if the server has generated a different target. In that case, the degree-12 polynomial must be solved again for the new `A`. The root-finding step used SymPy during the investigation; the integrated script starts from the recovered `λ` for this target.

**Requirements:** Docker, Python 3, the distributed `pk.hex` and `vk.hex`, and access to the gnark v0.16.4 dependency sources. Save the script below as `exploit.py` next to `pk.hex` and `vk.hex`. The Docker build uses `golang:1.26.8` and gnark `v0.16.4` (the challenge's versions). The first run may need to download dependencies.

```python
#!/usr/bin/env python3
import json
import subprocess
import tempfile
import urllib.error
import urllib.request
from pathlib import Path

BASE = "https://el-clasico.web.glacierctf.com"
KEYS = Path(__file__).resolve().parent

S = 52435875175126190479447740508185965837003586070069689088409097969057398784013
AX = 3859827992693971436689685827005211754276481880816562847490303616321221349134106039597233557278825932218968372827554
AY = 370601891209717769651537860104905451759518638243331195825859715829118167265533205768136178822114374101079811340242
LAMBDA = 1346653722162031751444255475477685134677946506120520873497989940964989564072958520595287388402695836746199245931218

GO_TEST = r'''
package sw_emulated

import (
    "bytes"
    "encoding/hex"
    "fmt"
    "math/big"
    "os"
    "strings"
    "testing"

    "github.com/consensys/gnark-crypto/ecc"
    bls "github.com/consensys/gnark-crypto/ecc/bls12-381"
    "github.com/consensys/gnark/backend"
    "github.com/consensys/gnark/backend/groth16"
    "github.com/consensys/gnark/constraint/solver"
    "github.com/consensys/gnark/frontend"
    "github.com/consensys/gnark/frontend/cs/r1cs"
    "github.com/consensys/gnark/std/math/emulated"
)

type exploitCircuit struct {
    S emulated.Element[emulated.BLS12381Fr] `gnark:",public"`
    P AffinePoint[emulated.BLS12381Fp] `gnark:",public"`
    A AffinePoint[emulated.BLS12381Fp] `gnark:",public"`
}

func (c *exploitCircuit) Define(api frontend.API) error {
    curve, err := New[emulated.BLS12381Fp, emulated.BLS12381Fr](api, GetBLS12381Params())
    if err != nil { return err }
    fp, err := emulated.NewField[emulated.BLS12381Fp](api)
    if err != nil { return err }
    fr, err := emulated.NewField[emulated.BLS12381Fr](api)
    if err != nil { return err }
    fr.AssertIsInRange(&c.S)
    api.AssertIsEqual(fr.IsZero(&c.S), 0)
    curve.AssertIsOnCurve(&c.P)
    curve.AssertIsInSubgroup(&c.P)
    q := curve.ScalarMul(&c.P, &c.S)
    dx := fp.Sub(&q.X, &c.A.X)
    dy := fp.Add(&q.Y, &c.A.Y)
    fp.AssertIsDifferent(&q.X, &c.A.X)
    fp.AssertIsEqual(fp.Mul(fp.Mul(dx, dx), dx), fp.Mul(dy, dy))
    return nil
}

func integer(s string) *big.Int {
    n, ok := new(big.Int).SetString(s, 10)
    if !ok { panic("invalid decimal integer: " + s) }
    return n
}

func glvOverride(mod *big.Int, inputs, outputs []*big.Int) error {
    return emulated.UnwrapHintContext(mod, inputs, outputs, func(hc emulated.HintContext) error {
        moduli := hc.EmulatedModuli()
        _, native := hc.NativeInputsOutputs()
        _, emu := hc.InputsOutputs(moduli[0])
        emu[0].Set(integer("457977620305299156129707153920788267015"))
        emu[1].SetUint64(5)
        native[0].SetUint64(0)
        native[1].SetUint64(1)
        return nil
    })
}

func ratioOverride(mod *big.Int, inputs, outputs []*big.Int) error {
    return emulated.UnwrapHint(inputs, outputs, func(p *big.Int, in, out []*big.Int) error {
        numerator := new(big.Int).Mod(in[0], p)
        denominator := new(big.Int).Mod(in[1], p)
        if denominator.Sign() == 0 {
            if numerator.Sign() != 0 { return fmt.Errorf("nonzero divided by zero") }
            out[0].Set(integer(os.Getenv("EL_LAMBDA")))
            return nil
        }
        inv := new(big.Int).ModInverse(denominator, p)
        if inv == nil { return fmt.Errorf("denominator not invertible") }
        out[0].Mul(numerator, inv).Mod(out[0], p)
        return nil
    })
}

func readKey(name string, key interface{ ReadFrom(*bytes.Reader) (int64, error) }) error {
    data, err := os.ReadFile("/keys/" + name)
    if err != nil { return err }
    raw, err := hex.DecodeString(strings.TrimSpace(string(data)))
    if err != nil { return err }
    reader := bytes.NewReader(raw)
    if _, err = key.ReadFrom(reader); err != nil { return err }
    if reader.Len() != 0 { return fmt.Errorf("trailing bytes in %s", name) }
    return nil
}

func TestExploit(t *testing.T) {
    ccs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &exploitCircuit{})
    if err != nil { t.Fatal(err) }
    fmt.Println("[CONSTRAINTS]", ccs.GetNbConstraints())

    pk := groth16.NewProvingKey(ecc.BN254)
    vk := groth16.NewVerifyingKey(ecc.BN254)
    if err := readKey("pk.hex", pk); err != nil { t.Fatal(err) }
    if err := readKey("vk.hex", vk); err != nil { t.Fatal(err) }

    _, _, generator, _ := bls.Generators()
    assignment := &exploitCircuit{
        S: emulated.ValueOf[emulated.BLS12381Fr](integer(os.Getenv("EL_S"))),
        P: AffinePoint[emulated.BLS12381Fp]{
            X: emulated.ValueOf[emulated.BLS12381Fp](generator.X),
            Y: emulated.ValueOf[emulated.BLS12381Fp](generator.Y),
        },
        A: AffinePoint[emulated.BLS12381Fp]{
            X: emulated.ValueOf[emulated.BLS12381Fp](integer(os.Getenv("EL_AX"))),
            Y: emulated.ValueOf[emulated.BLS12381Fp](integer(os.Getenv("EL_AY"))),
        },
    }
    witness, err := frontend.NewWitness(assignment, ecc.BN254.ScalarField())
    if err != nil { t.Fatal(err) }
    proof, err := groth16.Prove(ccs, pk, witness,
        backend.WithSolverOptions(
            solver.OverrideHint(solver.GetHintID(decomposeScalarG1), glvOverride),
            solver.OverrideHint(solver.GetHintID(ratioHint), ratioOverride),
        ),
    )
    if err != nil { t.Fatal(err) }
    publicWitness, err := witness.Public()
    if err != nil { t.Fatal(err) }
    if err := groth16.Verify(proof, vk, publicWitness); err != nil { t.Fatal(err) }
    fmt.Println("[LOCAL PROOF VERIFIED] YES")

    var buffer bytes.Buffer
    if _, err := proof.WriteTo(&buffer); err != nil { t.Fatal(err) }
    if err := os.WriteFile("/output/proof.hex", []byte(hex.EncodeToString(buffer.Bytes())), 0600); err != nil { t.Fatal(err) }
    if err := os.WriteFile("/output/point.json", []byte(fmt.Sprintf(
        `{"p_x":"%s","p_y":"%s"}`,
        generator.X.BigInt(new(big.Int)).String(),
        generator.Y.BigInt(new(big.Int)).String(),
    )), 0600); err != nil { t.Fatal(err) }
    fmt.Println("[PROOF BYTES]", buffer.Len())
}
'''

SHELL = r'''
set -eu
MOD=/go/pkg/mod/github.com/consensys/gnark@v0.16.4
WORK=$(mktemp -d /tmp/el-clasico-XXXXXX)
trap 'rm -rf "$WORK"' EXIT
cp -a "$MOD/." "$WORK/"
chmod -R u+w "$WORK"
cp /phase/exploit_test.go "$WORK/std/algebra/emulated/sw_emulated/exploit_test.go"
cd "$WORK"
GOMAXPROCS=2 go test -mod=mod -run '^TestExploit$' -count=1 -v -timeout=12m ./std/algebra/emulated/sw_emulated
'''

def get_target():
    with urllib.request.urlopen(BASE + "/challenge", timeout=30) as response:
        data = json.load(response)
    return int(data["a"]), int(data["b"])

def main():
    if not (KEYS / "pk.hex").is_file() or not (KEYS / "vk.hex").is_file():
        raise SystemExit("Place pk.hex and vk.hex next to exploit.py")
    target = get_target()
    print("[REMOTE TARGET]", target, flush=True)
    if target != (AX, AY):
        raise SystemExit("[HOLD] Target changed; recompute lambda for the new A")

    with tempfile.TemporaryDirectory(prefix="el_clasico_") as tmp:
        work = Path(tmp)
        (work / "exploit_test.go").write_text(GO_TEST)
        command = [
            "docker", "run", "--rm", "--memory=8g", "--cpus=2",
            "-v", f"{KEYS}:/keys:ro", "-v", f"{work}:/phase:ro",
            "-v", f"{work}:/output",
            "-v", "f0rk3_go_cache:/go/pkg/mod",
            "-v", "f0rk3_go_build:/root/.cache/go-build",
            "-e", "GOMAXPROCS=2", "-e", f"EL_S={S}",
            "-e", f"EL_AX={AX}", "-e", f"EL_AY={AY}",
            "-e", f"EL_LAMBDA={LAMBDA}",
            "--entrypoint", "/bin/sh", "golang:1.26.8", "-c", SHELL,
        ]
        subprocess.run(command, check=True)
        proof_hex = (work / "proof.hex").read_text().strip()
        point = json.loads((work / "point.json").read_text())
        if len(proof_hex) != 392:
            raise RuntimeError("Unexpected serialized proof size")
        if get_target() != target:
            raise SystemExit("[HOLD] Target changed before submission")
        payload = {"s": str(S), **point, "proof_hex": proof_hex}
        request = urllib.request.Request(
            BASE + "/submit", data=json.dumps(payload).encode(),
            headers={"Content-Type": "application/json"}, method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=60) as response:
                print(response.read().decode().strip())
        except urllib.error.HTTPError as error:
            print("[HTTP ERROR]", error.code, error.read().decode())
            raise

if __name__ == "__main__":
    main()
```

My local proof generation produced:

```text
[CONSTRAINTS] 192987
[LOCAL PROOF VERIFIED] YES
[PROOF BYTES] 196
```

After correcting the public point coordinates, the remote request returned:

```text
Flag is: gctf{cl4ss1c_glv_n0t_s0_cl4ss1c}
```

I derive `p_x` and `p_y` directly from `bls.Generators()` in the final script, avoiding the coordinate mismatch from my first `invalid proof` response.

### Flag

```text
gctf{cl4ss1c_glv_n0t_s0_cl4ss1c}
```

### Takeaway

The weakness was not a break of Groth16 itself. It was an underconstrained exceptional case in the arithmetic used to construct the witness: when a division hint encountered `0/0`, the circuit's constraints did not uniquely determine the returned ratio. Combined with a controllable GLV decomposition, this gave enough freedom to steer the emulated scalar-multiplication result onto the required algebraic relation. The distributed proving key then produced a proof that verified for those public inputs. My first rejected submission reinforced an equally important detail: a valid Groth16 proof is tied to the **exact public witness**. Correcting the submitted point coordinates was enough to make the same proof verify.
