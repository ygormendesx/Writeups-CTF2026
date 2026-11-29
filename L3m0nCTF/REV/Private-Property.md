# Private Property

**L3m0nCTF 2026**

**Category:** Reverse Engineering  
**Challenge:** Private Property

### Overview

The challenge provided a single PNG showing a "Hit the road dude!" meme and the short prompt *"State Property!?"*. What initially looked like an image-analysis task turned into a multi-layer reverse-engineering and cryptography challenge. I found an encrypted Android APK inside private PNG chunks, examined its native library, and traced a flawed ECDSA nonce generator to the signatures stored in its vault. Recovering the private key `d` with a lattice attack ultimately unlocked a two-stage AES/XOR container holding the flag.

```text
private_property.png
    → tEXt "KeyHint": key = SHA-256(IHDR data + unfiltered scanlines)
    → private pPxA chunks: drop decoys, order by sequence byte, XOR, zlib
    → APK: classes.dex + assets/vault.bin + libprivate_property_core.so
    → native nonce generator: 40 bits of entropy, k = m · 2^176
    → 60 weak ECDSA signatures in vault.bin
    → Hidden Number Problem lattice (LLL) → private key d
    → AES-256-CBC with SHA-256(d) → "PP-STAGE2" → XOR stage two → flag
```

### Stage 1: Inspecting the PNG chunks

I began by parsing the PNG chunk list. Two entries stood out beyond the ordinary image structure:

```text
IHDR  13      371x339, 8-bit RGB
tEXt  111     KeyHint
IDAT  147278
pPxA  11114   ×6
IEND  0
```

The text chunk spells out the key derivation:

```text
KeyHint: The owner keeps the key in the image itself:
SHA-256(IHDR data followed by every unfiltered scanline).
```

`pPxA` is an ancillary chunk type because its first letter is lowercase. PNG viewers can ignore these chunks while displaying the image normally, making them a useful hiding place for the payload.

### Separating data from decoys

I compared byte coincidences at different shifts and separated the six `pPxA` chunks into two families:

```text
chunk 0, 3, 4   coincidence 1.0 at shifts 32, 64, 96 …   (one 32-byte block repeated 347×)
chunk 1, 2, 5   ~0.0039 everywhere                       (no structure: compressed/encrypted)
```

The repeated 32-byte pattern marked chunks 0, 3, and 4 as decoys. Each of the three remaining chunks began with a sequence byte rather than compressed payload data:

```text
chunk 2 → 0x24
chunk 1 → 0x25
chunk 5 → 0x26
```

After removing each sequence byte, I concatenated the chunks in order (2 → 1 → 5) and XORed them with the key derived from the image. The result began with `78 da`, consistent with zlib. Decompression produced an APK-format ZIP containing `AndroidManifest.xml`:

```python
K = sha256(ihdr + Image.open(png).tobytes()).digest()
blob = b"".join(pPxA[i][1:] for i in (2, 1, 5))
apk = zlib.decompress(bytes(c ^ K[i % 32] for i, c in enumerate(blob)))
```

### Stage 2: Reversing the APK

```text
classes.dex
assets/vault.bin                      (6566 bytes)
lib/arm64-v8a/libprivate_property_core.so
lib/x86_64/libprivate_property_core.so
```

The Java layer mainly provided the user interface. Its strings revealed the cryptographic primitives and what the app expected as its master key:

```text
Cryptography: secp256k1 ECDSA + AES-256-CBC
Subsystem:    Libgcrypt v1.6.0-privateproperty
MASTER ACCESS KEY (64-HEX CHARACTERS):
Paste recovered private key d (hex)...
```

I traced `NativeBridge.decryptVault(byte[] vault, String keyHex)` into the native library. Among its visible exports were `JNI_OnLoad` and the suspiciously relevant `gcry_ecc_ecdsa_generate_nonce`.

### The broken nonce generator

I examined the ARM64 implementation of `gcry_ecc_ecdsa_generate_nonce` in the Ghidra output. The following is a simplified, readable reconstruction of that function, not a verbatim decompiler excerpt:

```c
if (state == 0) {
    fread(buf, 1, 5, fopen("/dev/urandom", "rb"));   // 40-bit seed
    state = be40(buf);
}
memset(nonce, 0, 32);
state = (state * 0xf42d4c957f2d + 0x7b7ef767814f) & 0xffffffffff;
for (i = 0; i < 5; i++)
    nonce[5 + i] = state >> (8 * i);
```

A 32-byte nonce buffer is zeroed and only bytes 5–9 receive the output of a 40-bit LCG. Read as a big-endian integer, every nonce has the form:

```text
k = m · 2^176,    0 ≤ m < 2^40
```

Only five bytes of the 32-byte nonce are populated, leaving 216 bits fixed at zero. The five populated bytes are written in little-endian order from the 40-bit LCG state, but the resulting 256-bit integer still has the form `k = m * 2^176` for some `m < 2^40`. This is a severe ECDSA weakness: the signatures constrain the private key through a Hidden Number Problem, making lattice recovery practical. The 216 known bits describe the nonce structure, not 216 independently leaked bits of the private key per signature.

### The vault format

The Ghidra decompilation resolved the alignment mistake that had blocked my earlier attempts. The native `decryptVault` routine checks `(len - 16) / 97 >= N` (`0x10` and `0x61` in the decompiler output), identifying a **16-byte header** followed by 97-byte signature records. With that offset, each record begins with its type byte and has the layout `type(1) | z(32) | r(32) | s(32)`. Of the 66 records, 60 have type `0x01` and use the weak nonce generator; six are decoys of type `0x00`.

The same decompilation accesses the IV at `vault + (N * 97) + 0x50`, the ciphertext-length field at `vault + (N * 97) + 0x60`, and ciphertext beginning at `vault + (N * 97) + 0x64`. Thus, the **record start at 16** and the **IV start at `80 + N * 97`** are distinct offsets, not competing interpretations. This leaves a 64-byte region after the records whose purpose is not established by the evidence inspected here.

For the documented `vault.bin` size of 6,566 bytes and `N = 66`, that layout is internally consistent:

```text
Records:       16 + (66 × 97) = 6418
Trailer start: 80 + (66 × 97) = 6482
Gap:           6482 - 6418   =   64 bytes
Trailer:       16-byte IV + 4-byte length + 64-byte ciphertext = 84 bytes
Total:         6482 + 84     = 6566 bytes
```

The five header bytes after the magic and record count are `00 3c 05 a1 7c`, matching the **size** of the nonce generator's five-byte state. This is a size correspondence only; it does not demonstrate that those bytes store the state. The intervening 64-byte region likewise remains uncharacterized.

```text
0x00  "PRIVPROP" '2'
0x09  N (u16 BE) = 66
0x0B  remaining header bytes: 00 3c 05 a1 7c
0x10  N records × 97 bytes:  type(1) ‖ z(32) ‖ r(32) ‖ s(32)
...   64-byte region between records and trailer (purpose not established)
...   IV (16) = "L3M0N_PRIVATEIV!"
...   ciphertext length (u32 BE) = 64
...   AES-256-CBC ciphertext
```

The type byte separates sixty signatures made with the weak generator (`0x01`) from six decoys (`0x00`). The records are not used directly by the app for its UI. In this challenge, they provide the signatures needed for the attack.

The decompiled `decryptVault` routine also supplied an **offline candidate-key check**. It derives the AES key from `d`, decrypts the ciphertext, validates PKCS#7 padding and the `PP-STAGE2` marker, and applies the final XOR layer. Passing both checks strongly validates the recovered key, rather than relying on the lattice result alone:

```text
aes_key = SHA-256(d)
pt      = AES-256-CBC-Decrypt(aes_key, IV, ct)       → must have valid PKCS#7 padding
pt      starts with "PP-STAGE2\0"                     → magic check
k2      = SHA-256(aes_key ‖ "PrivateProperty stage two")
flag    = pt[10:] XOR k2
```

### Recovering `d`: Hidden Number Problem

For each signature `s·k ≡ z + r·d (mod n)`. Substituting `k = m · 2^176`:

```text
m_i ≡ t_i · d + u_i   (mod n)
t_i = r_i · s_i⁻¹ · 2⁻¹⁷⁶
u_i = z_i · s_i⁻¹ · 2⁻¹⁷⁶
|m_i| < 2^40
```

I eliminated `d` using the first signature, obtaining `m_i - a_i·m_1 ≡ b_i (mod n)` with each `m_i` bounded by `2^40`. Using eight weak signatures, I constructed an integer lattice and applied LLL reduction to search for the small-nonce relation:

```python
M = IntegerMatrix(k + 1, k + 1)
M[0, 0] = 1
for i in range(1, k):
    M[0, i] = a[i]          # a_i = t_i / t_1
    M[i, i] = n
    M[k, i] = (-b[i]) % n   # b_i = u_i - a_i·u_1
M[k, k] = 2**40             # embedding weight
LLL.reduction(M)
# row with ±2^40 in the last column gives m_1  →  d = (s_1·m_1·2^176 − z_1) / r_1 mod n
```

The recovered private key, reported after the HNP attack and validated with both the padding check and the `PP-STAGE2` marker, was:

```text
d = 0x3d7f8a1c9e2b4d6a8f0e1c2d3b4a5f6e7d8c9b0a1f2e3d4c5b6a7f8e9d0c1b2
```

### Reproducing the Ghidra decompilation

My first interpretation of the x86_64 assembly did not reveal the record alignment clearly enough. To obtain a more readable view of the native parser, I used **Ghidra in headless mode** and wrote a small `GhidraScript` to export the decompiled C for every function in the ARM64 library. This was the actual method used to generate the `decomp.c` evidence that unblocked the challenge.

The original command operated on files inside my local Kali workspace. The following version keeps the same script and analysis method, replacing only machine-specific paths. Save it as `./ghidra/Dump.java`:

```java
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.listing.*;
import java.io.*;

public class Dump extends GhidraScript {
    public void run() throws Exception {
        PrintWriter w = new PrintWriter(new FileWriter("/tmp/private_property_decomp.c"));
        DecompInterface di = new DecompInterface();
        di.openProgram(currentProgram);
        for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
            DecompileResults r = di.decompileFunction(f, 60, monitor);
            if (r.decompileCompleted()) {
                w.println("//==== " + f.getName() + " @ " + f.getEntryPoint()
                    + "\n" + r.getDecompiledFunction().getC());
            }
        }
        w.close();
    }
}
```

With the extracted APK contents under `./apk/` and Ghidra installed, run the headless analyzer from a working directory containing `./ghidra/Dump.java`:

```bash
GH="/path/to/ghidra/support/analyzeHeadless"
mkdir -p ./ghidra/project
"$GH" ./ghidra/project private_property_analysis \
  -import ./apk/lib/arm64-v8a/libprivate_property_core.so \
  -scriptPath ./ghidra \
  -postScript Dump.java
wc -l /tmp/private_property_decomp.c
```

The original session additionally exported `decomp.c` from the Kali VM using my local transfer utility. That transfer was only for reviewing the output; it was not an exploitation step. The script above is a path-portable presentation of the **same decompilation method**, not a claim that I reran it after the CTF.

In the saved decompilation, the `decryptVault` function appeared under the generic name `FUN_0010193c`. The decisive checks and offsets were:

```c
/* Actual Ghidra lines, abbreviated only to relevant statements. */
if ((uVar12 - 0x10) / 0x61 < (ulong)(ushort)uVar11)
    goto LAB_00100f84;
lVar33 = (ulong)uVar11 * 0x61;
puVar23 = (undefined8 *)((long)plVar5 + lVar33 + 0x50);
```

Here, `0x10` is the 16-byte record-header boundary, `0x61` is the 97-byte record width, and `0x50` is the separate offset used to locate the IV after `N * 97` bytes. The nearby reads at `+0x60` through `+0x63` provide the ciphertext length, and processing starts at `+0x64`. The decompiler also shows the padding-byte comparison and an exact check for `PP-STAGE2` before returning the XOR-decoded result.

The nonce generator is visible independently as `gcry_ecc_ecdsa_generate_nonce` at `0x00101ac4`. Its Ghidra output shows five bytes read from `/dev/urandom`, a 40-bit mask `0xffffffffff`, and five writes into positions `5` through `9` of an otherwise zeroed 32-byte buffer. Together these findings explain both the lattice weakness and the record-alignment correction without relying on a guessed container format.

### What went wrong on the first attempts

My first attempts failed because I conflated **the trailer's offset** with **the start of the signature records**. I had tried record offsets 14, 17, 47, 80, and 113, but not 16. Interpreting the x86_64 assembly's `N * 97 + 0x50` trailer address as a record-array offset misplaced the type byte and made the lattice attack fail.

Ghidra's arm64 decompilation exposed the `(len - 16) / 97` bound and the exact record alignment. I moved the record start to byte 16, kept the separate trailer address at `80 + N * 97`, and parsed each record as `type | z | r | s`. The lattice then recovered a candidate private key, and the app's own PKCS#7-padding and `PP-STAGE2` checks validated it offline. The breakthrough was correcting the container parsing, not changing the lattice mathematics.

### Exploit flow

1. Parse the PNG and read the `tEXt` KeyHint.
2. Compute `K = SHA-256(IHDR + unfiltered pixel rows)`.
3. Identify the three decoy `pPxA` chunks by their 32-byte periodicity.
4. Order the data chunks by their sequence byte, strip it, XOR with `K`, inflate → APK.
5. Reverse `gcry_ecc_ecdsa_generate_nonce`: 40-bit LCG, nonce `k = m · 2^176`.
6. Recover the vault layout from the native parser (16-byte header, `type‖z‖r‖s` records).
7. Select eight of the sixty weak signatures and solve the HNP lattice to recover private key `d`.
8. Decrypt AES-256-CBC with `SHA-256(d)`, verify `PP-STAGE2`, XOR the stage-two key → flag.

### Complete exploit

The following is the original documented Python solver. Starting with the challenge PNG, it extracts the APK and its vault, runs the eight-signature HNP lattice attack, and checks candidate keys with the vault decryption logic before printing the result. It preserves the extraction offsets and cryptographic operations documented in the original solution.

**Requirements:** Python 3 with `Pillow`, `fpylll`, and `cryptography`, plus the original challenge image named `private_property.png` in the working directory. The `private_property.png` challenge handout was not provided for this editorial audit. The solver is preserved from the documented solution and was checked statically, but I did not independently rerun it against the original PNG.

```python
import struct, zlib, hashlib, io, zipfile
from PIL import Image
from fpylll import IntegerMatrix, LLL
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
H = lambda x: hashlib.sha256(x).digest()

# Stage 1: PNG → APK
png = "private_property.png"
raw = open(png, "rb").read(); p = 8; chunks = []
while p < len(raw):
    L = struct.unpack(">I", raw[p:p+4])[0]
    chunks.append((raw[p+4:p+8], raw[p+8:p+8+L])); p += 12 + L
ihdr = next(b for t, b in chunks if t == b"IHDR")
K = H(ihdr + Image.open(png).tobytes())
pp = [b for t, b in chunks if t == b"pPxA"]
blob = b"".join(pp[i][1:] for i in (2, 1, 5))
apk = zlib.decompress(bytes(c ^ K[i % 32] for i, c in enumerate(blob)))
vault = zipfile.ZipFile(io.BytesIO(apk)).read("assets/vault.bin")

# Stage 2: parse vault
N = struct.unpack(">H", vault[9:11])[0]
recs = [vault[16+97*j:16+97*(j+1)] for j in range(N)]
sigs = [tuple(int.from_bytes(r[1+32*i:33+32*i], "big") for i in range(3))
        for r in recs if r[0] == 1]                     # (z, r, s)
tail = 80 + N * 97  # Trailer begins 64 bytes after the record array
iv = vault[tail:tail+16]
ct = vault[tail+20:tail+20+int.from_bytes(vault[tail+16:tail+20], "big")]

# Stage 3: HNP lattice
SH, B, k = 2**176, 2**40, 8
inv = pow(SH, -1, n)
t = [pow(s, -1, n) * r * inv % n for z, r, s in sigs[:k]]
u = [pow(s, -1, n) * z * inv % n for z, r, s in sigs[:k]]
a = [t[i] * pow(t[0], -1, n) % n for i in range(k)]
b = [(u[i] - a[i] * u[0]) % n for i in range(k)]
M = IntegerMatrix(k + 1, k + 1); M[0, 0] = 1
for i in range(1, k):
    M[0, i] = a[i]; M[i, i] = n; M[k, i] = (-b[i]) % n
M[k, k] = B
LLL.reduction(M)

def decrypt(d):
    key = H(d.to_bytes(32, "big"))
    pt = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor().update(ct)
    pad = pt[-1]
    if not (1 <= pad <= 16 and pt[-pad:] == bytes([pad]) * pad): return None
    pt = pt[:-pad]
    if not pt.startswith(b"PP-STAGE2\0"): return None
    k2 = H(key + b"PrivateProperty stage two")
    return bytes(c ^ k2[i % 32] for i, c in enumerate(pt[10:]))

z0, r0, s0 = sigs[0]
for row in range(k + 1):
    if abs(M[row, k]) == B:
        for m1 in (M[row, 0], -M[row, 0]):
            d = (s0 * m1 * SH - z0) * pow(r0, -1, n) % n
            flag = decrypt(d)
            if flag:
                print("d    =", hex(d)); print("flag =", flag.decode()); raise SystemExit
```

Output:

```text
d    = 0x3d7f8a1c9e2b4d6a8f0e1c2d3b4a5f6e7d8c9b0a1f2e3d4c5b6a7f8e9d0c1b2
flag = L3m0n{ddc5ed8c4be290cedf8f2d2c631b5398}
```

### Flag

```text
L3m0n{ddc5ed8c4be290cedf8f2d2c631b5398}
```

### Takeaway

The challenge layered image metadata, custom PNG chunks, an embedded Android package, native-code reversing, and ECDSA nonce analysis. Exporting the ARM64 decompilation with a short Ghidra headless script proved decisive: it exposed the correct 16-byte record offset and the native key-verification path. The decisive vulnerability was the nonce generator: only 40 bits of each 256-bit nonce varied, making recovery of the signing key through an HNP lattice feasible.

The most useful lesson came from the unsuccessful attempts. The cryptographic approach was not enough by itself; extracting the wrong record bytes made every lattice attempt fail. Distinguishing the 16-byte record-array offset from the later trailer offset resolved that problem. For layered challenges, validating the container layout can matter just as much as choosing the right mathematics.
