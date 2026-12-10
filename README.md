<div align="center">

# CTF Writeups 2026

**Selected challenges. Real exploit chains. The reasoning behind every solve.**

*Web Exploitation · Binary Exploitation · Cryptography · Reverse Engineering · Misc*

</div>

---

## About

This repository is a curated collection of CTF challenges I solved in 2026. I document the challenges that pushed me to investigate unusual behavior, understand implementation details, or connect multiple vulnerabilities into a working exploit.

The goal is not simply to show a flag. I want each writeup to explain **what I observed, how I tested my hypotheses, why the exploit worked, and what the underlying weakness teaches us**.

The writeups are written in the first person and focus on the technical path I followed. Depending on the challenge, they include source or binary analysis, payload construction, scripts, validation results, and a short takeaway. Complex solutions include integrated exploit code where practical; other entries focus on the relevant steps and evidence.

## Featured writeups

Seven challenges that illustrate different investigation methods and exploitation techniques:

| Challenge | Category | Why it's worth reading |
| --- | --- | --- |
| **[AgilePaste 3](NNS-CTF/WEB/AgilePaste-3.md)** | Web | A duplicate-key ETF parser differential, forged `Jason.Fragment` and `NEW_FUN_EXT` closure, AtomVM-to-JavaScript execution, and recovery of a secret paste through browser navigation history. |
| **[Proto Prism](GlacierCTF/WEB/Proto-Prism.md)** | Web | Turning a `.proto` upload into compiler argument injection, plugin execution, and a constrained binary-to-shell payload. |
| **[Jarvis Override](L3m0nCTF/PWN/Jarvis-Override.md)** | Pwn | Combining a signed-length overflow with PIE and integrity-cookie leaks to redirect a protected callback. |
| **[brainrot-revenge](GlacierCTF/PWN/brainrot-revenge.md)** | Pwn / Kernel | Two-stage low-level exploitation, a corrupted kernel call path, and ATA PIO disk access to recover the flag. |
| **[Private Property](L3m0nCTF/REV/Private-Property.md)** | Reverse Engineering / Crypto | Extracting an APK from private PNG chunks, reversing a weak ECDSA nonce generator, and recovering a key with an HNP lattice. |
| **[El Clásico](GlacierCTF/CRYPTO/El-Cl%C3%A1sico.md)** | Crypto | Exploiting underconstrained gnark hints in a Groth16 circuit to construct an accepted proof. |
| **[thin-ice](GlacierCTF/MISC/thin-ice.md)** | Misc | Using Git `REF_DELTA` processing and `receive-pack` behavior as an oracle for object and byte recovery. |

## Writeup index

### TUCTF 2026

| Category | Challenge | Key technique |
| --- | --- | --- |
| Web | [Fresh Coat](TUCTF/WEB/Fresh-Coat.md) | One-pass path traversal bypass, PHP session upload progress, and local file inclusion leading to code execution |
| Web | [Lizard](TUCTF/WEB/Lizard.md) | WebSocket protocol analysis, server-state-driven game automation, and latency calibration |
| Web | [Stale Press](TUCTF/WEB/Stale-Press.md) | WordPress REST batch route confusion chained with SQL injection, administrator creation, and setuid helper execution |
| Pwn | [Salt Shed](TUCTF/PWN/Salt-Shed.md) | Format-string leaks of stack canary and PIE, signed-length stack overflow, and ret2win stack alignment |
| Pwn | [Twenty-One Questions](TUCTF/PWN/Twenty-One-Questions.md) | Black-box TCP service probing and shell command substitution to recover a Base64-encoded flag |

### L3m0nCTF 2026

| Category | Challenge | Key technique |
| --- | --- | --- |
| Web | [Delos Console](L3m0nCTF/WEB/Delos-Console.md) | Jinja2 SSTI, blacklist bypass through runtime string concatenation, and server-side command execution |
| Web | [Miami Metro](L3m0nCTF/WEB/Miami-Metro.md) | Weak HS256 JWT secret, forged admin token, hidden employee record, and JPEG EXIF extraction |
| Pwn | [Jarvis Override](L3m0nCTF/PWN/Jarvis-Override.md) | Signed-length overflow, PIE and integrity-cookie disclosure, and function-pointer redirection |
| Pwn | [Restricted Node](L3m0nCTF/PWN/Restricted-Node.md) | Black-box VM reversing, input-filter bypass, weighted-score recovery, and instruction-budget optimization |
| Reverse Engineering | [Private Property](L3m0nCTF/REV/Private-Property.md) | PNG chunk extraction, Android native reversing, weak ECDSA nonces, and HNP lattice recovery |
| Misc | [VISUALIZE](L3m0nCTF/MISC/VISUALIZE.md) | Connected-case evidence analysis, homophonic substitution, and authenticated record unsealing |

### GlacierCTF 2026

| Category | Challenge | Key technique |
| --- | --- | --- |
| Web | [Team-Check](GlacierCTF/WEB/Team-Check.md) | Jinja2 SSTI via `{% print %}` despite blocked expression delimiters |
| Web | [LosVault](GlacierCTF/WEB/Los-Vault.md) | Decrypting an RSA key-exchange TLS capture |
| Web | [Proto Prism](GlacierCTF/WEB/Proto-Prism.md) | `protoc` response-file argument injection and plugin execution |
| Pwn | [brainrot](GlacierCTF/PWN/brainrot.md) | Format string, stack disclosure, instruction-pointer control, and shellcode |
| Pwn / Kernel | [brainrot-revenge](GlacierCTF/PWN/brainrot-revenge.md) | Multi-stage exploitation and raw disk-sector access |
| Crypto | [El Clásico](GlacierCTF/CRYPTO/El-Cl%C3%A1sico.md) | Groth16 circuit weaknesses and proof forgery |
| Misc | [thin-ice](GlacierCTF/MISC/thin-ice.md) | Git packfile `REF_DELTA` validation oracle |
| Misc | [Sensory Box](GlacierCTF/MISC/Sensory-Box.md) | Secret-dependent integrity check used as a bit oracle |

### Platypwn 2026

| Category | Challenge | Key technique |
| --- | --- | --- |
| Web | [Fishies](Platypwn/WEB/Fishies.md) | XSS → prototype pollution → Puppeteer launch-option injection |
| Crypto | [May Day Fourth](Platypwn/CRYPTO/May-Day-Fourth.md) | Reduced-round MD4, recovery of hidden IV words, and MAC forgery |

### h4ckc0n 2026

| Category | Challenge | Key technique |
| --- | --- | --- |
| Web | [Love is a secret key](h4ckc0n/WEB/Love-is-a-secret-key.md) | Exposed Flask `SECRET_KEY` and signed-session forgery |
| Reverse Engineering | [d4rkm0n r3d](h4ckc0n/REV/d4rkm0n-r3d.md) | Game Boy ROM diffing, injected XOR routine, and text decoding |

### NNS CTF 2026

| Category | Challenge | Key technique |
| --- | --- | --- |
| Web | [AgilePaste 3](NNS-CTF/WEB/AgilePaste-3.md) | ETF parser differential, forged serialized closure, and Navigation API |

## How I approach the writeups

I try to make the investigation traceable rather than presenting a payload without context. Each solution begins with the challenge's attack surface, follows the evidence that led to the exploit, and closes with the flag and a technical takeaway.

For me, the **root cause matters as much as the exploit**: parser disagreements, unsafe trust boundaries, hidden assumptions, and unexpected behavior between components are lessons worth carrying beyond a CTF.

## Repository structure

```text
Writeups-CTF2026/
├── GlacierCTF/
│   ├── CRYPTO/
│   ├── MISC/
│   ├── PWN/
│   └── WEB/
├── L3m0nCTF/
│   ├── MISC/
│   ├── PWN/
│   ├── REV/
│   └── WEB/
├── NNS-CTF/
│   └── WEB/
├── Platypwn/
│   ├── CRYPTO/
│   └── WEB/
├── TUCTF/
│   ├── PWN/
│   └── WEB/
├── h4ckc0n/
│   ├── REV/
│   └── WEB/
├── LICENSE
└── README.md
```

## Legal notice and responsible use

All writeups in this repository document challenges solved in **organizer-authorized Capture The Flag (CTF) environments**. Solutions are published **only after the applicable competition rules and writeup embargo periods permit disclosure**, for educational purposes, security research, and technical knowledge sharing.

The payloads, scripts, and exploitation techniques are provided to explain vulnerabilities and their underlying causes. **They do not grant permission to test, access, or interfere with third-party systems.** Only use these techniques in environments you own or are explicitly authorized to assess, and comply with applicable laws and rules of engagement.

Flags are retained as part of the completed challenge documentation. Original challenge instances may no longer be accessible, and some exploits depend on the specific environment provided by the organizers.

## License

- **Exploit code and scripts** (original code blocks in the writeups): [MIT](LICENSE)
- **Written content** (original analysis and explanations): [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)

Third-party code and challenge materials remain subject to their respective licenses.

---

## Contact

**Ygor Mendes (aka Pl4yman)** | Offensive Security Researcher

CTF Player | Bug Bounty Hunter | **f0rk(3);** Team

- **Email:** [pl4yman@proton.me](mailto:pl4yman@proton.me)
- **GitHub:** [@ygormendesx](https://github.com/ygormendesx)

Feedback, corrections, alternative exploitation approaches, and technical discussions are always welcome. Feel free to open an issue or get in touch.

---

<div align="center">

⭐ **If a writeup helped you, consider leaving a star!**

</div>
