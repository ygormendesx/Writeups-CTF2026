# VISUALIZE

**L3m0nCTF 2026**

**Category:** Misc  
**Challenge:** VISUALIZE (The Mentalist, Episode 4)

### Overview

This was the fourth episode of *The Mentalist*, a connected series of Misc challenges built around a cold-case investigation and evidence from the California Bureau of Investigation (CBI). Unlike standalone CTF tasks, the episodes depended on one another: solving an earlier case supplied evidence and credentials needed to advance to the next. That continuity was one of the surprises of L3m0nCTF 2026 for me, and it made the investigation more engaging. Each answer opened another part of the story instead of simply ending a challenge.

In Episode 3, I had identified **Miriam Tessaro** as the person who altered `NB2_P04.TIF` and recovered the Integrity Unit's reference. Those findings were not background details: they were the credentials required to begin Episode 4. Visualize then asked me to find out who had instructed her, and what word she had been told to give at the door.

The supplied `Visualize.zip` contained a Python release tool and a sealed Professional Standards record. Releasing that record exposed Miriam's external-mail log, a four-page newsletter from an organization called **Visualize**, and a second sealed referral. The first two pages of the newsletter were readable prose; the two pages marked **“For the inner rooms”** contained long rows of numbers. I reconstructed the numerical substitution until the instructions became readable, recovered the door word and the correct person's name, and used both to open the final referral.

```text
Visualize.zip
    → unseal PS-2026-1182.sealed using Episode 3 evidence
    → inspect ps_response.txt and tessaro_mail_outside.csv
    → examine circular_71.pdf, especially pages 3–4
    → solve a homophonic numerical substitution
    → recover EAGLE RUBY and JUDITH CAIRNS
    → unseal referral.sealed
    → extract referral reference and construct the flag
```

### Opening the Professional Standards record

The archive contained exactly two files:

```text
Visualize.zip
├── unseal.py
└── PS-2026-1182.sealed
```

The first sealed record required two credentials recovered by solving the preceding challenge, **Episode 3: Chain of Custody**. I had obtained both during that investigation, so I could use them here without guessing or attacking the seal:

```text
Integrity finding reference: 7667c0fdbaa8583479e71b5c32b50713
Person named in finding:   MIRIAM TESSARO
```

I used the provided release program, rather than attempting to attack its encryption:

```bash
python3 unseal.py PS-2026-1182.sealed \
  --seal 7667c0fdbaa8583479e71b5c32b50713 \
  --name 'MIRIAM TESSARO' \
  --out released
```

The released contents were:

```text
released/
├── ps_response.txt
├── tessaro_mail_outside.csv
├── circular_71.pdf
└── referral.sealed
```

The release mechanism matters to the challenge. `unseal.py` normalizes the two supplied strings, combines them as `seal + "\n" + name`, and derives two 32-byte keys using `hashlib.scrypt`. One key drives a SHAKE-256 XOR stream; the other authenticates the sealed data with HMAC-SHA256. The HMAC check rejects incorrect credentials before extracting the ZIP contents. The solution was therefore to recover the **right evidence**, not to brute-force a password.

### Following Miriam's mail

The Professional Standards reply identified Miriam as a former Records employee, later in the Imaging Section, and explained that her Bureau mailbox had been searched for non-Bureau correspondence. The decisive entry in `tessaro_mail_outside.csv` was:

```text
2014-07-21 06:15,IN,The Circular (external),
The Circular -- Summer 2014,circular_71.pdf,yes
```

The reply called the attachment *The Circular*, Summer 2014, number 71. It also noted that on **11 August 2014**, Miriam asked the sender to write to her home address instead. This placed the newsletter shortly before the **2 August 2014** alteration established in Episode 3.

### Examining the newsletter

The public pages of `circular_71.pdf` offered useful context that could also lead to the wrong conclusion. The founder, **Simon Aldridge**, said that **Greta Lindqvist** had been Director of the Valley Rooms for five years and that members should answer to her. Page 2 listed people responsible for the organization's activities, including:

```text
Greta Lindqvist: Director of the Valley Rooms
Judith Cairns: Guide; kept the Lodi Rooms (1998–2007)
                 and the September Quiet Room at the Ridge House
```

Greta was an obvious candidate, but a public organizational hierarchy was not proof of whom Miriam answered to privately. That distinction was essential to avoiding the wrong second-stage credential.

Pages 3 and 4 carried the heading **FOR THE INNER ROOMS**, followed by rows of integer tokens, for example:

```text
42 65 23 75 75 261 149 76 66 32 34 35 21 91 43 58 ...
```

The values could not all represent ordinary ASCII bytes: some exceeded 255, and repeated small numbers appeared throughout. The ciphertext contained **1,499 numerical symbols**, with **69 distinct values**. This was consistent with a **homophonic substitution**, in which several different numbers can stand for the same plaintext letter or space.

### Recovering the hidden instructions

I extracted the numbered lines from the final two PDF pages and treated each distinct number as a substitution symbol. Instead of assuming `number % 26` or a fixed alphabet offset, I built an English-language scoring model. The search used simulated annealing, with assignments scored against character n-gram frequencies and adjusted for expected English letter/space frequencies. I used the readable newsletter pages as part of the language material and inspected the highest-scoring plaintext candidates.

The earliest candidate plaintexts contained recognizable fragments, but not a complete, reliable transcription. The most useful fragments were the references to the old imaging machine, the archivist, and the word at the door. As the mapping improved, the decisive instruction became clear:

```text
... WORD AT DOOR ... EAGLE RUBY ...
... SAY IT AGAIN ... EAGLE RUBY ...
```

The surrounding passage told Miriam that an archivist would enter first and leave his desk open; she would then make the Holloway page say nothing before the old machine was taken out. It also indicated that she should report back to the Guide, not to the Director. The text's context, together with the staff list on the public pages, pointed to **Judith Cairns**.

I treated this as a testable interpretation, not as proof on its own. The second sealed file required the precise door word and the name *as printed in the circular*. Successful authenticated decryption would independently verify both.

### Opening the referral

The `ps_response.txt` instructions for `referral.sealed` specifically requested:

```text
The word she was told to give at the door
Name of the person she answered to, as the circular prints it
```

I supplied the recovered pair:

```bash
python3 unseal.py released/referral.sealed \
  --seal 'EAGLE RUBY' \
  --name 'JUDITH CAIRNS' \
  --out referral
```

The authentication succeeded and released `referral.txt`. The first lines of the document confirmed the interpretation:

```text
Referral PS-2026-1190

Person      JUDITH CAIRNS, of Visualize (the Valley Rooms). A Guide.
Door word   EAGLE RUBY, as the inner pages gave it to Tessaro.

Referral reference   3c43df8c1215bb123c1a2bdf7e5512bb
```

This is the challenge's final evidence: the confidential referral names Judith directly and records the door word. Its reference is what must be wrapped in `L3m0n{...}`.

### What the referral revealed

The referral also connected this episode back to the earlier evidence. It says that the inner pages instructed Miriam, twelve days in advance, to blank the Holloway page before the `REC-IMG-03` machine was removed. The Integrity Unit's drive image and door log independently place that action on **Saturday, 2 August 2014**.

It names **Jonah Keller**, badge 2219, as the archivist. His badge was recorded in the Imaging Room from **22:14 to 22:55**, while his account remained in use after he left. The report explicitly says that whether Keller knew why he had been asked was *not established*. I did not treat that as proof of his complicity.

The referral also says that the director, Greta Lindqvist, was **“not to know”**; the Bureau does not establish whether she actually knew. That confirms why choosing Greta merely because she was Director would have been a mistake. Finally, the report refers to **Vivian Ashe** and a prior note from Evelyn Marsh, preserving leads for the following episode.

### Exploit flow

1. Reuse the **Integrity finding reference** and **Miriam Tessaro's name** recovered in Episode 3.
2. Open `PS-2026-1182.sealed` using the supplied `unseal.py` tool.
3. Examine the Professional Standards response and mail log to locate `circular_71.pdf`.
4. Compare the newsletter's public staff list with the numerical ciphertext on pages 3 and 4.
5. Analyze the homophonic substitution with character n-gram scoring and simulated annealing to recover the inner instructions.
6. Identify **EAGLE RUBY** as the door word and **JUDITH CAIRNS** as the Guide.
7. Open `referral.sealed` with those exact credentials, verifying both through authenticated decryption.
8. Extract the referral reference from `referral.txt` and format the accepted flag.

### Complete exploit

The final reproduction is intentionally focused on the **authenticated evidence-release chain**. Once the investigation established the correct door word and name, the supplied `unseal.py` was enough to unlock the referral and recover its reference. A separate exploit framework was not necessary.

The script below starts from the original `Visualize.zip` and replays both release stages. It uses the word and name already recovered during the investigation; **it does not perform the homophonic-substitution search**. That discovery process is described above, but its n-gram and simulated-annealing implementation is not part of this replay. This distinction is important for reproducibility: the script demonstrates the credential checks and final extraction, not an independent recovery of the cipher key.

**Requirements:** Python 3.6+ and the original `Visualize.zip` beside `exploit.py`. Run `python3 exploit.py` from that directory. The challenge-supplied `unseal.py` uses the Python standard library; the scrypt operations require sufficient memory for the sealed file parameters.

```python
#!/usr/bin/env python3
"""Reproduce the Visualize / The Mentalist Episode 4 release chain."""
from pathlib import Path
from tempfile import TemporaryDirectory
import importlib.util
import re
import zipfile

ARCHIVE = Path(__file__).resolve().parent / "Visualize.zip"
EPISODE3_REF = "7667c0fdbaa8583479e71b5c32b50713"
EPISODE3_NAME = "MIRIAM TESSARO"
DOOR_WORD = "EAGLE RUBY"
GUIDE_NAME = "JUDITH CAIRNS"


def load_release_tool(path):
    spec = importlib.util.spec_from_file_location("cbi_unseal", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main():
    if not ARCHIVE.is_file():
        raise SystemExit("Place Visualize.zip next to exploit.py")

    with TemporaryDirectory(prefix="visualize_") as temp:
        work = Path(temp)
        with zipfile.ZipFile(ARCHIVE) as archive:
            archive.extract("unseal.py", work)
            archive.extract("PS-2026-1182.sealed", work)

        unseal = load_release_tool(work / "unseal.py")
        first = work / "released"
        second = work / "referral"

        paths = unseal.release(
            (work / "PS-2026-1182.sealed").read_bytes(),
            EPISODE3_REF, EPISODE3_NAME, str(first),
        )
        names = {Path(path).name for path in paths}
        assert {"ps_response.txt", "tessaro_mail_outside.csv",
                "circular_71.pdf", "referral.sealed"} <= names
        print("[PROFESSIONAL STANDARDS] OPENED")
        print("[NEWSLETTER] circular_71.pdf")

        response = (first / "ps_response.txt").read_text()
        assert "MIRIAM TESSARO" in response
        assert "circular_71.pdf" in response

        paths = unseal.release(
            (first / "referral.sealed").read_bytes(),
            DOOR_WORD, GUIDE_NAME, str(second),
        )
        assert any(Path(path).name == "referral.txt" for path in paths)
        print("[REFERRAL] OPENED")

        report = (second / "referral.txt").read_text()
        assert "JUDITH CAIRNS" in report
        assert "EAGLE RUBY" in report
        match = re.search(r"Referral reference\s+([0-9a-f]{32})", report)
        if not match:
            raise RuntimeError("Referral reference not found")

        print("[DOOR WORD]", DOOR_WORD)
        print("[PERSON]", GUIDE_NAME)
        print("[REFERENCE]", match.group(1))
        print("[FLAG]", f"L3m0n{{{match.group(1)}}}")


if __name__ == "__main__":
    main()
```

The documented authenticated-release result was:

```text
[PROFESSIONAL STANDARDS] OPENED
[NEWSLETTER] circular_71.pdf
[REFERRAL] OPENED
[DOOR WORD] EAGLE RUBY
[PERSON] JUDITH CAIRNS
[REFERENCE] 3c43df8c1215bb123c1a2bdf7e5512bb
[FLAG] L3m0n{3c43df8c1215bb123c1a2bdf7e5512bb}
```

### Flag

```text
L3m0n{3c43df8c1215bb123c1a2bdf7e5512bb}
```

### Takeaway

The challenge combined evidence continuity, a misleading public hierarchy, and a homophonic substitution concealed in a PDF. The decisive step was distinguishing **Greta Lindqvist**, the public Director, from **Judith Cairns**, the Guide identified by the hidden instructions. Rather than treating that reading as conclusive, I verified it through the authenticated referral release: the correct door word and name unlocked the document containing the reference.

The connected-episode format made this challenge especially memorable. The reference and identity recovered in **Chain of Custody** became the starting point for **Visualize**, turning progress in one Misc challenge into a prerequisite for the next. I found that continuity a welcome surprise: the challenge rewarded keeping track of evidence across episodes, not just solving isolated puzzles.

The result also illustrates an investigative constraint. The referral connects Miriam's actions to the Guide, but it does not establish Jonah Keller's complicity or prove what Greta knew. Preserving those distinctions matters as much as recovering the flag.
