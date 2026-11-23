# LosVault

**GlacierCTF 2026**

**Category:** Web  
**Challenge:** LosVault

### Overview

LosVault is a private storage application with an audit/transparency interface. I investigated a captured HTTPS review session for vault record `1213`, decrypted its TLS traffic with the corresponding RSA private key, recovered a server-generated integrity code, and submitted that code through the record's verification form. The application returned the flag.

```text
Vault evidence record #1213
    → download its recorded TLS PCAP
    → use the matching RSA private key for offline TLS decryption
    → recover GET /internal/recovery?entry_id=1213 and its HTTP 200 body
    → decode proof=<integrity code>
    → POST recovery_code to /vault/evidence/1213/verify
    → HTTP 200 / RECOVERY VERIFIED / flag in response HTML
```

### Finding the evidence record and PCAP

I started with the transparency page, which indexed recorded HTTPS sessions using `TLS_RSA_WITH_AES_128_GCM_SHA256`. Rather than pursue the public health-check string in the feed, I followed the evidence record for entry `1213` and focused on its recorded TLS session.

I retained the record page as `evidence_1213_inspection.html` and its JSON representation as `evidence_1213.json`. The latter contains this TLS capture metadata:

```json
{
  "captured_at": "2026-11-20T20:40:46+00:00",
  "cipher_suite": "TLS_RSA_WITH_AES_128_GCM_SHA256",
  "download_url": "/vault/evidence/1213/tls.pcap",
  "size_bytes": 2211
}
```

The page exposed a **Download TLS PCAP** link at `/vault/evidence/1213/tls.pcap`. The retained HTTP response headers show `HTTP/1.1 200 OK`, `Content-Type: application/vnd.tcpdump.pcap`, `Content-Length: 2211`, and the attachment filename `trust-vault-1213.pcap`.

I saved the capture as `evidence_1213_tls.pcap`. With `BASE_URL` set to the challenge instance URL and `session.cookies` containing an authorized session, the corresponding download request is:

```bash
# Replace BASE_URL and supply your own authenticated session.
curl -fsS -b session.cookies \
  "$BASE_URL/vault/evidence/1213/tls.pcap" \
  -o evidence_1213_tls.pcap
```

I reconstructed this command from the saved link and HTTP headers; it is not a verbatim terminal transcript. The original authentication/bootstrap commands were not retained, so I have not invented them.

### Why the RSA cipher suite mattered

`TLS_RSA_WITH_AES_128_GCM_SHA256` uses RSA key transport, rather than an ephemeral ECDHE exchange. For a capture containing an eligible RSA handshake, possession of the matching server RSA private key permits retrospective derivation of TLS traffic keys. Merely knowing the certificate's public key is insufficient.

I also retained `losvault_internal_rsa.pem` and `losvault_internal_cert.der`. To check that the key matched the certificate, I compared the SHA-256 digests of their DER-encoded public keys. Both matched:

```text
cd1686554d53f5a41f6fc3304da569df022ae1107ce252d27ba9633394c9f8dd
```

This confirmed that the key and certificate corresponded. The retained records do not establish how I originally acquired the RSA private key, so that step is not reconstructed here. I also omit the private key itself from the public writeup.

I used the following OpenSSL checks:

```bash
openssl pkey -in losvault_internal_rsa.pem -pubout -outform DER | sha256sum
openssl x509 -inform DER -in losvault_internal_cert.der -pubkey -noout \
  | openssl pkey -pubin -outform DER | sha256sum
```

### Decrypting the TLS capture with TShark

I used the matching RSA private key to inspect the saved PCAP with TShark. The following command reproduces the important application-level evidence from the retained artifacts:

```bash
tshark -r evidence_1213_tls.pcap \
  -o 'tls.keys_list:127.0.0.1,9446,http,losvault_internal_rsa.pem' \
  -Y http \
  -T fields \
  -e frame.number -e http.request.method \
  -e http.request.uri -e http.response.code \
  -e http.file_data
```

This is an equivalent inspection command, not a verbatim terminal transcript; the TLS key-configuration syntax can vary between TShark versions. My retained protocol scan and debug log show that the actual decryption succeeded:

```text
12  raw:ip:tcp:tls:http                  GET /internal/recovery?entry_id=1213
14  raw:ip:tcp:tls:http:data-text-lines  HTTP 200
```

```text
ssl_set_cipher found CIPHER 0x009C TLS_RSA_WITH_AES_128_GCM_SHA256
ssl_decrypt_pre_master_secret: RSA_private_decrypt
pre master secret[48]
master secret[48]
```

The debug output shows the RSA pre-master-secret recovery and TLS master-secret derivation. I then extracted the HTTP response body as hexadecimal:

```text
70726f6f663d35653931366661623934366531663439363937373965396665306662363031640a
```

These bytes represent the decrypted HTTP body, not a hexadecimal proof token. I decoded them to recover the text response:

```bash
python3 - <<'PYCODE'
body = '70726f6f663d35653931366661623934366531663439363937373965396665306662363031640a'
print(bytes.fromhex(body).decode('ascii'), end='')
PYCODE
```

```text
proof=5e916fab946e1f4969779e9fe0fb601d
```

The trailing `0a` byte is a newline. The value following `proof=` is the integrity code used in the next step; I took it from the decoded bytes rather than transcribing it manually.

### Submitting the integrity code

The saved evidence page identified both the verification endpoint and the expected field name:

```html
<form method="post" action="/vault/evidence/1213/verify" class="integrity-form">
  <label for="recovery_code">Integrity code</label>
  <input id="recovery_code" name="recovery_code" required autocomplete="off" spellcheck="false" placeholder="Enter integrity code">
  <button class="button" type="submit">Verify integrity</button>
</form>
```

The retained `losvault_integrity_verification.json` records the code I submitted, the endpoint, and the HTTP status:

```json
{
  "entry_id": "1213",
  "recovery_code": "5e916fab946e1f4969779e9fe0fb601d",
  "endpoint": "/vault/evidence/1213/verify",
  "post_http": "200"
}
```

The corresponding POST can be reproduced with the following request, provided `BASE_URL` and an authorized cookie jar are available. The command is reconstructed from the saved form and verification record, not copied from my original shell history:

```bash
# Supply BASE_URL and an authorized session cookie jar yourself.
curl -fsS -b session.cookies -X POST \
  --data-urlencode 'recovery_code=5e916fab946e1f4969779e9fe0fb601d' \
  "$BASE_URL/vault/evidence/1213/verify"
```

The saved response body (`integrity_response.html`) and verification record show what the application returned:

```text
HTTP/1.1 200 OK
RECOVERY VERIFIED
Vault integrity confirmed.
The supplied integrity code matches the audit service's protected record.
FLAG gctf{7ru57_15_ju57_4_f4c70r1z4710n_4w4y}
```

The distinction matters: the TLS capture revealed an **integrity code**, not the flag. The flag appeared only after I submitted that code to the application's verification endpoint.

### Evidence and reproducibility

I retained the PCAP and its HTTP download headers, `evidence_1213.json`, the saved evidence page, the RSA key and matching certificate, `tls_decrypted_analysis.txt`, `tls_decryption_debug.log`, `losvault_integrity_verification.json`, and `integrity_response.html`. The archived PCAP has this recorded SHA-256:

```text
a971af4580253fd8fe9ace84b829696be816a98b8ff188b97aef35c362594aa1
```

With the PCAP and matching private key, the documented TShark and Python commands reproduce the TLS inspection and proof decoding. The form, submitted code, successful HTTP response, and flag are also supported by retained records.

The original method of obtaining the RSA private key and the exact authentication commands for the downloads and POST are not preserved. I have kept that boundary explicit rather than inventing a missing step. The credentials and private key must remain outside the public repository.

### Flag

```text
gctf{7ru57_15_ju57_4_f4c70r1z4710n_4w4y}
```

### Takeaway

The decisive observation was the cipher suite: the recorded session used RSA key transport rather than an ephemeral key exchange. Once I had the corresponding server private key, TShark could decrypt the captured traffic and expose a recovery code that the application's own verification form accepted.

More generally, TLS sessions without forward secrecy can lose their confidentiality retroactively if the server's RSA private key is compromised. The application-side consequence here was not merely disclosure of an internal request, but the ability to complete the vault's recovery flow.
