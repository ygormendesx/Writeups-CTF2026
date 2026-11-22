# LosVault

**GlacierCTF 2026**

**Category:** Web / Network Forensics  
**Challenge:** LosVault

### Overview

LosVault presents itself as a private storage service with auditable operations. Its transparency page exposes an index of captured HTTPS sessions, including their TLS cipher suites and capture sizes. I focused on the TLS captures to recover an internal HTTP recovery request and the proof returned by the server.

The key recovery path was:

```text
LosVault transparency page
    → TLS capture index
    → captured HTTPS session and RSA private key
    → offline TLS decryption with TShark
    → GET /internal/recovery?entry_id=1213
    → HTTP 200 with a recovery proof
    → application recovery verification
    → accepted CTF flag
```

I recovered the proof from the decrypted traffic, then reached the application’s **RECOVERY VERIFIED** result and submitted the flag successfully. I no longer have the exact request used in the proof-submission step, so I have not reconstructed that part from memory.

### The transparency page

I saved the transparency page locally as:

```text
/root/fork3/losvault/page__transparency.html
```

I found a **TLS CAPTURE INDEX** containing **20 captures**. Entries included session identifiers such as `#0241`, `#0207`, and `#0249`, and used the cipher suite:

```text
TLS_RSA_WITH_AES_128_GCM_SHA256
```

The page also displayed a public reference event with a routine health-check payload:

```text
EVLT1|HTTPS|BOT|HEALTHCHECK_|BODY=status=ok;message=scheduled policy scan completed;transport=verified;signature_cache=refreshed;queue=healthy;note=all routine checks passed
```

The page identified this as a public operational payload, **not** cryptographic key material. I set it aside and followed the capture index instead.

### Why the TLS cipher suite mattered

`TLS_RSA_WITH_AES_128_GCM_SHA256` is a TLS 1.2 RSA key-exchange cipher suite. With the server RSA private key, a packet analyzer can, for an eligible non-ephemeral RSA handshake, recover the pre-master secret and derive the traffic keys. This is different from ECDHE-based sessions, where obtaining the server private key alone is insufficient to decrypt previously captured traffic.

For the TLS analysis, I worked with these files:

```text
/root/fork3/losvault/evidence_1213_tls.pcap
/root/fork3/losvault/losvault_internal_rsa.pem
```

I did not preserve the original commands used to obtain these two files, so I am not reproducing those commands here.

### Decrypting the captured HTTPS exchange

I used TShark with the captured traffic and the RSA private key to inspect the decrypted HTTP exchange. The following command reproduces the inspection using those files:

```bash
tshark -r /root/fork3/losvault/evidence_1213_tls.pcap \
  -o tls.keys_list:127.0.0.1,9446,http,/root/fork3/losvault/losvault_internal_rsa.pem \
  -Y http \
  -T fields -e frame.number -e http.request.method \
  -e http.request.uri -e http.response.code
```

This is a reconstruction of the inspection command, not a verbatim copy from my terminal history. The recorded output below confirms that the TLS decryption worked.

The protocol summary exposed the HTTP request and response inside TLS:

```text
12  raw:ip:tcp:tls:http                  GET /internal/recovery?entry_id=1213
14  raw:ip:tcp:tls:http:data-text-lines  HTTP 200
```

The TShark debug output also showed the negotiated cipher and RSA decryption path:

```text
ssl_set_cipher found CIPHER 0x009C TLS_RSA_WITH_AES_128_GCM_SHA256
ssl_decrypt_pre_master_secret: RSA_private_decrypt
pre master secret[48]
master secret[48]
```

This confirmed I was decrypting the TLS session and recovering HTTP content, not simply searching the packet capture for readable strings.

### The internal recovery request

The decrypted request targeted an internal recovery endpoint on localhost:

```http
GET /internal/recovery?entry_id=1213 HTTP/1.1
Host: localhost
```

I extracted the HTTP 200 response body in hexadecimal:

```text
70726f6f663d35653931366661623934366531663439363937373965396665306662363031640a
```

Decoding it produced:

```text
proof=5e916fab946e1f4969779e9fe0fb601d
```

I verified the conversion with:

```bash
python3 - <<'PY'
raw = '70726f6f663d35653931366661623934366531663439363937373965396665306662363031640a'
print(bytes.fromhex(raw).decode())
PY
```

The final `0a` is a newline. This was the **recovery proof**, not the flag. After the recovery step, the application returned **RECOVERY VERIFIED**; I did not preserve the exact request that passed the proof back to the application.

### Investigation flow

I started with the transparency page, identified the TLS capture index, and selected the captured session using `TLS_RSA_WITH_AES_128_GCM_SHA256`. With the corresponding RSA key, I decrypted the `.pcap` in TShark and located the `GET /internal/recovery?entry_id=1213` exchange. Its HTTP 200 response contained the hex-encoded `proof=` value shown above.

The TLS analysis log reported `GO: TLS DECRYPTION PRODUCED HTTP CONTENT`. Its separate `FLAG_CANDIDATES: 0` result made sense: the decrypted response contained a recovery proof rather than the final flag.

I then verified the recovery in the application. My saved `losvault_integrity_verification.json` contains **RECOVERY VERIFIED**, **Vault integrity confirmed**, and `verdict: FLAG_CANDIDATE_FOUND`, together with the flag below. I submitted that flag to GlacierCTF and it was accepted.

### Flag

I submitted this flag to GlacierCTF and it was accepted:

```text
gctf{7ru57_15_ju57_4_f4c70r1z4710n_4w4y}
```

The proof I recovered from the decrypted HTTP response was:

```text
proof=5e916fab946e1f4969779e9fe0fb601d
```

### Takeaway

The key to LosVault was recognizing that the capture index and RSA private key mattered more than the visible health-check message. Because the captured TLS 1.2 session used RSA key exchange without forward secrecy, I could decrypt the recorded handshake and recover the internal HTTP proof. It was a reminder that protecting the server private key is critical when historical traffic can be decrypted with it.
