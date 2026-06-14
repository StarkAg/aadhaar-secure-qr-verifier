# aadhaar-secure-qr-verifier

Verify the digital signature on an Indian **e-Aadhaar PDF** entirely on your own
machine — **no Adobe, no upload, no internet** at verification time. The
"green tick" Adobe shows is just a UI for a cryptographic check; this tool does
that same check in your own code and tells you whether the document is genuinely
signed by **UIDAI**.

It verifies the **Secure QR code** embedded in every e-Aadhaar (the authoritative,
tamper-proof data UIDAI signs), not the PDF-level signature. This is the same
trust check banks use for offline KYC.

## Why this exists (and why the usual tools fail)

UIDAI e-Aadhaar PDFs have a non-standard internal structure. In practice:

| Step | Tools that **fail** | What **works** |
|------|---------------------|----------------|
| Open the encrypted/malformed PDF | poppler (`pdftoppm`/`pdftocairo`), qpdf, pyhanko | **macOS Quartz / CoreGraphics** (`CGPDFDocument`, unlocks with the doc password — same tolerant parser family as Adobe/Preview) |
| Decode the dense Secure QR | `zbar` (misreads it deterministically into garbage) | **macOS Vision / CoreImage** (`CIDetector`) |
| Verify the signature | re-rendering the PDF (destroys the signature) | extract the QR's RSA-SHA256 signature and verify with **OpenSSL** against UIDAI's published public certificate |

Because it relies on Quartz + Vision, **this tool is macOS-only.**

## How it works

1. Render page 1 of the PDF via Quartz (unlocking it with the document password).
2. Decode the Secure QR with Vision/CoreImage → a big-integer numeric string.
3. `int → bytes → gzip-decompress` → the signed payload: `0xFF`-delimited
   demographic fields followed by a trailing **256-byte RSA signature**.
4. Verify `RSA-SHA256(payload − last 256 bytes)` against each bundled UIDAI public
   certificate. A match ⇒ the document is authentically signed by UIDAI.

## Requirements

- **macOS** (uses the system Quartz & Vision frameworks via PyObjC, preinstalled
  with the system Python).
- `openssl` on `PATH` (ships with macOS).

## Usage

```bash
python3 verify_aadhaar_qr.py path/to/eaadhaar.pdf --password YOURPASSWORD
# machine-readable:
python3 verify_aadhaar_qr.py path/to/eaadhaar.pdf --password YOURPASSWORD --json
```

The e-Aadhaar open password is UIDAI's standard format: first 4 letters of your
name in CAPS + year of birth, e.g. `RAVI1990`.

Example output:

```
✅ VERIFIED by UIDAI
  signed by : ...CN=DS UNIQUE IDENTIFICATION AUTHORITY OF INDIA 05
  name      : Ravi Kumar
  dob       : 01-01-1990   gender: M
  aadhaar   : XXXXXX1234
```

Exit code is `0` when verified, `1` otherwise.

## Trust anchors

`uidai_certs/` contains UIDAI's **public** certificates, downloaded from
[uidai.gov.in](https://uidai.gov.in/) (the official "UIDAI Certificate Details"
page). These are public keys only — safe to redistribute. The tool tries each and
reports which one validated the signature.

## ⚠️ Privacy

Never commit real e-Aadhaar PDFs, photos, Aadhaar numbers, or the document
passwords to a repository. This tool takes them as runtime arguments precisely so
none of that has to live in the code. The `.gitignore` here blocks common
document/output files as a backstop, but treat any real Aadhaar data as sensitive
personal information.

## License

MIT — see [LICENSE](LICENSE).
