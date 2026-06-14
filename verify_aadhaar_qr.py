#!/usr/bin/env python3
"""
In-house UIDAI Secure QR verifier — the "Adobe green tick", computed by our own code.

Pipeline (all local, no Adobe, no upload):
  1. Render the e-Aadhaar PDF page via macOS Quartz (CoreGraphics). Quartz is a
     tolerant parser like Adobe's: it opens the encrypted, structurally-malformed
     UIDAI PDFs that poppler / qpdf / pyhanko all choke on, and unlocks them with
     the document password.
  2. Decode the Secure QR with macOS Vision/CoreImage (CIDetector). NOTE: zbar
     misreads these dense QRs deterministically — Vision reads them correctly.
  3. gzip-decompress the payload. Layout: [0xFF-delimited text fields][photo JP2]
     followed by a trailing 256-byte RSA signature.
  4. Verify the RSA-SHA256 signature over (payload minus last 256 bytes) against
     UIDAI's official published public certificate (scripts/uidai_certs/*.cer).

Exit 0 + JSON on success; exit 1 on any failure (no signature => not verified).

Usage:
  verify_aadhaar_qr.py <pdf> [--password PW] [--json]
"""
import sys, os, gzip, json, argparse, subprocess, tempfile

sys.set_int_max_str_digits(100000)

CERT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "uidai_certs")

# Secure QR V2+ field order (after the version + email/mobile indicator)
FIELD_NAMES = [
    "reference_id", "name", "dob", "gender", "care_of", "district", "landmark",
    "house", "location", "pincode", "post_office", "state", "street",
    "sub_district", "vtc", "aadhaar_last4",
]


def render_pdf_to_png(pdf_path, password, dpi_scale=4.0):
    """Render page 1 to a PNG via Quartz; returns the temp PNG path."""
    import Quartz
    from Quartz import (
        CGPDFDocumentCreateWithURL, CGPDFDocumentUnlockWithPassword,
        CGPDFDocumentGetNumberOfPages, CGPDFDocumentGetPage, CGPDFPageGetBoxRect,
        kCGPDFCropBox, CGColorSpaceCreateDeviceRGB, CGBitmapContextCreate,
        CGContextDrawPDFPage, CGBitmapContextCreateImage, CGContextScaleCTM,
        CGContextSetRGBFillColor, CGContextFillRect, CGImageDestinationCreateWithURL,
        CGImageDestinationAddImage, CGImageDestinationFinalize,
    )
    import Quartz.CoreGraphics as CG
    from CoreFoundation import CFURLCreateFromFileSystemRepresentation, kCFAllocatorDefault

    fb = pdf_path.encode()
    url = CFURLCreateFromFileSystemRepresentation(kCFAllocatorDefault, fb, len(fb), False)
    doc = CGPDFDocumentCreateWithURL(url)
    if doc is None:
        raise RuntimeError("Quartz could not open the PDF")
    if password:
        CGPDFDocumentUnlockWithPassword(doc, password.encode())
    if CGPDFDocumentGetNumberOfPages(doc) < 1:
        raise RuntimeError("PDF still locked / no pages (wrong password?)")
    page = CGPDFDocumentGetPage(doc, 1)
    r = CGPDFPageGetBoxRect(page, kCGPDFCropBox)
    W, H = int(r.size.width * dpi_scale), int(r.size.height * dpi_scale)
    cs = CGColorSpaceCreateDeviceRGB()
    ctx = CGBitmapContextCreate(None, W, H, 8, 0, cs, CG.kCGImageAlphaPremultipliedLast)
    CGContextSetRGBFillColor(ctx, 1, 1, 1, 1)
    CGContextFillRect(ctx, ((0, 0), (W, H)))
    CGContextScaleCTM(ctx, dpi_scale, dpi_scale)
    CGContextDrawPDFPage(ctx, page)
    img = CGBitmapContextCreateImage(ctx)
    out = tempfile.mktemp(suffix=".png")
    ob = out.encode()
    ourl = CFURLCreateFromFileSystemRepresentation(kCFAllocatorDefault, ob, len(ob), False)
    dest = CGImageDestinationCreateWithURL(ourl, "public.png", 1, None)
    CGImageDestinationAddImage(dest, img, None)
    CGImageDestinationFinalize(dest)
    return out


def decode_qr(png_path):
    """Decode the Secure QR numeric string via macOS Vision/CoreImage."""
    from Quartz import CIImage, CIDetector
    from CoreFoundation import CFURLCreateFromFileSystemRepresentation, kCFAllocatorDefault
    pb = png_path.encode()
    url = CFURLCreateFromFileSystemRepresentation(kCFAllocatorDefault, pb, len(pb), False)
    ci = CIImage.imageWithContentsOfURL_(url)
    det = CIDetector.detectorOfType_context_options_(
        "CIDetectorTypeQRCode", None, {"CIDetectorAccuracy": "CIDetectorAccuracyHigh"})
    feats = det.featuresInImage_(ci)
    if not feats:
        raise RuntimeError("No QR code detected on page")
    msg = feats[0].messageString()
    if not msg:
        raise RuntimeError("QR decoded but empty")
    return msg.strip()


def parse_secure_qr(numeric):
    """numeric string -> (signed_bytes, signature_bytes, fields dict)."""
    if not numeric.isdigit():
        raise RuntimeError("QR payload is not a Secure-QR numeric string")
    n = int(numeric)
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    data = gzip.decompress(raw)               # must be gzip; raises if not
    signed, signature = data[:-256], data[-256:]
    # Text fields are 0xFF-delimited at the head, before the JP2 photo.
    segs = signed.split(b"\xff")
    version = segs[0].decode("latin-1", "replace")
    # segs[1] = email/mobile presence indicator; demographic fields start at segs[2]
    vals = []
    for seg in segs[2:2 + len(FIELD_NAMES)]:
        try:
            vals.append(seg.decode("utf-8"))
        except UnicodeDecodeError:
            vals.append(seg.decode("latin-1", "replace"))
    fields = {"version": version}
    fields.update(dict(zip(FIELD_NAMES, vals)))
    return signed, signature, fields


def verify_signature(signed, signature):
    """Try each bundled UIDAI cert via openssl; return matching cert subject or None."""
    with tempfile.TemporaryDirectory() as td:
        sp, gp = os.path.join(td, "signed.bin"), os.path.join(td, "sig.bin")
        open(sp, "wb").write(signed)
        open(gp, "wb").write(signature)
        for cer in sorted(os.listdir(CERT_DIR)):
            if not cer.endswith(".cer"):
                continue
            path = os.path.join(CERT_DIR, cer)
            pub = os.path.join(td, "pub.pem")
            ok = False
            for fmt in ("DER", "PEM"):
                if subprocess.run(["openssl", "x509", "-inform", fmt, "-in", path,
                                   "-pubkey", "-noout"], stdout=open(pub, "wb"),
                                  stderr=subprocess.DEVNULL).returncode == 0:
                    ok = True
                    break
            if not ok:
                continue
            r = subprocess.run(["openssl", "dgst", "-sha256", "-verify", pub,
                                "-signature", gp, sp],
                               capture_output=True, text=True)
            if r.returncode == 0 and "Verified OK" in r.stdout:
                subj = subprocess.run(["openssl", "x509", "-inform", "DER", "-in", path,
                                       "-noout", "-subject"], capture_output=True,
                                      text=True).stdout.strip() or cer
                return cer, subj
    return None, None


def verify(pdf_path, password=None):
    png = render_pdf_to_png(pdf_path, password)
    try:
        numeric = decode_qr(png)
    finally:
        try: os.remove(png)
        except OSError: pass
    signed, signature, fields = parse_secure_qr(numeric)
    cer, subj = verify_signature(signed, signature)
    return {
        "verified": cer is not None,
        "signer_cert": cer,
        "signer_subject": subj,
        "fields": fields,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("pdf")
    ap.add_argument("--password", default=None)
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    try:
        res = verify(a.pdf, a.password)
    except Exception as e:
        if a.json:
            print(json.dumps({"verified": False, "error": str(e)}))
        else:
            print(f"❌ FAILED: {e}")
        sys.exit(1)
    if a.json:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    else:
        f = res["fields"]
        mark = "✅ VERIFIED by UIDAI" if res["verified"] else "❌ NOT VERIFIED"
        print(mark)
        print(f"  signed by : {res['signer_subject']}")
        print(f"  name      : {f.get('name')}")
        print(f"  dob       : {f.get('dob')}   gender: {f.get('gender')}")
        print(f"  aadhaar   : {f.get('aadhaar_last4')}")
        print(f"  ref id    : {f.get('reference_id')}")
    sys.exit(0 if res["verified"] else 1)


if __name__ == "__main__":
    main()
