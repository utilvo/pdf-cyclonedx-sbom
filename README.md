# pdf-cyclonedx-sbom

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Standard: ECMA-424 CycloneDX 1.6](https://img.shields.io/badge/ECMA--424-CycloneDX%20v1.6%20SBOM%20%2B%20CBOM-0d9488)](https://cyclonedx.org/)

Zero-dependency **ECMA-424 CycloneDX v1.6 Software & Cryptography Bill of Materials (`SBOM` + `CBOM`)** generator, **BSI TR-03183-2 / US CISA 2026** validator, and **JSON-to-XML** serializer for ISO 32000 PDF artifacts (CLI, ESM Library, and zero-upload browser studio).

## Capabilities

1. **SBOM Authoring from ISO 32000 PDFs (`src/generators/pdfSbomCbomGenerator.js`):**
   - Computes cryptographic `SHA-256` root file digests (`Node crypto` / `Web Crypto API`).
   - Inventories `/Producer`, `/Creator`, and XMP `xmp:CreatorTool` toolchains (`iText`, `Apache PDFBox`, `LibreOffice`, `Ghostscript`, `Cairo`, `PDFium`, `Typst`, `WeasyPrint`, `ReportLab`, `pdf-lib`, `pdftex`) mapped to standardized **Package URLs (`purl`)**.
   - Extracts embedded TrueType / OpenType / CFF font binaries (`/BaseFont`, subset tags).
2. **Cryptography Bill of Materials (`CBOM` — CycloneDX v1.6 `cryptoProperties`):**
   - Parses `/Encrypt` security handlers (`AES-256-CBC` `/AESV3`, `AES-128-CBC` `/AESV2`, legacy `RC4-128`) and PKCS#7 / CAdES / PAdES `/Contents` ASN.1 DER OIDs (`SHA-256`, `SHA-384`, `SHA-512`, `SHA-1`, `MD5`, `RSA`, `ECDSA`) with **NIST Quantum Security Levels (`0`–`5`)**.
3. **Compliance & Post-Quantum Policy Analysis (`src/validators/cycloneDxValidator.js`):**
   - Audits CycloneDX v1.2–v1.7 JSON manifests against **ECMA-424**, **BSI TR-03183-2**, **US CISA 2026 minimum elements**, and **NIST IR 8547 / EU Cyber Resilience Act** deprecated-crypto rules.
4. **JSON-to-XML Format Transformation (`src/serializers/cycloneDxXmlSerializer.js`):**
   - Serializes CycloneDX v1.6 JSON (`application/vnd.cyclonedx+json`) to `http://cyclonedx.org/schema/bom/1.6` XML (`application/vnd.cyclonedx+xml`).

## CLI & Library Usage

```bash
# Generate a CycloneDX v1.6 SBOM + CBOM JSON from a PDF
npx pdf-cyclonedx-sbom generate signed-contract.pdf --out contract.cdx.json

# Generate directly in CycloneDX v1.6 XML format
npx pdf-cyclonedx-sbom generate signed-contract.pdf --format xml --out contract.cdx.xml

# Audit an existing CycloneDX JSON manifest against BSI TR-03183-2, CISA & CBOM crypto policy
npx pdf-cyclonedx-sbom validate contract.cdx.json

# Transform CycloneDX JSON to XML
npx pdf-cyclonedx-sbom to-xml contract.cdx.json --out contract.cdx.xml
```

## Maintainer

Developed and maintained by **Islam Ayoub** at the **Utilvo Security & Document Engineering Lab** ([utilvo.com](https://utilvo.com)).
- Live Zero-Upload Browser Studio: https://utilvo.github.io/pdf-cyclonedx-sbom/
- Companion Inspector: [Utilvo PDF Metadata & XMP Inspector](https://utilvo.com/pdf-tools/pdf-metadata-inspector)
