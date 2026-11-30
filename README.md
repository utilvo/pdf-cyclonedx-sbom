# pdf-cyclonedx-sbom

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Standard: ECMA-424 CycloneDX 1.6](https://img.shields.io/badge/ECMA--424-CycloneDX%20v1.6%20SBOM%20%2B%20CBOM-0d9488)](https://cyclonedx.org/)
[![npm version](https://img.shields.io/npm/v/pdf-cyclonedx-sbom.svg)](https://www.npmjs.com/package/pdf-cyclonedx-sbom)

Zero-dependency **ECMA-424 CycloneDX v1.6 Software & Cryptography Bill of Materials (`SBOM` + `CBOM`)** generator, **BSI TR-03183-2 / US CISA 2026** compliance validator, and **JSON-to-XML** serializer for ISO 32000 PDF artifacts.

---

## Overview & Use Cases

Enterprise and public-sector workflows exchange signed and encrypted PDF documents (`PAdES`, `PKCS#7`, `CAdES`) produced by heterogeneous rendering libraries (`iText`, `Apache PDFBox`, `Ghostscript`, `LibreOffice`, `PDFium`, `Cairo`, `Typst`, `WeasyPrint`, `wkhtmltopdf`). Under the **EU Cyber Resilience Act (CRA)**, **BSI TR-03183-2**, **US CISA SBOM minimum elements**, and **NIST IR 8547 post-quantum cryptography transition guidelines**, security teams need visibility into both:

1. **Document Producer Supply Chain (`SBOM`):** Which upstream library versions (`purl`) and embedded binary font/ICC assets were used to construct the artifact.
2. **Cryptographic Inventory (`CBOM`):** Which symmetric encryption ciphers (`AES-256-CBC` vs. deprecated `RC4-128`) and digital signature algorithms (`SHA-256` / `SHA-512` vs. weak `SHA-1` / `MD5`, and quantum-vulnerable `RSA` / `ECDSA`) protect the document.

`pdf-cyclonedx-sbom` operates entirely in memory (`Uint8Array` + Web Crypto / Node `crypto`) with **zero runtime npm dependencies**.

---

## Installation

```bash
npm install pdf-cyclonedx-sbom
```

Or run directly via `npx`:

```bash
npx pdf-cyclonedx-sbom --help
```

---

## ISO 32000 PDF → CycloneDX v1.6 SBOM & CBOM Mapping

| PDF Binary Structure | CycloneDX v1.6 Representation |
| :--- | :--- |
| Full PDF byte stream (`%PDF-1.x` / `%PDF-2.0`) | `metadata.component` (`type: "file"`, `SHA-256` hash, version & active `/JavaScript` flag) |
| `/Info` (`/Producer`, `/Creator`) & XMP `xmp:CreatorTool` | `components[]` (`type: "library" \| "application"`) mapped to standardized Package URLs (`pkg:maven/...`, `pkg:pypi/...`, `pkg:cargo/...`, `pkg:npm/...`) |
| `/Type /Font` (`/BaseFont`, subset prefix `ABCDEF+...`) | `components[]` (`type: "data"`, `cdx:pdf:assetCategory = "font"`, `cdx:pdf:subsetEmbedded`) |
| `/Encrypt` (`/V 5` `/AESV3`, `/V 4` `/AESV2`, `/V 1..2` `RC4`) | `components[]` (`type: "cryptographic-asset"`, `cryptoProperties.algorithmProperties` + OID `2.16.840.1.101.3.4.1.42` + `nistQuantumSecurityLevel`) |
| `/Type /Sig` PKCS#7 / CAdES `/Contents <...>` ASN.1 DER OIDs | `components[]` (`type: "cryptographic-asset"`) for `SHA-256`, `SHA-384`, `SHA-512`, `SHA-1`, `MD5`, `RSA`, and `ECDSA` |

---

## Programmatic API Usage (Node.js >= 18 & Browser ESM)

```javascript
import fs from "node:fs";
import {
  generatePdfCycloneDxBom,
  validateCycloneDxBom,
  serializeCycloneDxToXml,
} from "pdf-cyclonedx-sbom";

// 1. Generate a CycloneDX v1.6 SBOM + CBOM JSON object from PDF bytes
const pdfBytes = new Uint8Array(fs.readFileSync("signed-contract.pdf"));
const bom = await generatePdfCycloneDxBom(pdfBytes, {
  fileName: "signed-contract.pdf",
});

// 2. Audit against ECMA-424, BSI TR-03183-2, CISA 2026 & CBOM post-quantum crypto policy
const report = validateCycloneDxBom(bom);
console.log(report.validFormat, report.score, report.deprecatedCrypto);

// 3. Transform CycloneDX v1.6 JSON into ECMA-424 CycloneDX v1.6 XML
const xml = serializeCycloneDxToXml(bom);
fs.writeFileSync("signed-contract.cdx.xml", xml, "utf8");
```

### Example Generated CBOM Cryptographic Component (`CycloneDX v1.6`)

```json
{
  "type": "cryptographic-asset",
  "bom-ref": "crypto-pdf-aes-256-cbc",
  "name": "AES-256-CBC",
  "cryptoProperties": {
    "assetType": "algorithm",
    "oid": "2.16.840.1.101.3.4.1.42",
    "algorithmProperties": {
      "primitive": "block-cipher",
      "parameterSetIdentifier": "256",
      "mode": "cbc",
      "nistQuantumSecurityLevel": 5
    }
  },
  "properties": [
    {
      "name": "cdx:pdf:cryptoContext",
      "value": "document-encryption"
    }
  ]
}
```

---

## CLI Usage

```bash
# Generate a CycloneDX v1.6 SBOM + CBOM in JSON format
npx pdf-cyclonedx-sbom generate document.pdf --out document.cdx.json

# Generate directly in CycloneDX v1.6 XML format
npx pdf-cyclonedx-sbom generate document.pdf --format xml --out document.cdx.xml

# Validate any CycloneDX v1.2–v1.7 JSON BOM against BSI TR-03183-2, CISA & CBOM crypto rules
npx pdf-cyclonedx-sbom validate document.cdx.json

# Convert an existing CycloneDX JSON BOM into CycloneDX v1.6 XML
npx pdf-cyclonedx-sbom to-xml document.cdx.json --out document.cdx.xml
```

---

## Testing

```bash
npm test
```

---

## License & Maintainer

Released under the [MIT License](./LICENSE). Maintained by Islam Ayoub ([Utilvo](https://utilvo.com)).
- Interactive Browser Studio: https://utilvo.github.io/pdf-cyclonedx-sbom/
