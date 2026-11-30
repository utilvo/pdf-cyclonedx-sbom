// SPDX-License-Identifier: MIT
import test from "node:test";
import assert from "node:assert/strict";

import { generatePdfCycloneDxBom } from "../src/generators/pdfSbomCbomGenerator.js";
import { validateCycloneDxBom } from "../src/validators/cycloneDxValidator.js";
import { serializeCycloneDxToXml } from "../src/serializers/cycloneDxXmlSerializer.js";

test("Generates valid CycloneDX v1.6 SBOM + CBOM from signed AES-256 PAdES PDF", async () => {
  const raw = `%PDF-1.7
1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj
4 0 obj << /Info << /Producer (iText 7.2.5) /Creator (LibreOffice 24.2) >> >> endobj
5 0 obj << /Type /Font /Subtype /TrueType /BaseFont /ABCDEF+LiberationSans-Regular >> endobj
6 0 obj << /Filter /Standard /V 5 /R 6 /Length 256 /CF << /StdCF << /CFM /AESV3 >> >> >> endobj
7 0 obj << /Type /Sig /SubFilter /ETSI.CAdES.detached /Contents <3082010a060960864801650304020106092a864886f70d0101010000> >> endobj
%%EOF`;

  const bom = await generatePdfCycloneDxBom(new TextEncoder().encode(raw), {
    fileName: "contract.pdf",
  });

  assert.equal(bom.bomFormat, "CycloneDX");
  assert.equal(bom.specVersion, "1.6");
  assert.match(bom.serialNumber, /^urn:uuid:[0-9a-f-]{36}$/i);
  assert.equal(bom.metadata.component.hashes[0].alg, "SHA-256");
  assert.equal(bom.metadata.component.hashes[0].content.length, 64);

  const purls = bom.components.map((c) => c.purl).filter(Boolean);
  assert.ok(purls.includes("pkg:maven/com.itextpdf/itext7-core@7.2.5"));
  assert.ok(purls.includes("pkg:generic/libreoffice@24.2"));

  const cryptoNames = bom.components
    .filter((c) => c.type === "cryptographic-asset")
    .map((c) => c.name);
  assert.ok(cryptoNames.includes("AES-256-CBC"));
  assert.ok(cryptoNames.includes("SHA-256"));
  assert.ok(cryptoNames.includes("RSA"));

  const audit = validateCycloneDxBom(bom);
  assert.equal(audit.validFormat, true);
  assert.equal(audit.score, 100);
});

test("Flags deprecated RC4-128, SHA-1, and MD5 primitives in CBOM policy audit", async () => {
  const legacyPdf = `%PDF-1.4
1 0 obj << /Type /Catalog >> endobj
4 0 obj << /Info << /Producer (Ghostscript 9.50) >> >> endobj
6 0 obj << /Filter /Standard /V 2 /R 3 /Length 128 >> endobj
7 0 obj << /Type /Sig /SubFilter /adbe.pkcs7.detached /Contents <3082010a06052b0e03021a06082a864886f70d02050000> >> endobj
%%EOF`;

  const bom = await generatePdfCycloneDxBom(new TextEncoder().encode(legacyPdf), {
    fileName: "legacy.pdf",
  });
  const audit = validateCycloneDxBom(bom);
  assert.equal(audit.validFormat, true);
  assert.ok(audit.deprecatedCrypto.includes("RC4-128"));
  assert.ok(audit.deprecatedCrypto.includes("SHA-1"));
  assert.ok(audit.deprecatedCrypto.includes("MD5"));
  assert.ok(audit.score < 100);
});

test("Serializes CycloneDX v1.6 JSON BOM with cryptoProperties into well-formed XML", async () => {
  const pdf = `%PDF-1.7
1 0 obj << /Info << /Producer (Typst 0.15.1) >> /Filter /Standard /V 5 >> endobj
%%EOF`;
  const bom = await generatePdfCycloneDxBom(new TextEncoder().encode(pdf), {
    fileName: "paper.pdf",
  });
  const xml = serializeCycloneDxToXml(bom);
  assert.ok(xml.startsWith('<?xml version="1.0" encoding="UTF-8"?>'));
  assert.ok(xml.includes('xmlns="http://cyclonedx.org/schema/bom/1.6"'));
  assert.ok(xml.includes("<purl>pkg:cargo/typst@0.15.1</purl>"));
  assert.ok(xml.includes("<cryptoProperties>"));
  assert.ok(xml.includes("<oid>2.16.840.1.101.3.4.1.42</oid>"));
});
