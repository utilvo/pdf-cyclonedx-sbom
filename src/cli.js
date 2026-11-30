#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/**
 * @file cli.js
 * @description CLI for generating ECMA-424 CycloneDX v1.6 SBOM + CBOM manifests
 * from ISO 32000 PDF documents, validating CycloneDX JSON BOMs against BSI TR-03183-2 / CISA,
 * and transforming CycloneDX JSON to XML.
 */

import fs from "node:fs";
import path from "node:path";
import { generatePdfCycloneDxBom } from "./generators/pdfSbomCbomGenerator.js";
import { validateCycloneDxBom } from "./validators/cycloneDxValidator.js";
import { serializeCycloneDxToXml } from "./serializers/cycloneDxXmlSerializer.js";

function usage() {
  console.log(`
pdf-cyclonedx-sbom v1.0.0 — OWASP CycloneDX v1.6 SBOM & CBOM Document Toolkit

Usage:
  pdf-cyclonedx-sbom generate <file.pdf> [--format json|xml] [--out <output-file>]
  pdf-cyclonedx-sbom validate <bom.cdx.json>
  pdf-cyclonedx-sbom to-xml <bom.cdx.json> [--out <bom.cdx.xml>]
`);
}

async function main() {
  const [, , cmd, target, ...rest] = process.argv;
  if (!cmd || !target) {
    usage();
    process.exit(cmd ? 1 : 0);
  }

  const fullPath = path.resolve(target);
  if (cmd === "generate") {
    const fmtIdx = rest.indexOf("--format");
    const fmt = fmtIdx !== -1 ? rest[fmtIdx + 1] : "json";
    const outIdx = rest.indexOf("--out");
    const outFile = outIdx !== -1 ? rest[outIdx + 1] : null;

    const bytes = new Uint8Array(fs.readFileSync(fullPath));
    const bom = await generatePdfCycloneDxBom(bytes, { fileName: path.basename(fullPath) });
    const output = fmt === "xml" ? serializeCycloneDxToXml(bom) : JSON.stringify(bom, null, 2);

    if (outFile) {
      fs.writeFileSync(path.resolve(outFile), output, "utf8");
      console.log(`Wrote CycloneDX v1.6 ${fmt.toUpperCase()} (${bom.components.length} components) -> ${outFile}`);
    } else {
      console.log(output);
    }
  } else if (cmd === "validate") {
    const raw = fs.readFileSync(fullPath, "utf8");
    const report = validateCycloneDxBom(raw);
    console.log(`=== CycloneDX BOM Compliance Audit: ${path.basename(fullPath)} ===`);
    console.log(`Valid ECMA-424 Format: ${report.validFormat} | Score: ${report.score}/100 | specVersion: ${report.specVersion}`);
    console.log(`Components: ${report.componentCount} (Software/Data: ${report.softwareComponentCount}, CBOM Crypto: ${report.cryptoAssetCount})`);
    for (const f of report.findings) {
      console.log(`  [${f.passed ? "PASS" : "FAIL"}] ${f.id}: ${f.detail}`);
    }
    if (!report.validFormat) process.exit(1);
  } else if (cmd === "to-xml") {
    const raw = JSON.parse(fs.readFileSync(fullPath, "utf8"));
    const xml = serializeCycloneDxToXml(raw);
    const outIdx = rest.indexOf("--out");
    if (outIdx !== -1 && rest[outIdx + 1]) {
      fs.writeFileSync(path.resolve(rest[outIdx + 1]), xml, "utf8");
      console.log(`Converted CycloneDX JSON -> XML: ${rest[outIdx + 1]}`);
    } else {
      console.log(xml);
    }
  } else {
    usage();
    process.exit(1);
  }
}

main().catch((err) => {
  console.error("Error:", err.message);
  process.exit(1);
});
