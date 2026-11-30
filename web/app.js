// SPDX-License-Identifier: MIT
import { generatePdfCycloneDxBom } from "../src/generators/pdfSbomCbomGenerator.js";
import { validateCycloneDxBom } from "../src/validators/cycloneDxValidator.js";
import { serializeCycloneDxToXml } from "../src/serializers/cycloneDxXmlSerializer.js";

let currentBom = null;
let currentXml = "";

function esc(s) {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

function downloadFile(content, filename, mime) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

function renderBomWorkspace(bom, sourceLabel) {
  currentBom = bom;
  currentXml = "";
  try {
    currentXml = serializeCycloneDxToXml(bom);
  } catch (_) {
    currentXml = "";
  }

  const report = validateCycloneDxBom(bom);
  document.getElementById("workspace").hidden = false;

  document.getElementById("kpi-spec").textContent = `CycloneDX ${report.specVersion || "1.6"}`;
  document.getElementById("kpi-score").textContent = `${report.score} / 100`;
  document.getElementById("kpi-components").textContent = String(report.softwareComponentCount);
  document.getElementById("kpi-crypto").textContent = String(report.cryptoAssetCount);
  document.getElementById("source-label").textContent = sourceLabel;

  // Render Components & CBOM Assets Table
  const comps = Array.isArray(bom.components) ? bom.components : [];
  const compTbody = document.getElementById("components-tbody");
  compTbody.innerHTML = comps.length
    ? comps
        .map((c) => {
          const cp = c.cryptoProperties;
          const alg = cp && cp.algorithmProperties;
          const identifier = cp
            ? `OID ${cp.oid || "n/a"} · ${alg ? `${alg.primitive || ""}-${alg.parameterSetIdentifier || ""} (NIST Q-Level ${alg.nistQuantumSecurityLevel ?? "?"})` : cp.assetType}`
            : c.purl || c["bom-ref"] || "—";
          const typeBadge = c.type === "cryptographic-asset" ? "warn" : "pass";
          return `
            <tr>
              <td><span class="badge ${typeBadge}">${esc(c.type)}</span></td>
              <td><strong>${esc(c.name)}</strong></td>
              <td>${esc(c.version || "—")}</td>
              <td><code>${esc(identifier)}</code></td>
            </tr>`;
        })
        .join("")
    : `<tr><td colspan="4">No components listed.</td></tr>`;

  // Render BSI TR-03183-2 / CISA / CBOM Policy Audit
  const findingsTbody = document.getElementById("findings-tbody");
  findingsTbody.innerHTML = report.findings
    .map(
      (f) => `
      <tr>
        <td><strong>${esc(f.id)}</strong></td>
        <td>${esc(f.detail)}</td>
        <td><span class="badge ${f.passed ? "pass" : "fail"}">${f.passed ? "PASS" : "FAIL"}</span></td>
      </tr>`
    )
    .join("");

  document.getElementById("bom-preview").textContent = JSON.stringify(bom, null, 2);
}

async function handleUploadedFile(file) {
  if (!file) return;
  const lower = file.name.toLowerCase();
  if (lower.endsWith(".pdf")) {
    const bytes = new Uint8Array(await file.arrayBuffer());
    const bom = await generatePdfCycloneDxBom(bytes, { fileName: file.name });
    renderBomWorkspace(bom, `Generated SBOM + CBOM from local PDF: ${file.name}`);
  } else {
    const text = await file.text();
    const parsed = JSON.parse(text);
    renderBomWorkspace(parsed, `Audited CycloneDX JSON BOM: ${file.name}`);
  }
}

function buildSamplePdfBytes(secure) {
  // DER OIDs: SHA-256 (0609608648016503040201) + RSA (06092a864886f70d010101) vs SHA-1 (06052b0e03021a)
  const raw = secure
    ? `%PDF-1.7
1 0 obj << /Type /Catalog /Pages 2 0 R /Metadata 6 0 R >> endobj
2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj
3 0 obj << /Type /Page /Parent 2 0 R >> endobj
4 0 obj << /Info << /Producer (iText 7.2.5) /Creator (LibreOffice 24.2) >> >> endobj
5 0 obj << /Type /Font /Subtype /TrueType /BaseFont /ABCDEF+LiberationSans-Regular >> endobj
6 0 obj << /Filter /Standard /V 5 /R 6 /Length 256 /CF << /StdCF << /CFM /AESV3 >> >> >> endobj
7 0 obj << /Type /Sig /Filter /Adobe.PPKLite /SubFilter /ETSI.CAdES.detached /Contents <3082010a060960864801650304020106092a864886f70d0101010000> >> endobj
%%EOF`
    : `%PDF-1.4
1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj
4 0 obj << /Info << /Producer (Ghostscript 9.50) >> >> endobj
5 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj
6 0 obj << /Filter /Standard /V 2 /R 3 /Length 128 >> endobj
7 0 obj << /Type /Sig /SubFilter /adbe.pkcs7.detached /Contents <3082010a06052b0e03021a06082a864886f70d02050000> >> endobj
%%EOF`;
  return new TextEncoder().encode(raw);
}

document.addEventListener("DOMContentLoaded", () => {
  const input = document.getElementById("file-input");
  const dropzone = document.getElementById("dropzone");

  document.getElementById("btn-browse").addEventListener("click", () => input.click());
  input.addEventListener("change", (e) => handleUploadedFile(e.target.files[0]));

  dropzone.addEventListener("dragover", (e) => {
    e.preventDefault();
    dropzone.classList.add("dragover");
  });
  dropzone.addEventListener("dragleave", () => dropzone.classList.remove("dragover"));
  dropzone.addEventListener("drop", (e) => {
    e.preventDefault();
    dropzone.classList.remove("dragover");
    if (e.dataTransfer.files && e.dataTransfer.files[0]) handleUploadedFile(e.dataTransfer.files[0]);
  });

  document.getElementById("btn-sample-pades").addEventListener("click", async () => {
    const bom = await generatePdfCycloneDxBom(buildSamplePdfBytes(true), {
      fileName: "signed-contract-pades-aes256.pdf",
    });
    renderBomWorkspace(bom, "Fixture: Signed PAdES PDF (iText 7.2.5 + AES-256-CBC + SHA-256/RSA)");
  });

  document.getElementById("btn-sample-legacy").addEventListener("click", async () => {
    const bom = await generatePdfCycloneDxBom(buildSamplePdfBytes(false), {
      fileName: "legacy-rc4-sha1-document.pdf",
    });
    renderBomWorkspace(bom, "Fixture: Legacy Encrypted PDF (Ghostscript 9.50 + Deprecated RC4-128 & SHA-1/MD5)");
  });

  document.getElementById("btn-show-json").addEventListener("click", () => {
    if (currentBom) document.getElementById("bom-preview").textContent = JSON.stringify(currentBom, null, 2);
  });
  document.getElementById("btn-show-xml").addEventListener("click", () => {
    if (currentXml) document.getElementById("bom-preview").textContent = currentXml;
  });
  document.getElementById("btn-dl-json").addEventListener("click", () => {
    if (currentBom) {
      downloadFile(JSON.stringify(currentBom, null, 2), "document.cdx.json", "application/vnd.cyclonedx+json");
    }
  });
  document.getElementById("btn-dl-xml").addEventListener("click", () => {
    if (currentXml) {
      downloadFile(currentXml, "document.cdx.xml", "application/vnd.cyclonedx+xml");
    }
  });

  // Auto-load compliant PAdES fixture on initial open so reviewers see immediate SBOM+CBOM output
  document.getElementById("btn-sample-pades").click();
});
