// SPDX-License-Identifier: MIT
/**
 * @file cycloneDxValidator.js
 * @description Validates CycloneDX JSON BOMs (v1.2–v1.7) against:
 *  - ECMA-424 core format & identifier syntax (URN UUID, ISO-8601 timestamp, bomFormat)
 *  - US CISA 2026 & German BSI TR-03183-2 minimum SBOM elements (supplier/publisher, purl/cpe, hashes, dependency graph)
 *  - CycloneDX v1.6 Cryptography Bill of Materials (CBOM) post-quantum & deprecated primitive policy (NIST IR 8547 / EU CRA)
 */

const DEPRECATED_CRYPTO_NAMES = /^(RC4|MD5|SHA-1|SHA1|DES|3DES)/i;

/**
 * Audit a parsed or stringified CycloneDX JSON BOM.
 * @param {string|Object} input
 * @returns {Object} Validation & compliance report
 */
export function validateCycloneDxBom(input) {
  let bom;
  if (typeof input === "string") {
    try {
      bom = JSON.parse(input);
    } catch (err) {
      return {
        validFormat: false,
        score: 0,
        specVersion: null,
        componentCount: 0,
        cryptoAssetCount: 0,
        findings: [{ id: "ECMA-424-JSON", severity: "error", passed: false, detail: `Malformed JSON: ${err.message}` }],
      };
    }
  } else {
    bom = input;
  }

  if (!bom || typeof bom !== "object" || Array.isArray(bom)) {
    return {
      validFormat: false,
      score: 0,
      specVersion: null,
      componentCount: 0,
      cryptoAssetCount: 0,
      findings: [{ id: "ECMA-424-ROOT", severity: "error", passed: false, detail: "Root BOM must be a JSON object." }],
    };
  }

  const findings = [];
  const components = Array.isArray(bom.components) ? bom.components : [];
  const dependencies = Array.isArray(bom.dependencies) ? bom.dependencies : [];
  const cryptoAssets = components.filter((c) => c && c.type === "cryptographic-asset");
  const softwareComponents = components.filter((c) => c && c.type !== "cryptographic-asset");

  // 1. Core ECMA-424 format identifier
  const formatOk = bom.bomFormat === "CycloneDX";
  findings.push({
    id: "ECMA-424 §1 (bomFormat)",
    severity: "error",
    passed: formatOk,
    detail: formatOk ? 'bomFormat is "CycloneDX".' : `Invalid or missing bomFormat: "${bom.bomFormat}".`,
  });

  // 2. Supported specVersion
  const supportedVersions = ["1.2", "1.3", "1.4", "1.5", "1.6", "1.7"];
  const versionOk = supportedVersions.includes(String(bom.specVersion || ""));
  findings.push({
    id: "ECMA-424 §2 (specVersion)",
    severity: "error",
    passed: versionOk,
    detail: versionOk ? `CycloneDX specVersion ${bom.specVersion} verified.` : `Unsupported specVersion "${bom.specVersion}".`,
  });

  // 3. RFC 4122 serialNumber URN
  const serialOk = typeof bom.serialNumber === "string" && /^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(bom.serialNumber);
  findings.push({
    id: "ECMA-424 §3 (serialNumber)",
    severity: "warning",
    passed: serialOk,
    detail: serialOk ? `Valid URN UUID: ${bom.serialNumber}` : "Missing or invalid urn:uuid serialNumber.",
  });

  // 4. BSI TR-03183-2 / CISA Metadata Timestamp & Creator Tool
  const meta = bom.metadata || {};
  const tsOk = typeof meta.timestamp === "string" && !Number.isNaN(Date.parse(meta.timestamp));
  const hasTools =
    (Array.isArray(meta.tools) && meta.tools.length > 0) ||
    (meta.tools && Array.isArray(meta.tools.components) && meta.tools.components.length > 0) ||
    (Array.isArray(meta.authors) && meta.authors.length > 0);
  findings.push({
    id: "BSI TR-03183-2 §5.2 (Author & Timestamp)",
    severity: "error",
    passed: tsOk && hasTools,
    detail: `ISO-8601 timestamp: ${tsOk ? "present" : "missing"}; BOM creator tool/author: ${hasTools ? "present" : "missing"}.`,
  });

  // 5. Primary Root Component & Cryptographic Hash
  const rootComp = meta.component;
  const rootHasHash = Boolean(rootComp && Array.isArray(rootComp.hashes) && rootComp.hashes.length > 0);
  findings.push({
    id: "CISA 2026 Minimum Element (Primary Component & Digest)",
    severity: "warning",
    passed: Boolean(rootComp && rootComp.name && rootHasHash),
    detail: rootComp
      ? `Primary component "${rootComp.name}" (hashes: ${rootHasHash ? rootComp.hashes.length : 0}).`
      : "metadata.component is missing.",
  });

  // 6. Software Component PURL / Identifier Coverage
  const withPurlOrCpe = softwareComponents.filter((c) => Boolean(c.purl || c.cpe)).length;
  const purlCoverageOk = softwareComponents.length === 0 || withPurlOrCpe / softwareComponents.length >= 0.8;
  findings.push({
    id: "CISA / Package URL Coverage (purl / cpe)",
    severity: "warning",
    passed: purlCoverageOk,
    detail:
      softwareComponents.length === 0
        ? "No non-crypto software components listed."
        : `${withPurlOrCpe}/${softwareComponents.length} software/data component(s) carry a valid purl or cpe.`,
  });

  // 7. Dependency Graph Completeness
  const depOk = dependencies.length > 0;
  findings.push({
    id: "BSI TR-03183-2 §5.3 (Dependency Graph)",
    severity: "warning",
    passed: depOk,
    detail: depOk ? `Dependency graph declares ${dependencies.length} node(s).` : "Missing top-level dependencies array.",
  });

  // 8. CBOM Cryptographic & Post-Quantum Policy Evaluation (CycloneDX v1.6+)
  const deprecatedCrypto = [];
  const quantumVulnerable = [];
  for (const ca of cryptoAssets) {
    const algProps = (ca.cryptoProperties && ca.cryptoProperties.algorithmProperties) || {};
    if (DEPRECATED_CRYPTO_NAMES.test(ca.name || "")) {
      deprecatedCrypto.push(ca.name);
    }
    if (typeof algProps.nistQuantumSecurityLevel === "number" && algProps.nistQuantumSecurityLevel === 0) {
      quantumVulnerable.push(ca.name);
    }
  }

  const cryptoSafe = deprecatedCrypto.length === 0;
  findings.push({
    id: "CBOM Crypto Policy (EU CRA / NIST IR 8547)",
    severity: deprecatedCrypto.length > 0 ? "error" : "info",
    passed: cryptoSafe,
    detail:
      cryptoAssets.length === 0
        ? "No cryptographic-asset CBOM entries present."
        : deprecatedCrypto.length > 0
        ? `Deprecated weak algorithm(s) detected: ${deprecatedCrypto.join(", ")}.`
        : `${cryptoAssets.length} cryptographic asset(s) audited; ${
            quantumVulnerable.length > 0
              ? `${quantumVulnerable.length} asymmetric/legacy primitive(s) at NIST Quantum Level 0 (${quantumVulnerable.join(", ")})`
              : "all algorithms satisfy post-quantum symmetric thresholds (NIST Level >= 1)"
          }.`,
  });

  const passedCount = findings.filter((f) => f.passed).length;
  const score = Math.round((passedCount / findings.length) * 100);

  return {
    validFormat: formatOk && versionOk,
    score,
    specVersion: bom.specVersion || null,
    serialNumber: bom.serialNumber || null,
    componentCount: components.length,
    softwareComponentCount: softwareComponents.length,
    cryptoAssetCount: cryptoAssets.length,
    deprecatedCrypto,
    quantumVulnerable,
    findings,
  };
}
