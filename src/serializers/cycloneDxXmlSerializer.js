// SPDX-License-Identifier: MIT
/**
 * @file cycloneDxXmlSerializer.js
 * @description Converts CycloneDX v1.6 JSON BOM objects into well-formed
 * ECMA-424 CycloneDX v1.6 XML (`http://cyclonedx.org/schema/bom/1.6`).
 */

function escXml(val) {
  return String(val ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

function serializeProperties(props, indent) {
  if (!Array.isArray(props) || props.length === 0) return "";
  const lines = [`${indent}<properties>`];
  for (const p of props) {
    lines.push(`${indent}  <property name="${escXml(p.name)}">${escXml(p.value)}</property>`);
  }
  lines.push(`${indent}</properties>`);
  return lines.join("\n");
}

function serializeComponent(comp, indent = "    ") {
  const refAttr = comp["bom-ref"] ? ` bom-ref="${escXml(comp["bom-ref"])}"` : "";
  const lines = [`${indent}<component type="${escXml(comp.type || "library")}"${refAttr}>`];
  if (comp.publisher) lines.push(`${indent}  <publisher>${escXml(comp.publisher)}</publisher>`);
  lines.push(`${indent}  <name>${escXml(comp.name)}</name>`);
  if (comp.version) lines.push(`${indent}  <version>${escXml(comp.version)}</version>`);

  if (Array.isArray(comp.hashes) && comp.hashes.length > 0) {
    lines.push(`${indent}  <hashes>`);
    for (const h of comp.hashes) {
      lines.push(`${indent}    <hash alg="${escXml(h.alg)}">${escXml(h.content)}</hash>`);
    }
    lines.push(`${indent}  </hashes>`);
  }

  if (comp.purl) lines.push(`${indent}  <purl>${escXml(comp.purl)}</purl>`);

  if (comp.cryptoProperties) {
    const cp = comp.cryptoProperties;
    lines.push(`${indent}  <cryptoProperties>`);
    lines.push(`${indent}    <assetType>${escXml(cp.assetType)}</assetType>`);
    if (cp.algorithmProperties) {
      const ap = cp.algorithmProperties;
      lines.push(`${indent}    <algorithmProperties>`);
      if (ap.primitive) lines.push(`${indent}      <primitive>${escXml(ap.primitive)}</primitive>`);
      if (ap.parameterSetIdentifier) {
        lines.push(`${indent}      <parameterSetIdentifier>${escXml(ap.parameterSetIdentifier)}</parameterSetIdentifier>`);
      }
      if (ap.mode) lines.push(`${indent}      <mode>${escXml(ap.mode)}</mode>`);
      if (typeof ap.nistQuantumSecurityLevel === "number") {
        lines.push(`${indent}      <nistQuantumSecurityLevel>${ap.nistQuantumSecurityLevel}</nistQuantumSecurityLevel>`);
      }
      lines.push(`${indent}    </algorithmProperties>`);
    }
    if (cp.oid) lines.push(`${indent}    <oid>${escXml(cp.oid)}</oid>`);
    lines.push(`${indent}  </cryptoProperties>`);
  }

  const propsXml = serializeProperties(comp.properties, `${indent}  `);
  if (propsXml) lines.push(propsXml);

  lines.push(`${indent}</component>`);
  return lines.join("\n");
}

/**
 * Serialize a CycloneDX v1.6 JSON BOM into CycloneDX v1.6 XML format.
 * @param {Object} bom
 * @returns {string}
 */
export function serializeCycloneDxToXml(bom) {
  if (!bom || bom.bomFormat !== "CycloneDX") {
    throw new Error("Expected a valid CycloneDX JSON BOM object.");
  }

  const version = bom.version || 1;
  const serialAttr = bom.serialNumber ? ` serialNumber="${escXml(bom.serialNumber)}"` : "";
  const lines = [
    `<?xml version="1.0" encoding="UTF-8"?>`,
    `<bom xmlns="http://cyclonedx.org/schema/bom/1.6"${serialAttr} version="${escXml(version)}">`,
  ];

  if (bom.metadata) {
    lines.push(`  <metadata>`);
    if (bom.metadata.timestamp) {
      lines.push(`    <timestamp>${escXml(bom.metadata.timestamp)}</timestamp>`);
    }
    if (bom.metadata.tools && Array.isArray(bom.metadata.tools.components)) {
      lines.push(`    <tools>`);
      lines.push(`      <components>`);
      for (const tc of bom.metadata.tools.components) {
        lines.push(serializeComponent(tc, "        "));
      }
      lines.push(`      </components>`);
      lines.push(`    </tools>`);
    }
    if (bom.metadata.component) {
      lines.push(serializeComponent(bom.metadata.component, "    "));
    }
    lines.push(`  </metadata>`);
  }

  if (Array.isArray(bom.components) && bom.components.length > 0) {
    lines.push(`  <components>`);
    for (const c of bom.components) {
      lines.push(serializeComponent(c, "    "));
    }
    lines.push(`  </components>`);
  }

  if (Array.isArray(bom.dependencies) && bom.dependencies.length > 0) {
    lines.push(`  <dependencies>`);
    for (const dep of bom.dependencies) {
      const children = Array.isArray(dep.dependsOn) ? dep.dependsOn : [];
      if (children.length === 0) {
        lines.push(`    <dependency ref="${escXml(dep.ref)}"/>`);
      } else {
        lines.push(`    <dependency ref="${escXml(dep.ref)}">`);
        for (const child of children) {
          lines.push(`      <dependency ref="${escXml(child)}"/>`);
        }
        lines.push(`    </dependency>`);
      }
    }
    lines.push(`  </dependencies>`);
  }

  lines.push(`</bom>`);
  return lines.join("\n") + "\n";
}
