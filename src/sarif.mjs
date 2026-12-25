// SARIF 2.1.0 generator for GitHub Code Scanning & CI pipelines.

const LEVEL_MAP = {
  critical: "error",
  high: "error",
  medium: "warning",
  low: "note",
  info: "note",
};

const SCORE_MAP = {
  critical: "9.5",
  high: "7.5",
  medium: "5.0",
  low: "2.5",
  info: "1.0",
};

/**
 * Convert an apk-ipa-xray inspection report into a valid SARIF 2.1.0 object.
 * @param {import("./index.mjs").inspectBundle extends (...args: any[]) => infer R ? R : any} report
 */
export function toSarif(report) {
  const rulesMap = new Map();

  for (const f of report.findings) {
    if (!rulesMap.has(f.ruleId)) {
      rulesMap.set(f.ruleId, {
        id: f.ruleId,
        name: f.ruleId,
        shortDescription: { text: f.title },
        fullDescription: { text: f.description },
        defaultConfiguration: {
          level: LEVEL_MAP[f.severity] || "warning",
        },
        properties: {
          tags: ["security", "mobile", report.platform, f.category],
          "security-severity": SCORE_MAP[f.severity] || "5.0",
        },
      });
    }
  }

  const results = report.findings.map((f, idx) => ({
    ruleId: f.ruleId,
    level: LEVEL_MAP[f.severity] || "warning",
    message: {
      text: `${f.title} — ${f.description}`,
    },
    locations: [
      {
        physicalLocation: {
          artifactLocation: {
            uri: f.file || report.fileName,
          },
          region: {
            startLine: 1,
          },
        },
      },
    ],
    partialFingerprints: {
      primaryLocationLineHash: `${report.sha256.slice(0, 12)}:${f.ruleId}:${idx}`,
    },
  }));

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "apk-ipa-xray",
            version: report.toolVersion || "1.1.1",
            informationUri: "https://github.com/AI-GrandFather/apk-ipa-xray",
            rules: [...rulesMap.values()],
          },
        },
        results,
      },
    ],
  };
}
