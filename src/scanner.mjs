// Secret, API key, & endpoint scanner with Shannon entropy filtering and false-positive suppression.

const PLACEHOLDER_RE = /(YOUR_|EXAMPLE|PLACEHOLDER|DUMMY|TEST_KEY|REPLACE_ME|INSERT_|SAMPLE|XXXX|000000|123456)/i;

const IGNORED_HTTP_HOSTS = new Set([
  "localhost",
  "127.0.0.1",
  "0.0.0.0",
  "schemas.android.com",
  "schemas.xmlsoap.org",
  "www.w3.org",
  "ns.adobe.com",
  "www.apple.com",
  "apple.com",
  "xml.org",
  "purl.org",
  "example.com",
  "example.org",
  "tizen.org",
  "www.unicode.org",
  "unicode.org",
  "scripts.sil.org",
  "www.openssl.org",
  "www.apache.org",
  "json-schema.org",
  "www.iec.ch",
  "www.color.org",
]);

// Certificate status checks (OCSP, CRL, CA issuers) are signed and use plain HTTP by design (RFC 5280, RFC 6960).
const PKI_HOST_RE = /^(?:ocsp|crl|crls|certs|cacerts|pki|x1\.c|r3\.o)\d*\.|\.(?:lencr\.org|pki\.goog)$/;

/**
 * Calculate Shannon entropy (bits per character) of a string.
 * @param {string} str
 * @returns {number}
 */
export function shannonEntropy(str) {
  if (!str || str.length === 0) return 0;
  const freq = new Map();
  for (let i = 0; i < str.length; i++) {
    const ch = str[i];
    freq.set(ch, (freq.get(ch) || 0) + 1);
  }
  let entropy = 0;
  const len = str.length;
  for (const count of freq.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

/**
 * Mask a secret value for safe reporting in CLI / HTML / SARIF.
 * @param {string} val
 * @returns {string}
 */
export function redactSecret(val) {
  if (!val) return "";
  if (val.length <= 10) return val.slice(0, 2) + "***" + val.slice(-2);
  return val.slice(0, 6) + "..." + val.slice(-4);
}

const SECRET_RULES = [
  {
    ruleId: "SECRET_AWS_ACCESS_KEY",
    severity: "critical",
    category: "secret",
    title: "AWS Access Key ID",
    regex: /\b((?:AKIA|ASIA)[0-9A-Z]{16})\b/g,
    minEntropy: 3.0,
  },
  {
    ruleId: "SECRET_STRIPE_LIVE",
    severity: "critical",
    category: "secret",
    title: "Stripe Live Secret / Restricted Key",
    regex: /\b((?:sk_live|rk_live)_[0-9a-zA-Z]{20,99})\b/g,
    minEntropy: 3.5,
  },
  {
    ruleId: "SECRET_STRIPE_PUBLISHABLE",
    severity: "info",
    category: "secret",
    title: "Stripe Live Publishable Key",
    regex: /\b(pk_live_[0-9a-zA-Z]{20,99})\b/g,
    minEntropy: 3.2,
  },
  {
    ruleId: "SECRET_PRIVATE_KEY_PEM",
    severity: "critical",
    category: "secret",
    title: "Embedded Private Key (PEM)",
    regex: /(-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----)/g,
    minEntropy: 0,
  },
  {
    ruleId: "SECRET_GITHUB_TOKEN",
    severity: "critical",
    category: "secret",
    title: "GitHub Personal Access Token",
    regex: /\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,82})\b/g,
    minEntropy: 3.8,
  },
  {
    ruleId: "SECRET_SLACK_TOKEN",
    severity: "high",
    category: "secret",
    title: "Slack API / Bot Token",
    regex: /\b(xox[baprs]-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9]{20,32})\b/g,
    minEntropy: 3.5,
  },
  {
    ruleId: "SECRET_SENDGRID_KEY",
    severity: "critical",
    category: "secret",
    title: "SendGrid API Key",
    regex: /\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})\b/g,
    minEntropy: 4.0,
  },
  {
    ruleId: "SECRET_GOOGLE_API_KEY",
    severity: "medium",
    category: "secret",
    title: "Google / Firebase API Key",
    regex: /\b(AIza[0-9A-Za-z_-]{35})\b/g,
    minEntropy: 3.6,
  },
  {
    ruleId: "SECRET_JWT_TOKEN",
    severity: "high",
    category: "secret",
    title: "Hardcoded JSON Web Token (JWT)",
    regex: /\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b/g,
    minEntropy: 4.0,
  },
  {
    ruleId: "SECRET_URL_BASIC_AUTH",
    severity: "critical",
    category: "secret",
    title: "Hardcoded Credentials in URL",
    regex: /(https?:\/\/[a-zA-Z0-9._%+-]{2,}:[^\s@/:]{4,}@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/g,
    minEntropy: 2.5,
  },
  {
    ruleId: "SECRET_GENERIC_HIGH_ENTROPY",
    severity: "high",
    category: "secret",
    title: "High-Entropy Hardcoded Secret Assignment",
    regex: /(?:aws_secret_access_key|client_secret|api_secret|secret_key|private_token|auth_token|signing_secret)["'\s:=]{1,6}["']([A-Za-z0-9+/=_-]{20,80})["']/gi,
    minEntropy: 3.9,
  },
];

const ENDPOINT_RULES = [
  {
    kind: "firebase",
    regex: /https:\/\/[a-z0-9-]+\.(?:firebaseio\.com|firebasedatabase\.app)/gi,
  },
  {
    kind: "s3",
    regex: /(?:https?:\/\/[a-z0-9.-]+\.s3(?:\.[a-z0-9-]+)?\.amazonaws\.com(?:\/[^\s"'<>]*)?|s3:\/\/[a-z0-9.-]{3,63})/gi,
  },
  {
    kind: "graphql",
    regex: /https?:\/\/[a-zA-Z0-9.-]+(?::\d+)?\/[^\s"'<>]*graphql[^\s"'<>]*/gi,
  },
  {
    kind: "http",
    regex: /http:\/\/[a-zA-Z0-9.-]+(?::\d+)?(?:\/[^\s"'<>)]*)?/gi,
  },
  {
    kind: "https",
    regex: /https:\/\/[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(?::\d+)?(?:\/[^\s"'<>)]*)?/gi,
  },
];

/**
 * Extract printable ASCII strings from a binary buffer (similar to Unix strings).
 * @param {Buffer} buf
 * @param {number} [minLen=8]
 * @returns {string}
 */
export function extractPrintableStrings(buf, minLen = 8) {
  const chunks = [];
  let start = -1;
  for (let i = 0; i < buf.length; i++) {
    const b = buf[i];
    const printable = (b >= 0x20 && b <= 0x7e) || b === 0x09 || b === 0x0a || b === 0x0d;
    if (printable) {
      if (start === -1) start = i;
    } else if (start !== -1) {
      if (i - start >= minLen) {
        chunks.push(buf.subarray(start, i).toString("latin1"));
      }
      start = -1;
    }
  }
  if (start !== -1 && buf.length - start >= minLen) {
    chunks.push(buf.subarray(start).toString("latin1"));
  }
  return chunks.join("\n");
}

function isScannableFile(name) {
  const lower = name.toLowerCase();
  // Skip large compressed media / fonts
  if (/\.(png|jpg|jpeg|webp|gif|mp3|mp4|wav|ogg|ttf|otf|woff2?|ico|icns|pdf|zip|gz|car)$/.test(lower)) {
    return false;
  }
  return true;
}

function isBinaryLike(name, buf) {
  const lower = name.toLowerCase();
  if (/\.(dex|so|dylib|o|a|bin|dat|pak|pck)$/.test(lower)) return true;
  // Check first 512 bytes for null bytes
  const sampleLen = Math.min(buf.length, 512);
  let nulls = 0;
  for (let i = 0; i < sampleLen; i++) {
    if (buf[i] === 0) nulls++;
  }
  return nulls > 4;
}

/**
 * Scan text/binary content of a single file for secrets and endpoints.
 * @param {string} fileName
 * @param {Buffer} buf
 * @param {{ findings: any[], endpoints: Map<string, any>, seenSecrets: Set<string> }} acc
 */
export function scanBuffer(fileName, buf, acc) {
  if (!isScannableFile(fileName) || buf.length === 0) return;

  // Cap per-file scan window at 4 MiB to stay fast on massive game assets
  const slice = buf.length > 4 * 1024 * 1024 ? buf.subarray(0, 4 * 1024 * 1024) : buf;
  const text = isBinaryLike(fileName, slice) ? extractPrintableStrings(slice, 10) : slice.toString("utf8");

  for (const rule of SECRET_RULES) {
    rule.regex.lastIndex = 0;
    let m;
    while ((m = rule.regex.exec(text)) !== null) {
      const secretVal = m[1] || m[0];
      if (!secretVal || PLACEHOLDER_RE.test(secretVal)) continue;

      const ent = shannonEntropy(secretVal);
      if (ent < rule.minEntropy) continue;

      const dedupeKey = `${rule.ruleId}:${secretVal}`;
      if (acc.seenSecrets.has(dedupeKey)) continue;
      acc.seenSecrets.add(dedupeKey);

      acc.findings.push({
        ruleId: rule.ruleId,
        severity: rule.severity,
        category: rule.category,
        title: rule.title,
        description: `Detected potential ${rule.title} in ${fileName} (entropy: ${ent.toFixed(2)}, match: ${redactSecret(secretVal)}).`,
        file: fileName,
        match: redactSecret(secretVal),
        entropy: Number(ent.toFixed(2)),
      });
    }
  }

  for (const epRule of ENDPOINT_RULES) {
    epRule.regex.lastIndex = 0;
    let m;
    while ((m = epRule.regex.exec(text)) !== null) {
      const rawUrl = m[0].replace(/[.,;:'")\]]+$/, "");
      let host = "";
      try {
        host = new URL(rawUrl).hostname.toLowerCase();
      } catch {
        continue;
      }
      if (IGNORED_HTTP_HOSTS.has(host) || PKI_HOST_RE.test(host)) continue;

      if (!acc.endpoints.has(rawUrl)) {
        acc.endpoints.set(rawUrl, { url: rawUrl, kind: epRule.kind, host, file: fileName });
      }

      if (epRule.kind === "http") {
        const key = `HTTP_ENDPOINT:${host}`;
        if (!acc.seenSecrets.has(key)) {
          acc.seenSecrets.add(key);
          acc.findings.push({
            ruleId: "NETWORK_HARDCODED_HTTP",
            severity: "medium",
            category: "network",
            title: `Hardcoded cleartext HTTP endpoint: ${host}`,
            description: `Found cleartext HTTP URL (${rawUrl}) in ${fileName}. Prefer HTTPS.`,
            file: fileName,
            match: rawUrl,
          });
        }
      }
    }
  }
}

/**
 * Scan all scannable entries in a ZipArchive.
 * @param {import("./zip.mjs").ZipArchive} zip
 */
export function scanArchive(zip) {
  const acc = {
    findings: [],
    endpoints: new Map(),
    seenSecrets: new Set(),
  };

  for (const entry of zip.entries) {
    if (entry.isDirectory || !isScannableFile(entry.name)) continue;
    // Skip huge entries over 25 MiB compressed
    if (entry.uncompressedSize > 25 * 1024 * 1024) continue;
    try {
      const buf = zip.readEntry(entry);
      scanBuffer(entry.name, buf, acc);
    } catch {
      // Skip unreadable/corrupt individual entries gracefully
    }
  }

  return {
    findings: acc.findings,
    endpoints: [...acc.endpoints.values()].sort((a, b) => a.kind.localeCompare(b.kind) || a.url.localeCompare(b.url)),
  };
}
