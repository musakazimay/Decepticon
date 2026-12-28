const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const SPKI_PIN = /^[A-Za-z0-9+/]{43}=$/;

function spkiPinsFromPemFile(filePath) {
  let pem;
  try {
    pem = fs.readFileSync(filePath, 'utf8');
  } catch (_error) {
    return [];
  }
  const blocks = pem.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g) || [];
  const pins = [];
  for (const block of blocks) {
    try {
      const cert = new crypto.X509Certificate(block);
      const spki = cert.publicKey.export({ type: 'spki', format: 'der' });
      const pin = crypto.createHash('sha256').update(spki).digest('base64');
      if (SPKI_PIN.test(pin) && !pins.includes(pin)) pins.push(pin);
    } catch (_error) {
      // Ignore PEM blocks that are not X.509 certificates.
    }
  }
  return pins;
}

// Chromium does not honor NODE_EXTRA_CA_CERTS/SSL_CERT_FILE. Inside OpenShell
// the sandbox runtime routes TLS through a local MITM CA and exposes that CA
// via NODE_EXTRA_CA_CERTS; pin only that CA's SPKI instead of disabling all
// certificate errors. Operators can pass an explicit file or precomputed pins.
function certificateErrorPins() {
  const pins = [];
  const add = (values) => {
    for (const value of values) {
      if (SPKI_PIN.test(value) && !pins.includes(value)) pins.push(value);
    }
  };
  add(
    (process.env.DECEPTICON_CHROME_SPKI_LIST || '')
      .split(',')
      .map((item) => item.trim())
      .filter(Boolean)
  );
  for (const setting of [process.env.DECEPTICON_CHROME_CA_FILE, process.env.NODE_EXTRA_CA_CERTS]) {
    if (!setting) continue;
    for (const filePath of setting.split(path.delimiter).filter(Boolean)) {
      add(spkiPinsFromPemFile(filePath));
    }
  }
  return pins;
}

// The native runtime intentionally does not inherit arbitrary image ENV.
// Prefer an explicit operator path, then the system binary shipped in the
// sandbox. Outside that image, retain the existing real-Chrome channel.
function chromiumOptions() {
  const executable = process.env.DECEPTICON_CHROME_BIN ||
    process.env.INSANE_CHROMIUM_PATH ||
    (fs.existsSync('/usr/bin/chromium') ? '/usr/bin/chromium' : null);
  const args = ['--no-sandbox', '--disable-dev-shm-usage', '--no-zygote'];
  // OpenShell blocks capset: Chromium's zygote capability drop would abort.
  // Child processes remain confined by the unchanged native runtime policy.
  const pins = certificateErrorPins();
  if (pins.length) args.push(`--ignore-certificate-errors-spki-list=${pins.join(',')}`);
  return {
    ...(executable ? { executablePath: executable } : { channel: 'chrome' }),
    args,
    // dconf must not depend on writable /dev/shm in a confined workload.
    env: { ...process.env, GSETTINGS_BACKEND: 'memory' },
  };
}

module.exports = { chromiumOptions, certificateErrorPins };
