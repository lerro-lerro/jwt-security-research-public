/**
 * CVE-2018-0114 — Inline JWK injection (real vulnerable library).
 *
 * Uses node-jose@0.10.0, which has the REAL CVE-2018-0114 vulnerability:
 *
 *   jose.JWS.createVerify(keystore).verify(token) extracts any JWK
 *   embedded in the token's header and trusts it for signature
 *   verification (allowEmbeddedKey defaults to true).  An attacker can
 *   forge a token by generating their own key pair, embedding the
 *   public key in the JWT header's "jwk" field, and signing with the
 *   matching private key.  The server will verify successfully against
 *   the attacker-supplied key instead of the server's own key.
 *
 * Fix: upgrade node-jose (>= 1.0.0 sets allowEmbeddedKey to false by
 * default), or explicitly pass { allowEmbeddedKey: false } when
 * creating the verifier.
 */
const fs      = require('fs');
const express = require('express');
const jose    = require('node-jose');

const app = express();

// Load server's RSA public key into a keystore
let keystore;
async function initKeystore() {
  const pem = fs.readFileSync('/keys/rsa_public.pem', 'utf8');
  keystore = jose.JWK.createKeyStore();
  await keystore.add(pem, 'pem', { kid: 'vuln-app-1' });
  console.log('Server keystore initialised with RSA public key');
}

function getJwt(req) {
  const auth = req.headers.authorization || '';
  if (auth.startsWith('Bearer ')) return auth.slice(7).trim();
  return req.cookies ? req.cookies.session_token : null;
}

// Minimal cookie parser
app.use((req, _res, next) => {
  req.cookies = {};
  (req.headers.cookie || '').split(';').forEach(pair => {
    const [k, ...v] = pair.split('=');
    if (k) req.cookies[k.trim()] = v.join('=').trim();
  });
  next();
});

app.get('/verify', async (req, res) => {
  const token = getJwt(req);
  if (!token) return res.status(401).json({ error: 'missing token' });

  try {
    // VULNERABLE: node-jose@0.10.0 trusts the embedded "jwk" key in
    // the token header by default (allowEmbeddedKey = true).
    // An attacker can embed their own public key and sign with it.
    const result = await jose.JWS.createVerify(keystore).verify(token);

    // result.payload is a Buffer
    const payload = JSON.parse(result.payload.toString('utf8'));

    return res.json({
      endpoint:      '/api/v1/jwk-inject',
      vulnerability: 'jwk-inject',
      cve:           'CVE-2018-0114',
      user:          payload,
    });
  } catch (err) {
    return res.status(401).json({ error: 'invalid token', reason: err.message });
  }
});

initKeystore().then(() => {
  app.listen(8080, '0.0.0.0', () => {
    console.log('svc-jwk-inject (node-jose@0.10.0) listening on :8080');
  });
}).catch(err => {
  console.error('Failed to init keystore:', err);
  process.exit(1);
});
