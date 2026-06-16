/**
 * CVE-2015-9235 — Algorithm None attack (real vulnerable library).
 *
 * Uses jws@2.0.0, the underlying JWS library that jsonwebtoken@4.2.1
 * depends on.  jws@2.0.0 has the REAL CVE-2015-9235 vulnerability:
 *
 *   jws.verify(token, secretOrKey) reads the algorithm from the token's
 *   own header and trusts it.  If the attacker sets alg="none" with an
 *   empty signature, jws.verify() returns true regardless of the key
 *   provided.
 *
 * The jsonwebtoken wrapper (>= 4.2.1) added an empty-signature guard,
 * but the underlying jws library itself remained vulnerable until it was
 * patched.  Many applications used jws directly or through other wrappers
 * that did not have this guard.
 *
 * Fix: always validate the algorithm against a server-side allow-list
 * BEFORE calling verify(), and reject alg="none".
 */
const fs      = require('fs');
const express = require('express');
const jws     = require('jws');

const app = express();
const RSA_PUBLIC_PEM = fs.readFileSync('/keys/rsa_public.pem');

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

app.get('/verify', (req, res) => {
  const token = getJwt(req);
  if (!token) return res.status(401).json({ error: 'missing token' });

  try {
    // VULNERABLE: jws.verify() trusts the token's alg header.
    // If attacker sets alg="none", verification succeeds with ANY key.
    const valid = jws.verify(token, RSA_PUBLIC_PEM);
    if (!valid) {
      return res.status(401).json({ error: 'invalid token', reason: 'signature verification failed' });
    }

    // Decode payload
    const decoded = jws.decode(token);
    const payload = typeof decoded.payload === 'string'
      ? JSON.parse(decoded.payload)
      : decoded.payload;

    return res.json({
      endpoint:      '/api/v1/alg-none',
      vulnerability: 'alg-none',
      cve:           'CVE-2015-9235',
      user:          payload,
    });
  } catch (err) {
    return res.status(401).json({ error: 'invalid token', reason: err.message });
  }
});

app.listen(8080, '0.0.0.0', () => {
  console.log('svc-alg-none (jws@2.0.0) listening on :8080');
});
