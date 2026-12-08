import { createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify } from 'node:crypto';
import { canonical, check, object } from './format.js';

export function generateIdentity() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  return {
    publicKey: encode(publicKey),
    privateKey: privateKey.export({ format: 'pem', type: 'pkcs8' })
  };
}

function encode(key) {
  return key.export({ format: 'der', type: 'spki' }).toString('base64');
}

export function parsePublic(value) {
  check(typeof value === 'string' && /^[A-Za-z0-9+/]{59}=$/u.test(value), 'bad_key', '公钥必须为规范 Base64 SPKI');
  let key;
  try {
    key = createPublicKey({ format: 'der', type: 'spki', key: Buffer.from(value, 'base64') });
  } catch {
    check(false, 'bad_key', '公钥无法解析');
  }
  check(key.asymmetricKeyType === 'ed25519' && encode(key) === value, 'bad_key', '需要规范的 Ed25519 公钥');
  return key;
}

function signingKey(pem, expected) {
  let key;
  try {
    key = createPrivateKey(pem);
  } catch {
    check(false, 'bad_key', '私钥无法解析');
  }
  check(key.asymmetricKeyType === 'ed25519', 'bad_key', '需要 Ed25519 私钥');
  if (expected !== undefined) {
    check(encode(createPublicKey(key)) === expected, 'wrong_key', '私钥与安装的公钥不匹配');
  }
  return key;
}

function bytes(purpose, body) {
  return Buffer.from('telemetry-egress/v1/' + purpose + '\n' + canonical(body), 'utf8');
}

export function signDocument(purpose, body, privateKey, expected) {
  return { body, signature: sign(null, bytes(purpose, body), signingKey(privateKey, expected)).toString('base64') };
}

export function verifyDocument(purpose, value, publicKey, parse) {
  object(value, ['body', 'signature'], '签名文件');
  parse(value.body);
  check(typeof value.signature === 'string' && /^[A-Za-z0-9+/]{85}[AQgw]==$/u.test(value.signature),
    'bad_signature', '签名必须为规范 Base64 Ed25519');
  check(verify(null, bytes(purpose, value.body), parsePublic(publicKey), Buffer.from(value.signature, 'base64')),
    'bad_signature', '签名或用途不匹配');
  return value.body;
}
