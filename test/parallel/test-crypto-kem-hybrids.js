'use strict';

const common = require('../common');
if (!common.hasCrypto)
  common.skip('missing crypto');

const assert = require('node:assert');
const {
  KeyObject,
  createPrivateKey,
  createPublicKey,
  decapsulate,
  encapsulate,
  generateKeyPair,
  generateKeyPairSync,
  getFips,
  setFips,
} = require('node:crypto');
const { once } = require('node:events');
const { promisify } = require('node:util');
const { Worker, isMainThread, parentPort, workerData } = require('node:worker_threads');
const { isBoringSSL } = require('../common/crypto');
const { subtle } = globalThis.crypto;
const { SubtleCrypto } = globalThis;

const generateKeyPairAsync = promisify(generateKeyPair);
const decapsulateAsync = promisify(decapsulate);
const encapsulateAsync = promisify(encapsulate);

const algorithms = [
  { type: 'mlkem768-p256', component: 'ml-kem-768', componentLength: 1184,
    publicLength: 1249, ciphertextLength: 1153 },
  { type: 'mlkem768-x25519', component: 'ml-kem-768', componentLength: 1184,
    publicLength: 1216, ciphertextLength: 1120 },
  { type: 'mlkem1024-p384', component: 'ml-kem-1024', componentLength: 1568,
    publicLength: 1665, ciphertextLength: 1665 },
];

const unsupportedType = { code: 'ERR_INVALID_ARG_VALUE' };
const unsupportedOperation = { code: 'ERR_CRYPTO_UNSUPPORTED_OPERATION' };
const incompatibleEncoding = { code: 'ERR_CRYPTO_INCOMPATIBLE_KEY_OPTIONS' };

function rawKey(asymmetricKeyType, format, key) {
  return { asymmetricKeyType, format, key };
}

function jwkKey(key) {
  return { format: 'jwk', key };
}

async function checkKeyPair({ type, component, componentLength, publicLength, ciphertextLength }) {
  const algorithm = type.toUpperCase();
  const { publicKey, privateKey } = generateKeyPairSync(type);
  assert.strictEqual(publicKey.asymmetricKeyType, type);
  assert.strictEqual(privateKey.asymmetricKeyType, type);
  assert.strictEqual(publicKey.type, 'public');
  assert.strictEqual(privateKey.type, 'private');

  const pub = publicKey.export({ format: 'raw-public' });
  const priv = privateKey.export({ format: 'raw-seed' });
  assert(Buffer.isBuffer(pub));
  assert(Buffer.isBuffer(priv));
  assert.strictEqual(pub.byteLength, publicLength);
  assert.strictEqual(priv.byteLength, 32);
  const publicInput = rawKey(type, 'raw-public', pub);
  const privateInput = rawKey(type, 'raw-seed', priv);
  const importedPublic = createPublicKey(publicInput);
  const importedPrivate = createPrivateKey(privateInput);
  assert.strictEqual(publicKey.equals(importedPublic), true);
  assert.strictEqual(privateKey.equals(importedPrivate), true);
  assert.deepStrictEqual(importedPublic, publicKey);
  assert.deepStrictEqual(importedPrivate, privateKey);
  assert.partialDeepStrictEqual(importedPublic, publicKey);
  assert.deepStrictEqual(createPublicKey(privateKey), publicKey);
  assert.throws(() => createPublicKey({ ...publicInput, key: pub.subarray(1) }), {
    code: 'ERR_INVALID_ARG_VALUE',
  });
  assert.throws(() => createPrivateKey({ ...privateInput, key: priv.subarray(1) }), {
    code: 'ERR_INVALID_ARG_VALUE',
  });

  const publicJwk = { kty: 'AKP', alg: algorithm, pub: pub.toString('base64url') };
  const privateJwk = { ...publicJwk, priv: priv.toString('base64url') };
  assert.deepStrictEqual(publicKey.export({ format: 'jwk' }), publicJwk);
  assert.deepStrictEqual(privateKey.export({ format: 'jwk' }), privateJwk);
  assert.deepStrictEqual(createPublicKey(jwkKey(publicJwk)), publicKey);
  assert.deepStrictEqual(createPublicKey(jwkKey(privateJwk)), publicKey);
  assert.deepStrictEqual(createPrivateKey(jwkKey(privateJwk)), privateKey);

  for (const format of ['pem', 'der']) {
    const publicKeyEncoding = { format, type: 'spki' };
    const privateKeyEncoding = { format, type: 'pkcs8' };
    assert.throws(() => publicKey.export(publicKeyEncoding), incompatibleEncoding);
    assert.throws(() => privateKey.export(privateKeyEncoding), incompatibleEncoding);
    assert.throws(() => generateKeyPairSync(type, { publicKeyEncoding }), incompatibleEncoding);
    assert.throws(() => generateKeyPairSync(type, { privateKeyEncoding }), incompatibleEncoding);
  }
  assert.throws(() => privateKey.export({ format: 'raw-private' }), incompatibleEncoding);
  assert.throws(() => createPrivateKey(rawKey(type, 'raw-private', priv)), incompatibleEncoding);
  assert.throws(() => generateKeyPairSync(type, {
    privateKeyEncoding: {
      format: 'jwk',
      cipher: 'aes-256-cbc',
      passphrase: 'secret',
    },
  }), incompatibleEncoding);

  const encoded = generateKeyPairSync(type, {
    publicKeyEncoding: { format: 'jwk' },
    privateKeyEncoding: { format: 'raw-seed' },
  });
  const fromSeed = createPrivateKey(rawKey(type, 'raw-seed', encoded.privateKey));
  assert.deepStrictEqual(createPublicKey(fromSeed), createPublicKey(jwkKey(encoded.publicKey)));
  const asyncEncoded = await generateKeyPairAsync(type, {
    publicKeyEncoding: { format: 'raw-public' },
    privateKeyEncoding: { format: 'jwk' },
  });
  assert.deepStrictEqual(createPublicKey(rawKey(type, 'raw-public', asyncEncoded.publicKey)),
                         createPublicKey(jwkKey(asyncEncoded.privateKey)));

  const otherPub = asyncEncoded.publicKey;
  for (const otherRaw of [
    Buffer.concat([pub.subarray(0, componentLength), otherPub.subarray(componentLength)]),
    Buffer.concat([otherPub.subarray(0, componentLength), pub.subarray(componentLength)]),
  ]) {
    const otherKey = createPublicKey(rawKey(type, 'raw-public', otherRaw));
    assert.strictEqual(publicKey.equals(otherKey), false);
    assert.notDeepStrictEqual(publicKey, otherKey);
    assert.throws(() => assert.partialDeepStrictEqual(publicKey, otherKey), {
      code: 'ERR_ASSERTION',
    });
  }
  const plainKey = createPublicKey(rawKey(
    component, 'raw-public', pub.subarray(0, componentLength)));
  assert.strictEqual(publicKey.equals(plainKey), false);
  assert.strictEqual(plainKey.equals(publicKey), false);
  assert.notDeepStrictEqual(publicKey, plainKey);
  assert.strictEqual(publicKey.equals(privateKey), false);
  assert.strictEqual(privateKey.equals(fromSeed), false);
  const mismatchedJwk = { ...privateJwk, pub: otherPub.toString('base64url') };
  assert.throws(() => createPrivateKey(jwkKey(mismatchedJwk)), { code: 'ERR_CRYPTO_INVALID_JWK' });

  const publicCryptoKey = publicKey.toCryptoKey(algorithm, true, ['encapsulateBits']);
  const privateCryptoKey = privateKey.toCryptoKey(algorithm, true, ['decapsulateBits']);
  const nonExtractableKey = privateKey.toCryptoKey(algorithm, false, ['decapsulateBits']);
  assert.throws(() => KeyObject.from(nonExtractableKey), { code: 'ERR_INVALID_ARG_VALUE' });
  assert.throws(() => plainKey.toCryptoKey(algorithm, true, []), { name: 'DataError' });
  assert.throws(() => publicKey.toCryptoKey(component.toUpperCase(), true, []), {
    name: 'DataError',
  });
  assert.throws(() => publicKey.toCryptoKey(algorithm, true, ['decapsulateBits']), {
    name: 'SyntaxError',
  });
  assert.deepStrictEqual(KeyObject.from(publicCryptoKey), publicKey);
  assert.deepStrictEqual(KeyObject.from(privateCryptoKey), privateKey);
  assert.deepStrictEqual(await subtle.importKey('jwk', publicJwk, algorithm, true, ['encapsulateBits']),
                         publicCryptoKey);
  assert.deepStrictEqual(await subtle.importKey('jwk', privateJwk, algorithm, true, ['decapsulateBits']),
                         privateCryptoKey);

  const { sharedKey, ciphertext } = encapsulate(publicInput);
  assert(Buffer.isBuffer(sharedKey));
  assert(Buffer.isBuffer(ciphertext));
  assert.strictEqual(sharedKey.byteLength, 32);
  assert.strictEqual(ciphertext.byteLength, ciphertextLength);
  assert.deepStrictEqual(decapsulate(privateInput, ciphertext), sharedKey);
  assert.deepStrictEqual(await decapsulateAsync(jwkKey(privateJwk), ciphertext), sharedKey);
  const webSharedKey = await subtle.decapsulateBits(algorithm, privateCryptoKey, ciphertext);
  assert.deepStrictEqual(Buffer.from(webSharedKey), sharedKey);

  for (const result of [
    await encapsulateAsync(jwkKey(publicJwk)),
    await subtle.encapsulateBits(algorithm, publicCryptoKey),
  ]) {
    assert.deepStrictEqual(decapsulate(privateKey, result.ciphertext), Buffer.from(result.sharedKey));
  }
  assert.throws(() => decapsulate(privateKey, ciphertext.subarray(1)), {
    code: 'ERR_CRYPTO_OPERATION_FAILED',
  });

  return {
    publicKey, privateKey, privateCryptoKey, publicInput, privateInput, publicJwk, ciphertext, sharedKey,
  };
}

async function checkFips(keys) {
  const originalFips = getFips();
  setFips(true);
  try {
    for (const keyPair of keys) {
      const { publicKey, privateKey, privateCryptoKey, publicInput, privateInput, publicJwk, ciphertext } = keyPair;
      assert.throws(() => generateKeyPairSync(publicKey.asymmetricKeyType), unsupportedType);
      assert.throws(() => createPublicKey(publicInput), unsupportedOperation);
      assert.throws(() => createPrivateKey(privateInput), unsupportedOperation);
      assert.throws(() => createPublicKey(jwkKey(publicJwk)), unsupportedOperation);
      assert.throws(() => createPublicKey(privateKey), unsupportedOperation);
      assert.throws(() => privateKey.export({ format: 'raw-seed' }), unsupportedOperation);
      assert.throws(() => publicKey.export({ format: 'jwk' }), unsupportedOperation);
      assert.throws(() => KeyObject.from(privateCryptoKey), unsupportedOperation);
      assert.throws(() => privateKey.toCryptoKey(privateCryptoKey.algorithm, true, ['decapsulateBits']), {
        name: 'NotSupportedError',
      });
      assert.throws(() => encapsulate(publicKey), unsupportedOperation);
      assert.throws(() => decapsulate(privateKey, ciphertext), unsupportedOperation);
      for (const invoke of [
        (callback) => encapsulate(publicKey, callback),
        (callback) => decapsulate(privateKey, ciphertext, callback),
      ]) {
        await new Promise((resolve) => {
          let synchronous = true;
          const callback = common.mustCall((err) => {
            assert.strictEqual(synchronous, false);
            assert.strictEqual(err?.code, unsupportedOperation.code);
            resolve();
          });
          // Retained keys fail through the callback after the job starts.
          invoke(callback);
          synchronous = false;
        });
      }
    }
  } finally {
    setFips(originalFips);
  }
  for (const { privateKey, ciphertext, sharedKey } of keys) {
    assert.deepStrictEqual(decapsulate(privateKey, ciphertext), sharedKey);
  }
}

if (workerData?.hybridKeys) {
  for (const { publicKey, privateKey } of workerData.hybridKeys) {
    const { sharedKey, ciphertext } = encapsulate(publicKey);
    assert.deepStrictEqual(decapsulate(privateKey, ciphertext), sharedKey);
  }
  parentPort.postMessage(workerData.hybridKeys);
  return;
}

(async () => {
  const keys = [];
  for (const algorithm of algorithms) {
    if (SubtleCrypto.supports('generateKey', algorithm.type)) {
      keys.push(await checkKeyPair(algorithm));
    } else {
      assert.throws(() => generateKeyPairSync(algorithm.type), unsupportedType);
      assert.throws(() => generateKeyPair(algorithm.type, common.mustNotCall()), unsupportedType);
    }
  }

  if (keys.length > 0) {
    const hybridKeys = keys.map(({ publicKey, privateKey }) => ({ publicKey, privateKey }));
    const worker = new Worker(__filename, { workerData: { hybridKeys } });
    const exit = once(worker, 'exit');
    const [clones] = await once(worker, 'message');
    assert.deepStrictEqual(clones, hybridKeys);
    assert.deepStrictEqual(await exit, [0]);

    if (isMainThread && !isBoringSSL)
      await checkFips(keys);
  }
})().then(common.mustCall());
