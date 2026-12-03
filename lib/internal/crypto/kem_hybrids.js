'use strict';

const {
  TypedArrayPrototypeGetBuffer,
} = primordials;

const {
  getCryptoKeyExtractable,
  getCryptoKeyHandle,
  getCryptoKeyType,
  getCryptoKeyUsagesMask,
} = require('internal/crypto/keys');

const {
  getUsagesFromMask,
} = require('internal/crypto/util');

const {
  mlKemImportKey,
} = require('internal/crypto/ml_kem');

const { setOwnProperty } = require('internal/util');

function kemHybridImportKey(format, keyData, algorithm, extractable, usages) {
  switch (format) {
    case 'raw-public':
    case 'raw-seed':
    case 'jwk':
      return mlKemImportKey(format, keyData, algorithm, extractable, usages);
    default:
      return undefined;
  }
}

function kemHybridExportKey(key, format) {
  const handle = getCryptoKeyHandle(key);
  switch (format) {
    case 'raw-public':
      return TypedArrayPrototypeGetBuffer(handle.rawPublicKey());
    case 'raw-seed':
      return TypedArrayPrototypeGetBuffer(handle.rawSeed());
    case 'jwk': {
      const exported = handle.exportJwk({}, false);
      const { kty, alg, pub } = exported;
      const jwk = {
        kty,
        alg,
        pub,
        key_ops: getUsagesFromMask(getCryptoKeyUsagesMask(key)),
        ext: getCryptoKeyExtractable(key),
      };
      if (getCryptoKeyType(key) === 'private')
        setOwnProperty(jwk, 'priv', exported.priv);
      return jwk;
    }
    default:
      return undefined;
  }
}

module.exports = {
  kemHybridExportKey,
  kemHybridImportKey,
};
