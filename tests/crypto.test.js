import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { hashPassword, verifyPassword, encryptAESGCM, decryptAESGCM, generateSecureToken } from '../src/services/crypto.service.js';

describe('Servicio Criptográfico - Cifrado y Hashing', () => {
  test('Argon2id: debe generar hash y verificar contraseñas correctamente', async () => {
    const rawPass = 'SecretP@ssw0rd2026!';
    const hash = await hashPassword(rawPass);

    assert.ok(hash.startsWith('$argon2id$'), 'El hash debe ser de tipo argon2id');
    const isMatch = await verifyPassword(hash, rawPass);
    assert.strictEqual(isMatch, true, 'La contraseña correcta debe ser validada');

    const isWrongMatch = await verifyPassword(hash, 'WrongPassword123!');
    assert.strictEqual(isWrongMatch, false, 'Una contraseña incorrecta debe fallar');
  });

  test('AES-256-GCM: debe cifrar y descifrar preservando la integridad del contenido', () => {
    const sensitiveData = 'DNI: 99887766-X | Saldo Secreto: $1,500,000 USD';
    const aad = 'user-uuid-12345';

    const encrypted = encryptAESGCM(sensitiveData, aad);
    assert.ok(encrypted.includes(':'), 'El formato debe ser iv:authTag:ciphertext');

    const decrypted = decryptAESGCM(encrypted, aad);
    assert.strictEqual(decrypted, sensitiveData, 'El texto descifrado debe coincidir con el original');
  });

  test('AES-256-GCM: debe fallar si los datos asociados (AAD) no coinciden (Prevención de manipulación)', () => {
    const sensitiveData = 'Nota ultra secreta';
    const originalAAD = 'user-uuid-1';
    const fakeAAD = 'user-uuid-2';

    const encrypted = encryptAESGCM(sensitiveData, originalAAD);

    assert.throws(
      () => decryptAESGCM(encrypted, fakeAAD),
      /Unsupported state or unable to authenticate data/,
      'Debe lanzar error de autenticación si se cambia el contexto o usuario'
    );
  });

  test('Secure Token Generator: debe generar tokens únicos de longitud adecuada', () => {
    const token1 = generateSecureToken(32);
    const token2 = generateSecureToken(32);

    assert.strictEqual(token1.length, 64, '32 bytes en hex deben ser 64 caracteres');
    assert.notStrictEqual(token1, token2, 'Los tokens deben ser aleatorios y únicos');
  });
});
