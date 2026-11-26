import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { hashPassword, verifyPassword, encryptAESGCM, decryptAESGCM, maskSensitiveData, generateSecureToken } from '../src/services/crypto.service.js';

describe('Servicio Criptográfico - Cifrado y Hashing según Documento', () => {
  test('Argon2id: debe generar hash con $argon2id$ y verificar contraseñas', async () => {
    const rawPass = 'SecretP@ssw0rd2026!';
    const hash = await hashPassword(rawPass);

    assert.ok(hash.startsWith('$argon2id$'), 'El hash debe ser de tipo argon2id');
    const isMatch = await verifyPassword(hash, rawPass);
    assert.strictEqual(isMatch, true, 'La contraseña correcta debe ser validada');

    const isWrongMatch = await verifyPassword(hash, 'WrongPassword123!');
    assert.strictEqual(isWrongMatch, false, 'Una contraseña incorrecta debe fallar');
  });

  test('AES-256-GCM: debe cifrar en formato [iv, tag, data].join(".") y descifrar', () => {
    const sensitiveData = 'DNI: 99887766-X | Saldo Secreto: $1,500,000 USD';

    const encrypted = encryptAESGCM(sensitiveData);
    assert.strictEqual(encrypted.split('.').length, 3, 'El formato debe ser iv.tag.data en base64');

    const decrypted = decryptAESGCM(encrypted);
    assert.strictEqual(decrypted, sensitiveData, 'El texto descifrado debe coincidir con el original');
  });

  test('AES-256-GCM: debe fallar si el contenido es manipulado (Integridad GCM)', () => {
    const sensitiveData = 'Nota ultra secreta';
    const encrypted = encryptAESGCM(sensitiveData);
    const parts = encrypted.split('.');
    
    // Alterar un carácter del ciphertext
    const tamperedData = parts[2].substring(0, parts[2].length - 2) + 'AA';
    const tamperedPayload = [parts[0], parts[1], tamperedData].join('.');

    assert.throws(
      () => decryptAESGCM(tamperedPayload),
      /Unsupported state or unable to authenticate data/,
      'Debe fallar si los datos fueron alterados en reposo'
    );
  });

  test('RF-05: Enmascaramiento de dato sensible (***-***-1234)', () => {
    assert.strictEqual(maskSensitiveData('9876543210'), '***-***-3210');
    assert.strictEqual(maskSensitiveData('1234'), '***-1234');
    assert.strictEqual(maskSensitiveData(null), null);
  });

  test('Secure Token Generator: debe generar tokens únicos de longitud adecuada', () => {
    const token1 = generateSecureToken();
    const token2 = generateSecureToken();

    assert.strictEqual(token1.length, 64, '32 bytes en hex deben ser 64 caracteres');
    assert.notStrictEqual(token1, token2, 'Los tokens deben ser aleatorios y únicos');
  });
});
