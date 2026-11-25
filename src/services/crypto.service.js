import crypto from 'node:crypto';
import argon2 from 'argon2';
import { env } from '../config/env.js';

// Verificación de la clave maestra: 32 bytes (256 bits)
const MASTER_KEY = Buffer.from(env.ENCRYPTION_KEY_HEX, 'hex');
if (MASTER_KEY.length !== 32) {
  throw new Error('La clave de cifrado maestra debe ser exactamente de 32 bytes (256 bits)');
}

const ALGORITHM = 'aes-256-gcm';
const IV_LENGTH = 12; // 96 bits recomendado para AES-GCM según NIST SP 800-38D
const TAG_LENGTH = 16; // 128 bits de tag de autenticación

/**
 * Hashea una contraseña usando Argon2id con parámetros endurecidos
 * OWASP A02: Cryptographic Failures mitigation
 */
export async function hashPassword(plainPassword) {
  return await argon2.hash(plainPassword, {
    type: argon2.argon2id,
    memoryCost: 65536, // 64 MB
    timeCost: 3,       // 3 iteraciones
    parallelism: 1,
    hashLength: 32
  });
}

/**
 * Verifica una contraseña en texto plano contra su hash Argon2id
 */
export async function verifyPassword(hash, plainPassword) {
  try {
    return await argon2.verify(hash, plainPassword);
  } catch {
    return false;
  }
}

/**
 * Cifra texto plano usando AES-256-GCM (Cifrado Autenticado con Datos Asociados - AEAD)
 * Formato de salida: iv:authTag:ciphertext (codificado en hex)
 * 
 * @param {string} plaintext - Texto a cifrar
 * @param {string} [aad] - Additional Authenticated Data opcional (ej: userId para ligar criptográficamente)
 * @returns {string} iv:authTag:ciphertext
 */
export function encryptAESGCM(plaintext, aad = '') {
  if (plaintext === null || plaintext === undefined) {
    return null;
  }

  // Generar IV criptográficamente seguro y único por cada operación
  const iv = crypto.randomBytes(IV_LENGTH);

  const cipher = crypto.createCipheriv(ALGORITHM, MASTER_KEY, iv, {
    authTagLength: TAG_LENGTH
  });

  if (aad) {
    cipher.setAAD(Buffer.from(aad, 'utf8'));
  }

  let encrypted = cipher.update(String(plaintext), 'utf8', 'hex');
  encrypted += cipher.final('hex');

  const authTag = cipher.getAuthTag().toString('hex');

  // Retornamos iv:authTag:ciphertext delimitado por dos puntos
  return `${iv.toString('hex')}:${authTag}:${encrypted}`;
}

/**
 * Descifra un payload cifrado con AES-256-GCM y valida la autenticidad
 * 
 * @param {string} encryptedPayload - Formato iv:authTag:ciphertext
 * @param {string} [aad] - Additional Authenticated Data opcional
 * @returns {string} Texto plano original
 */
export function decryptAESGCM(encryptedPayload, aad = '') {
  if (!encryptedPayload) {
    return null;
  }

  const parts = encryptedPayload.split(':');
  if (parts.length !== 3) {
    throw new Error('Formato de carga cifrada inválido. Se esperaba iv:authTag:ciphertext');
  }

  const [ivHex, tagHex, cipherHex] = parts;

  const iv = Buffer.from(ivHex, 'hex');
  const authTag = Buffer.from(tagHex, 'hex');

  if (iv.length !== IV_LENGTH || authTag.length !== TAG_LENGTH) {
    throw new Error('Parámetros criptográficos inválidos en la carga cifrada');
  }

  const decipher = crypto.createDecipheriv(ALGORITHM, MASTER_KEY, iv, {
    authTagLength: TAG_LENGTH
  });

  decipher.setAuthTag(authTag);

  if (aad) {
    decipher.setAAD(Buffer.from(aad, 'utf8'));
  }

  let decrypted = decipher.update(cipherHex, 'hex', 'utf8');
  decrypted += decipher.final('utf8');

  return decrypted;
}

/**
 * Genera un token aleatorio criptográficamente seguro
 * @param {number} bytes - Cantidad de bytes aleatorios (default 32 = 64 hex chars)
 */
export function generateSecureToken(bytes = 32) {
  return crypto.randomBytes(bytes).toString('hex');
}

/**
 * Hashea un token para almacenarlo seguro en BD (evita robo de tokens en dumps)
 */
export function hashToken(token) {
  return crypto.createHash('sha256').update(token).digest('hex');
}
