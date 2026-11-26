import crypto from 'node:crypto';
import argon2 from 'argon2';
import { env } from '../config/env.js';

// Verificación de la clave maestra: 32 bytes en base64 según especificación del laboratorio
const MASTER_KEY = Buffer.from(env.DATA_ENCRYPTION_KEY, 'base64');
if (MASTER_KEY.length !== 32) {
  throw new Error('La clave DATA_ENCRYPTION_KEY debe tener exactamente 32 bytes en base64');
}

const ALGORITHM = 'aes-256-gcm';

/**
 * Hashea una contraseña usando Argon2id con parámetros de la especificación
 * memoryCost: 19456 (>= 19 MiB), timeCost: 2, parallelism: 1
 */
export async function hashPassword(plainPassword) {
  return await argon2.hash(plainPassword, {
    type: argon2.argon2id,
    memoryCost: 19456,
    timeCost: 2,
    parallelism: 1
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
 * Cifrado AES-256-GCM con node:crypto según la especificación exacta del documento:
 * Formato: [iv, tag, data].map(b => b.toString('base64')).join('.')
 * 
 * @param {string} plaintext - Texto a cifrar
 * @returns {string} iv.tag.data en base64
 */
export function encryptAESGCM(plaintext) {
  if (plaintext === null || plaintext === undefined) {
    return null;
  }

  const iv = crypto.randomBytes(12); // IV de 12 bytes aleatorio único por registro
  const cipher = crypto.createCipheriv(ALGORITHM, MASTER_KEY, iv);
  const data = Buffer.concat([cipher.update(String(plaintext), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();

  return [iv, tag, data].map(b => b.toString('base64')).join('.');
}

/**
 * Descifrado AES-256-GCM según la especificación exacta del documento:
 * 
 * @param {string} payload - Formato iv.tag.data en base64
 * @returns {string} Texto plano original
 */
export function decryptAESGCM(payload) {
  if (!payload) {
    return null;
  }

  const parts = payload.split('.');
  if (parts.length !== 3) {
    throw new Error('Formato de carga cifrada inválido. Se esperaba iv.tag.data en base64');
  }

  const [iv, tag, data] = parts.map(s => Buffer.from(s, 'base64'));
  const decipher = crypto.createDecipheriv(ALGORITHM, MASTER_KEY, iv);
  decipher.setAuthTag(tag); // Falla si el dato fue alterado (integridad autenticada)

  return Buffer.concat([decipher.update(data), decipher.final()]).toString('utf8');
}

/**
 * Enmascara dato sensible de perfil según RF-05: (***-***-1234)
 * @param {string} rawData
 * @returns {string}
 */
export function maskSensitiveData(rawData) {
  if (!rawData) return null;
  const str = String(rawData).trim();
  if (str.length <= 4) {
    return '***-' + str;
  }
  const lastFour = str.slice(-4);
  return `***-***-${lastFour}`;
}

/**
 * Genera un token aleatorio criptográficamente seguro de 32 bytes
 */
export function generateSecureToken() {
  return crypto.randomBytes(32).toString('hex');
}

/**
 * Hashea un token con SHA-256 para almacenamiento en BD
 */
export function hashToken(token) {
  return crypto.createHash('sha256').update(token).digest('hex');
}
