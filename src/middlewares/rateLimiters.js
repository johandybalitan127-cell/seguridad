import rateLimit from 'express-rate-limit';
import { env } from '../config/env.js';

const isTest = env.NODE_ENV === 'test' || process.env.NODE_ENV === 'test';

// Limitador global contra DoS / Brute-force
export const globalLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutos
  max: isTest ? 10000 : 200, // límite amplio en pruebas
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    status: 'error',
    message: 'Demasiadas solicitudes desde esta IP, por favor intente más tarde.'
  }
});

// Limitador estricto para inicio de sesión y recuperación de contraseña (anti-fuerza bruta)
export const authLimiter = rateLimit({
  windowMs: 10 * 60 * 1000, // 10 minutos
  max: isTest ? 10000 : 5, // máximo 5 intentos fallidos en producción
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    status: 'error',
    message: 'Demasiados intentos de autenticación. Su acceso ha sido temporalmente bloqueado por seguridad.'
  }
});

// Limitador para registro de cuentas (anti-spam de creación de usuarios)
export const registerLimiter = rateLimit({
  windowMs: 60 * 60 * 1000, // 1 hora
  max: isTest ? 10000 : 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    status: 'error',
    message: 'Límite de registros alcanzado. Por favor intente más tarde.'
  }
});

