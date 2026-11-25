import { z } from 'zod';

// Política estricta de contraseñas: mínimo 12 caracteres, al menos 1 mayúscula, 1 minúscula, 1 número y 1 carácter especial
export const passwordSchema = z
  .string()
  .min(12, 'La contraseña debe tener al menos 12 caracteres')
  .max(128, 'La contraseña no puede exceder los 128 caracteres')
  .regex(/[A-Z]/, 'Debe contener al menos una letra mayúscula')
  .regex(/[a-z]/, 'Debe contener al menos una letra minúscula')
  .regex(/[0-9]/, 'Debe contener al menos un número')
  .regex(/[^A-Za-z0-9]/, 'Debe contener al menos un carácter especial (@, $, !, %, *, #, etc.)');

export const registerSchema = z.object({
  name: z.string().trim().min(2, 'El nombre debe tener al menos 2 caracteres').max(100),
  email: z.string().trim().email('Correo electrónico no válido').toLowerCase(),
  password: passwordSchema,
  sensitiveProfileData: z.string().trim().max(255).optional()
});

export const loginSchema = z.object({
  email: z.string().trim().email('Correo electrónico no válido').toLowerCase(),
  password: z.string().min(1, 'La contraseña es requerida')
});

export const updateProfileSchema = z.object({
  name: z.string().trim().min(2).max(100).optional(),
  sensitiveProfileData: z.string().trim().max(255).optional()
});

export const forgotPasswordSchema = z.object({
  email: z.string().trim().email('Correo electrónico no válido').toLowerCase()
});

export const resetPasswordSchema = z.object({
  token: z.string().min(10, 'Token inválido'),
  newPassword: passwordSchema
});

export const createNoteSchema = z.object({
  title: z.string().trim().min(1, 'El título es obligatorio').max(200),
  content: z.string().min(1, 'El contenido es obligatorio').max(50000)
});

export const updateNoteSchema = z.object({
  title: z.string().trim().min(1).max(200).optional(),
  content: z.string().min(1).max(50000).optional()
});
