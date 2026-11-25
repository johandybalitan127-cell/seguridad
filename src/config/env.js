import dotenv from 'dotenv';
import { z } from 'zod';

dotenv.config();

const envSchema = z.object({
  NODE_ENV: z.enum(['development', 'production', 'test']).default('development'),
  PORT: z.coerce.number().default(3000),
  DB_HOST: z.string().default('127.0.0.1'),
  DB_PORT: z.coerce.number().default(5432),
  DB_NAME: z.string().default('securevault_db'),
  DB_USER: z.string().default('postgres'),
  DB_PASSWORD: z.string().default('postgres_secure_pass'),
  USE_SQLITE: z.enum(['true', 'false']).default('false').transform(val => val === 'true'),
  ENCRYPTION_KEY_HEX: z.string().length(64, 'ENCRYPTION_KEY_HEX debe tener exactamente 64 caracteres hexadecimales (32 bytes)'),
  SESSION_SECRET: z.string().min(32, 'SESSION_SECRET debe tener al menos 32 caracteres para seguridad'),
  APP_URL: z.string().url().default('http://localhost:3000')
});

const _env = envSchema.safeParse(process.env);

if (!_env.success) {
  console.error('❌ Error crítico en variables de entorno:', JSON.stringify(_env.error.format(), null, 2));
  process.exit(1);
}

export const env = _env.data;
